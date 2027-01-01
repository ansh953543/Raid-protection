import crypto from 'node:crypto';
import {
  AuditLogEvent,
  PermissionFlagsBits,
  UserFlags,
  type Guild,
  type GuildMember,
  type Role,
} from 'discord.js';
import { env } from '../config/env.js';
import type { RaidDatabase } from '../db/database.js';
import { runAdvisoryBotLookup } from '../services/advisoryLookup.js';
import type { AuditLogService } from '../services/auditLogService.js';
import type { LockdownService } from '../services/lockdownService.js';
import { sendOwnerDmReport } from '../services/ownerNotifier.js';
import { runWithRetry } from '../services/rateLimiter.js';
import {
  checkMemberActionability,
  formatUserIdentity,
  isAbusiveName,
  sanitizeDiscordText,
  toFailure,
} from '../services/safetyChecks.js';
import type { ActionFailure, MonitoredBotRecord } from '../types/raid.js';
import { logger } from '../utils/logger.js';

export interface BotMonitorModuleOptions {
  advisoryLookup?: typeof runAdvisoryBotLookup;
  dryRun?: boolean;
}

// Prevents duplicate adder bans/DMs when a raiding bot triggers multiple events at once.
const ADDER_BAN_DEDUPE_MS = 60_000;

const FIRST_STRIKE_ACTIONS = new Set([
  'channel_delete',
  'role_delete',
  'member_kick',
  'member_ban',
]);

interface FastMonitoredBotEntry {
  botId: string;
  botUsername: string;
  adderId: string;
  adderUsername: string;
  isVerified: boolean;
  isTrusted: boolean;
  expiresAtMs: number;
}

export interface FastBanDispatchResult {
  dispatched: boolean;
  dispatchUs: number;
  reason: string;
  botBanPromise: Promise<void> | null;
  adderBanPromise: Promise<void> | null;
  actionsTaken: string[];
  failures: ActionFailure[];
  monitored: MonitoredBotRecord | null;
  adderId: string | null;
  adderUsername: string | null;
}

export class BotMonitorModule {
  private readonly activeTriggers = new Set<string>();
  private readonly advisoryLookup: typeof runAdvisoryBotLookup;
  private readonly dryRun: boolean;
  private readonly handledAdders = new Map<string, number>();
  private readonly fastMonitoredBots = new Map<string, FastMonitoredBotEntry>();
  private readonly fastBotStrikeTimestamps = new Map<string, number[]>();

  constructor(
    private readonly db: RaidDatabase,
    private readonly auditLogService: AuditLogService,
    private readonly lockdownService: LockdownService,
    options: BotMonitorModuleOptions = {},
  ) {
    this.advisoryLookup = options.advisoryLookup ?? runAdvisoryBotLookup;
    this.dryRun = options.dryRun ?? env.DRY_RUN;
  }

  public registerFastMonitoredBot(entry: {
    guildId: string;
    botId: string;
    botUsername: string;
    adderId: string;
    adderUsername: string;
    isVerified: boolean;
    isTrusted: boolean;
    monitorHours?: number;
  }): void {
    const key = `${entry.guildId}:${entry.botId}`;
    const existing = this.fastMonitoredBots.get(key);
    const adderId = entry.adderId !== 'unknown' ? entry.adderId : (existing?.adderId ?? 'unknown');
    const adderUsername =
      entry.adderUsername !== 'unknown' ? entry.adderUsername : (existing?.adderUsername ?? 'unknown');
    const ttlMs = (entry.monitorHours ?? 24) * 3600_000;
    this.fastMonitoredBots.set(key, {
      botId: entry.botId,
      botUsername: entry.botUsername,
      adderId,
      adderUsername,
      isVerified: entry.isVerified,
      isTrusted: entry.isTrusted,
      expiresAtMs: Date.now() + ttlMs,
    });
  }

  /**
   * Synchronous, zero-await microsecond hot path for real-time Gateway audit events.
   * Fires PUT /bans for the raiding bot (and its cached adder) BEFORE any SQLite write,
   * Pino log, or snapshot freeze runs.
   */
  public tryInstantBanFromGateway(params: {
    guild: Guild;
    actorId: string;
    actorUsername: string;
    actionType:
      | 'channel_create'
      | 'channel_delete'
      | 'channel_update'
      | 'role_create'
      | 'role_delete'
      | 'role_update'
      | 'guild_update'
      | 'member_kick'
      | 'member_ban';
    abusiveReason?: string | null;
  }): FastBanDispatchResult | null {
    const startNs = process.hrtime.bigint();
    const { guild, actorId, actorUsername, actionType, abusiveReason } = params;
    if (this.dryRun || actorId === guild.client.user?.id || actorId === guild.ownerId) {
      return null;
    }

    const triggerKey = `${guild.id}:${actorId}`;
    if (this.activeTriggers.has(triggerKey)) {
      return null;
    }

    const nowMs = Date.now();
    const fastEntry = this.fastMonitoredBots.get(triggerKey);
    const isActiveUnverified =
      Boolean(fastEntry) &&
      fastEntry!.expiresAtMs > nowMs &&
      !fastEntry!.isVerified &&
      !fastEntry!.isTrusted;

    // Record strike timestamp in RAM (zero SQLite query!)
    const windowMs = 60_000;
    const strikes = (this.fastBotStrikeTimestamps.get(triggerKey) ?? []).filter(
      (ts) => nowMs - ts <= windowMs,
    );
    strikes.push(nowMs);
    this.fastBotStrikeTimestamps.set(triggerKey, strikes);

    const isImmediateUnverifiedDelete =
      isActiveUnverified && FIRST_STRIKE_ACTIONS.has(actionType);
    const isAbusiveImmediate = Boolean(abusiveReason);
    const exceededFastThreshold = strikes.length >= 2;

    if (!isAbusiveImmediate && !isImmediateUnverifiedDelete && !exceededFastThreshold) {
      return null;
    }

    const reason = abusiveReason
      ? `Malicious bot activity (${abusiveReason}) by ${formatUserIdentity(actorId, actorUsername)}`
      : isImmediateUnverifiedDelete
        ? `Zero-tolerance unverified bot ${actionType} (strike 1) by ${formatUserIdentity(actorId, actorUsername)}`
        : `Bot destructive threshold exceeded (${strikes.length}/2 in 60s) by ${formatUserIdentity(actorId, actorUsername)}`;

    this.activeTriggers.add(triggerKey);
    const actionsTaken: string[] = [];
    const failures: ActionFailure[] = [];

    const botMe = guild.members.me ?? null;
    const botMember = guild.members.cache.get(actorId) ?? null;

    // Fire bot ban SYNCHRONOUSLY with ZERO awaits!
    let botBanPromise: Promise<void> | null = null;
    const canBanDirectly =
      !botMe || botMe.permissions.has(PermissionFlagsBits.BanMembers);

    if (botMember && (!botMe || checkMemberActionability(guild, botMe, botMember, 'ban').allowed)) {
      botBanPromise = runWithRetry(
        () => botMember.ban({ reason: `BRAF-RP Instant Ban: ${reason}` }),
        { context: 'instant_ban_malicious_bot', maxAttempts: 2, baseDelayMs: 60 },
      )
        .then(() => {
          actionsTaken.push(`Banned malicious bot ${formatUserIdentity(actorId, actorUsername)}`);
        })
        .catch((error) => {
          failures.push(
            toFailure(
              'bot',
              actorId,
              actorUsername,
              'ban_malicious_bot',
              error instanceof Error ? error.message : String(error),
            ),
          );
        });
    } else if (canBanDirectly && typeof guild.members.ban === 'function') {
      botBanPromise = runWithRetry(
        () =>
          guild.members.ban(actorId, {
            reason: `BRAF-RP Instant Ban: ${reason}`,
          }),
        { context: 'instant_ban_malicious_bot_by_id', maxAttempts: 2, baseDelayMs: 60 },
      )
        .then(() => {
          actionsTaken.push(`Banned malicious bot ${formatUserIdentity(actorId, actorUsername)}`);
        })
        .catch((error) => {
          failures.push(
            toFailure(
              'bot',
              actorId,
              actorUsername,
              'ban_malicious_bot',
              error instanceof Error ? error.message : String(error),
            ),
          );
        });
    }

    // Simultaneously fire adder ban when cached in RAM and not owner/self/trusted!
    let adderBanPromise: Promise<void> | null = null;
    const adderId =
      fastEntry && fastEntry.adderId !== 'unknown' ? fastEntry.adderId : null;
    const adderUsername =
      fastEntry && fastEntry.adderUsername !== 'unknown' ? fastEntry.adderUsername : 'unknown';

    if (
      adderId &&
      adderId !== guild.ownerId &&
      adderId !== guild.client.user?.id &&
      !this.db.isTrustedEntity(guild.id, adderId, 'user')
    ) {
      const adderDedupeKey = `${guild.id}:${actorId}:${adderId}`;
      const lastHandled = this.handledAdders.get(adderDedupeKey) ?? 0;
      if (nowMs - lastHandled >= ADDER_BAN_DEDUPE_MS) {
        this.handledAdders.set(adderDedupeKey, nowMs);
        const adderMember = guild.members.cache.get(adderId) ?? null;
        if (
          adderMember &&
          (!botMe || checkMemberActionability(guild, botMe, adderMember, 'ban').allowed)
        ) {
          adderBanPromise = runWithRetry(
            () =>
              adderMember.ban({
                reason: `BRAF-RP: Added raiding bot ${formatUserIdentity(actorId, actorUsername)} — ${reason}`,
              }),
            { context: 'instant_ban_bot_adder', maxAttempts: 2, baseDelayMs: 60 },
          )
            .then(() => {
              actionsTaken.push(`Banned raiding bot adder ${formatUserIdentity(adderId, adderUsername)}`);
            })
            .catch((error) => {
              failures.push(
                toFailure(
                  'user',
                  adderId,
                  adderUsername,
                  'ban_bot_adder',
                  error instanceof Error ? error.message : String(error),
                ),
              );
            });
        } else if (canBanDirectly && typeof guild.members.ban === 'function') {
          adderBanPromise = runWithRetry(
            () =>
              guild.members.ban(adderId, {
                reason: `BRAF-RP: Added raiding bot ${formatUserIdentity(actorId, actorUsername)} — ${reason}`,
              }),
            { context: 'instant_ban_bot_adder_by_id', maxAttempts: 2, baseDelayMs: 60 },
          )
            .then(() => {
              actionsTaken.push(`Banned raiding bot adder ${formatUserIdentity(adderId, adderUsername)}`);
            })
            .catch((error) => {
              failures.push(
                toFailure(
                  'user',
                  adderId,
                  adderUsername,
                  'ban_bot_adder',
                  error instanceof Error ? error.message : String(error),
                ),
              );
            });
        }
      }
    }

    const dispatchUs = Number(process.hrtime.bigint() - startNs) / 1000;
    const monitored: MonitoredBotRecord | null = fastEntry
      ? {
          guildId: guild.id,
          botId: fastEntry.botId,
          botUsername: fastEntry.botUsername,
          adderId: fastEntry.adderId,
          adderUsername: fastEntry.adderUsername,
          isVerified: fastEntry.isVerified,
          isTrusted: fastEntry.isTrusted,
          monitorUntil: new Date(fastEntry.expiresAtMs).toISOString(),
          createdAt: new Date(nowMs).toISOString(),
        }
      : null;

    return {
      dispatched: botBanPromise !== null || adderBanPromise !== null,
      dispatchUs,
      reason,
      botBanPromise,
      adderBanPromise,
      actionsTaken,
      failures,
      monitored,
      adderId,
      adderUsername: adderId ? adderUsername : null,
    };
  }

  public async finalizeFastBanDispatch(
    guild: Guild,
    actorId: string,
    actorUsername: string,
    dispatch: FastBanDispatchResult,
    windowMs = 60_000,
  ): Promise<void> {
    const triggerKey = `${guild.id}:${actorId}`;
    try {
      logger.error(
        {
          guildId: guild.id,
          bot: formatUserIdentity(actorId, actorUsername),
          dispatchUs: Number(dispatch.dispatchUs.toFixed(1)),
          reason: dispatch.reason,
        },
        'Instant zero-await ban dispatched from Gateway audit event',
      );

      if (this.lockdownService.isLockedOrTransitioning(guild.id)) {
        await Promise.all([
          dispatch.botBanPromise ?? Promise.resolve(),
          dispatch.adderBanPromise ?? Promise.resolve(),
        ]);
        const existingLockdown = this.db.getLockdownState(guild.id);
        await sendOwnerDmReport(guild, {
          title: `Raiding Bot During Active Lockdown [${existingLockdown?.incidentId ?? 'active-lockdown'}]`,
          severity: 'CRITICAL',
          dedupeKey: `active_lockdown_bot:${existingLockdown?.incidentId ?? 'active'}:${actorId}`,
          cooldownMs: 5 * 60_000,
          description:
            `A raiding bot acted during an active lockdown on **${sanitizeDiscordText(guild.name, 80)}**.\n` +
            `Local dispatch latency: **${dispatch.dispatchUs.toFixed(0)}µs** (${(dispatch.dispatchUs / 1000).toFixed(3)}ms).\n` +
            `${sanitizeDiscordText(dispatch.reason, 400)}`,
          fields: [
            {
              name: 'Enforcement Action',
              value: dispatch.actionsTaken.join('\n') || 'Review Platform Limits & Failures below.',
              inline: false,
            },
          ],
          failures: dispatch.failures,
        }).catch(() => undefined);
        return;
      }

      const earliestActionMs = this.db.getEarliestRecentActionTimestamp(guild.id, actorId, windowMs);
      await this.lockdownService.activateLockdown({
        guild,
        reason: dispatch.reason,
        incidentType: 'MALICIOUS_BOT',
        triggeredBy: { id: actorId, username: actorUsername },
        botIdToRemoveFirst: { id: actorId, username: actorUsername },
        preDispatchedBotBan: dispatch.botBanPromise,
        preDispatchedAdderBan: dispatch.adderBanPromise,
        preDispatchedActions: dispatch.actionsTaken,
        preDispatchedFailures: dispatch.failures,
        dispatchUs: dispatch.dispatchUs,
        incidentWindowStartMs: earliestActionMs,
      });

      if (dispatch.adderId) {
        await sendOwnerDmReport(guild, {
          title: 'Raiding Bot Adder',
          severity: 'CRITICAL',
          dedupeKey: `raiding_bot_adder:${actorId}:${dispatch.adderId}`,
          cooldownMs: 10 * 60_000,
          description:
            `Malicious bot **${formatUserIdentity(actorId, actorUsername)}** triggered automated defense on **${sanitizeDiscordText(guild.name, 80)}**.\n` +
            `Identified inviter: **${formatUserIdentity(dispatch.adderId, dispatch.adderUsername ?? 'unknown')}**.\n` +
            `Local dispatch latency: **${dispatch.dispatchUs.toFixed(0)}µs** (${(dispatch.dispatchUs / 1000).toFixed(3)}ms).`,
          fields: [
            {
              name: 'Enforcement Action',
              value: dispatch.actionsTaken.join('\n') || 'Action failed; review Platform Limits & Failures below.',
              inline: false,
            },
            {
              name: 'Trigger Reason',
              value: sanitizeDiscordText(dispatch.reason, 400),
              inline: false,
            },
          ],
          failures: dispatch.failures,
        }).catch(() => undefined);
      }
    } finally {
      this.activeTriggers.delete(triggerKey);
    }
  }

  public async handleBotJoin(member: GuildMember): Promise<void> {
    if (!member.user.bot) {
      return;
    }

    const guild = member.guild;
    const botId = member.id;
    const botUsername = member.user.username;

    // Check flags synchronously first; only hit REST if user flags are missing
    const fetchedUser =
      member.user.flags !== null && member.user.flags !== undefined
        ? member.user
        : await member.user.fetch(true).catch(() => member.user);
    const isVerified = fetchedUser.flags?.has(UserFlags.VerifiedBot) ?? false;
    const isTrusted = this.db.isTrustedEntity(guild.id, botId, 'bot');
    const config = this.db.getGuildConfig(guild.id);
    const monitorUntil = new Date(
      Date.now() + config.unverifiedBotMonitorHours * 3600_000,
    ).toISOString();

    // IMMEDIATELY record unverified/untrusted bots in RAM + SQLite BEFORE audit log or web lookup
    // so a raid bot that starts nuking within milliseconds of joining is stopped on strike 1.
    if (!isVerified && !isTrusted) {
      this.registerFastMonitoredBot({
        guildId: guild.id,
        botId,
        botUsername,
        adderId: 'unknown',
        adderUsername: 'unknown',
        isVerified,
        isTrusted,
        monitorHours: config.unverifiedBotMonitorHours,
      });
      this.db.upsertMonitoredBot({
        guildId: guild.id,
        botId,
        botUsername,
        adderId: 'unknown',
        adderUsername: 'unknown',
        isVerified,
        isTrusted,
        monitorUntil,
      });
    }

    // Find who added the bot from audit logs
    const adder = await this.auditLogService.findActorForEvent({
      guild,
      action: AuditLogEvent.BotAdd,
      targetId: botId,
      maxAgeMs: 60_000,
      preferUnfiltered: true,
    });

    const adderId = adder?.executorId ?? 'unknown';
    const adderUsername = adder?.executorUsername ?? 'unknown';

    if (!isVerified && !isTrusted && adder) {
      this.registerFastMonitoredBot({
        guildId: guild.id,
        botId,
        botUsername,
        adderId,
        adderUsername,
        isVerified,
        isTrusted,
        monitorHours: config.unverifiedBotMonitorHours,
      });
      this.db.upsertMonitoredBot({
        guildId: guild.id,
        botId,
        botUsername,
        adderId,
        adderUsername,
        isVerified,
        isTrusted,
        monitorUntil,
      });
    }

    // Run hardened whole-internet advisory lookup (after monitoring is already active!)
    const lookup = await this.advisoryLookup({
      botId,
      botUsername,
      discordVerifiedFlag: isVerified,
      inTrustedBotsList: isTrusted,
    });

    const incidentId = `BOT-${crypto.randomUUID().slice(0, 8).toUpperCase()}`;
    const sourceLines = lookup.sources.map(
      (s) =>
        `• **${s.source}**: ${s.ok ? (s.found ? 'MATCH' : 'No match') : 'Unavailable'} — ${s.summary}${s.error ? ` (${s.error})` : ''}`,
    );

    const signalSummary =
      `Known bot directories: ${lookup.signals.directoryMatches.length > 0 ? lookup.signals.directoryMatches.join(', ') : 'none'}\n` +
      `Distinct mention sources: ${lookup.signals.mentionSourcesCount}\n` +
      `Risk keywords near bot name/ID: ${lookup.signals.riskKeywordsNearTarget.length > 0 ? lookup.signals.riskKeywordsNearTarget.join(', ') : 'none'}\n` +
      `Result pages fetched: ${lookup.signals.pagesFetched} (blocked/failed: ${lookup.signals.pagesBlockedOrFailed})`;

    const highRiskPerms: string[] = [];
    if (!isVerified && !isTrusted) {
      if (member.permissions?.has(PermissionFlagsBits.Administrator)) highRiskPerms.push('Administrator');
      if (member.permissions?.has(PermissionFlagsBits.ManageChannels)) highRiskPerms.push('ManageChannels');
      if (member.permissions?.has(PermissionFlagsBits.ManageRoles)) highRiskPerms.push('ManageRoles');
      if (member.permissions?.has(PermissionFlagsBits.BanMembers)) highRiskPerms.push('BanMembers');
    }

    const monitoringPolicy = isVerified
      ? 'Verified by Discord. Routine monitoring is relaxed, but bot remains subject to destructive-action limits.'
      : isTrusted
        ? 'On owner trusted-bots list. Routine monitoring is reduced, but bot remains subject to destructive-action limits.'
        : `Unverified & Untrusted: Immediate zero-tolerance monitoring active for ${config.unverifiedBotMonitorHours}h. First channel/role delete, kick, or ban triggers an instant ban on both the bot and adder (${formatUserIdentity(adderId, adderUsername)}).` +
          (highRiskPerms.length > 0
            ? `\nRisk advisory: Granted ${highRiskPerms.join(', ')}. Because Discord network round-trips allow parallel deletes already in flight to complete before any bot's ban arrives, restrict destructive permissions for untrusted bots.`
            : '');

    this.db.saveIncident({
      id: incidentId,
      guildId: guild.id,
      type: 'BOT_JOIN',
      severity: !isVerified && !isTrusted ? 'HIGH' : 'INFO',
      summary: `Bot joined: ${formatUserIdentity(botId, botUsername)} added by ${formatUserIdentity(adderId, adderUsername)} (verified=${String(isVerified)}, trusted=${String(isTrusted)})`,
      details: {
        botId,
        botUsername,
        adderId,
        adderUsername,
        isVerified,
        isTrusted,
        lookup,
      },
      actionsTaken: [monitoringPolicy],
      failures: [],
      createdAt: new Date().toISOString(),
    });

    await sendOwnerDmReport(guild, {
      title: `${!isVerified && !isTrusted ? 'Unverified Bot Joined' : 'Bot Joined'} [${incidentId}]`,
      severity: !isVerified && !isTrusted ? 'HIGH' : 'INFO',
      dedupeKey: `bot_join:${botId}`,
      cooldownMs: 5 * 60_000,
      description:
        `A bot account joined **${sanitizeDiscordText(guild.name, 80)}**.\n` +
        `${lookup.advisoryOnlyNotice}`,
      fields: [
        {
          name: 'Bot Identity',
          value: `${formatUserIdentity(botId, botUsername)}\nAccount created: ${lookup.accountCreatedAt} (${lookup.accountAgeDays}d old${lookup.isNewBot ? ' — recently created' : ''})`,
          inline: false,
        },
        {
          name: 'Added By',
          value: formatUserIdentity(adderId, adderUsername),
          inline: true,
        },
        {
          name: 'Verification Status',
          value: `Discord Verified: ${isVerified ? 'Yes' : 'No'}\nTrusted List: ${isTrusted ? 'Yes' : 'No'}`,
          inline: true,
        },
        {
          name: 'Monitoring Policy',
          value: monitoringPolicy,
          inline: false,
        },
        {
          name: 'Advisory Signals',
          value: sanitizeDiscordText(signalSummary, 1000),
          inline: false,
        },
        {
          name: 'External Lookup Summary',
          value: sourceLines.join('\n').slice(0, 1000) || 'No external sources returned data.',
          inline: false,
        },
      ],
    });
  }

  public async handleGuildIntegrationsUpdate(guild: Guild): Promise<void> {
    const entries = await this.auditLogService.fetchRecentIntegrationCreates(guild, 10);
    for (const entry of entries) {
      const saved = this.db.recordGuildIntegration({
        guildId: guild.id,
        integrationId: entry.integrationId,
        appId: entry.appId,
        integrationName: entry.integrationName,
        installerId: entry.installerId,
        installerUsername: entry.installerUsername,
        auditLogId: entry.auditLogId,
      });

      if (!saved.inserted) {
        continue;
      }

      const botMember = entry.appId
        ? await guild.members.fetch(entry.appId).catch(() => null)
        : null;
      const isAlsoBotMember = Boolean(botMember?.user?.bot);

      const installerText =
        entry.installerId
          ? formatUserIdentity(entry.installerId, entry.installerUsername ?? 'unknown')
          : 'Unknown (could not be resolved from audit log)';

      const incidentId = `INT-${crypto.randomUUID().slice(0, 8).toUpperCase()}`;
      this.db.saveIncident({
        id: incidentId,
        guildId: guild.id,
        type: 'GUILD_APP_INSTALL',
        severity: 'HIGH',
        summary: `New guild app/integration installed: ${sanitizeDiscordText(entry.integrationName, 60)} (app=${entry.appId ?? 'unknown'}) by ${installerText}`,
        details: {
          integrationId: entry.integrationId,
          appId: entry.appId,
          integrationName: entry.integrationName,
          installerId: entry.installerId,
          installerUsername: entry.installerUsername,
          auditLogId: entry.auditLogId,
          isAlsoBotMember,
        },
        actionsTaken: [
          'Recorded installer mapping in SQLite for future guild-installed app raid attribution.',
          ...(isAlsoBotMember
            ? ['App is also a bot member of the server; Module 2 monitoring & limits apply.']
            : ['Commands-only/server integration monitored under Module 1 burst rules.']),
        ],
        failures: [],
        createdAt: new Date().toISOString(),
      });

      const isRecentInstall =
        typeof entry.createdTimestamp === 'number' &&
        Date.now() - entry.createdTimestamp <= 2 * 60_000;
      const ownBotName = guild.client.user?.username?.trim().toLowerCase() ?? '';
      const isSelfIntegration =
        (entry.appId && entry.appId === guild.client.user?.id) ||
        (ownBotName.length > 0 && entry.integrationName.trim().toLowerCase() === ownBotName);

      // Historical audit-log entries and self-installs are stored in SQLite for attribution
      // but must NEVER flood the owner's DMs on reconnect or during a raid.
      if (!isRecentInstall || isSelfIntegration) {
        continue;
      }

      await sendOwnerDmReport(guild, {
        title: `New Server App / Integration Installed [${incidentId}]`,
        severity: 'HIGH',
        dedupeKey: `guild_app_install:${entry.integrationName.trim().toLowerCase()}:${entry.installerId ?? 'unknown'}`,
        cooldownMs: 10 * 60_000,
        description:
          `A new integration was installed on **${sanitizeDiscordText(guild.name, 80)}**.\n` +
          (isAlsoBotMember
            ? 'This application is also present as a bot member and is monitored under Module 2 policies.'
            : 'This commands-only or server integration is monitored under Module 1 burst limits.'),
        fields: [
          {
            name: 'Integration Details',
            value:
              `Name: ${sanitizeDiscordText(entry.integrationName, 80)}\n` +
              `Integration ID: ${entry.integrationId}\n` +
              `Application ID: ${entry.appId ?? 'Unavailable'}`,
            inline: false,
          },
          {
            name: 'Installed By',
            value: installerText,
            inline: true,
          },
          {
            name: 'Audit Log Reference',
            value: entry.auditLogId,
            inline: true,
          },
        ],
      });
    }
  }

  public async recordAndEvaluateBotOrAdderAction(params: {
    guild: Guild;
    actorId: string;
    actorUsername: string;
    actorIsBot: boolean;
    actionType:
      | 'channel_create'
      | 'channel_delete'
      | 'channel_update'
      | 'role_create'
      | 'role_delete'
      | 'role_update'
      | 'guild_update'
      | 'member_kick'
      | 'member_ban';
    targetId: string;
    targetName: string;
    auditLogId?: string | null;
    isDestructive: boolean;
    abusiveReason?: string | null;
  }): Promise<void> {
    const { guild, actorId, actorUsername, actorIsBot } = params;
    if (actorId === guild.client.user?.id || actorId === guild.ownerId) {
      return;
    }

    const config = this.db.getGuildConfig(guild.id);
    const monitored = this.db.getActiveMonitoredBotByActor(guild.id, actorId);

    // Helper for owner DM report on monitored activity (never blocks bot ban/lockdown!)
    const sendMonitoredDm = (): Promise<unknown> | void => {
      if (!monitored) return;
      const roleLabel = actorId === monitored.botId ? 'Unverified Bot' : 'Bot Adder';
      logger.info(
        {
          guildId: guild.id,
          roleLabel,
          actor: formatUserIdentity(actorId, actorUsername),
          actionType: params.actionType,
          targetName: params.targetName,
        },
        'Monitored bot/adder activity recorded',
      );

      return sendOwnerDmReport(guild, {
        title: `Monitored ${roleLabel} Activity`,
        severity: params.isDestructive || params.abusiveReason ? 'HIGH' : 'INFO',
        dedupeKey: `monitored_activity:${roleLabel}:${actorId}`,
        cooldownMs: 5 * 60_000,
        description:
          `${roleLabel} **${formatUserIdentity(actorId, actorUsername)}** performed \`${params.actionType}\` on **${sanitizeDiscordText(params.targetName, 80)}** (${params.targetId}).` +
          (params.abusiveReason ? `\nRisk indicator: ${params.abusiveReason}` : ''),
        fields: [
          {
            name: 'Monitored Pair',
            value: `Bot: ${formatUserIdentity(monitored.botId, monitored.botUsername)}\nAdded by: ${formatUserIdentity(monitored.adderId, monitored.adderUsername)}`,
            inline: false,
          },
        ],
      }).catch(() => undefined);
    };

    // 1. Human monitored adder: only report to owner DM (never auto-ban/kick/strip adder for adding alone)
    if (!actorIsBot) {
      await sendMonitoredDm();
      return;
    }

    // 2. Enforce destructive-action limit for ALL bots FIRST — before any DM round-trip!
    if (!params.isDestructive && !params.abusiveReason) {
      void sendMonitoredDm();
      return;
    }

    const windowMs = config.botDestructiveWindowSec * 1000;
    const recentCount = this.db.countRecentActions(guild.id, actorId, windowMs);

    const isAbusiveImmediate = Boolean(params.abusiveReason);
    const exceededLimit = recentCount >= config.botDestructiveThreshold;

    if (!isAbusiveImmediate && !exceededLimit) {
      void sendMonitoredDm();
      return;
    }

    const triggerKey = `${guild.id}:${actorId}`;
    if (this.activeTriggers.has(triggerKey)) {
      return;
    }
    this.activeTriggers.add(triggerKey);

    try {
      // Check cache synchronously first — never waste an HTTP GET before banning a raid bot
      const botMember = guild.members.cache.get(actorId) ?? null;
      const reason = params.abusiveReason
        ? `Malicious bot activity (${params.abusiveReason}) by ${formatUserIdentity(actorId, actorUsername)}`
        : `Bot destructive threshold exceeded (${recentCount}/${config.botDestructiveThreshold} in ${config.botDestructiveWindowSec}s) by ${formatUserIdentity(actorId, actorUsername)}`;

      if (this.lockdownService.isLockedOrTransitioning(guild.id)) {
        const existingLockdown = this.db.getLockdownState(guild.id);
        await this.banRaidingBotDuringLockdown({
          guild,
          botId: actorId,
          botUsername: actorUsername,
          botMember,
          reason,
          incidentId: existingLockdown?.incidentId ?? 'active-lockdown',
        });
        await this.banBotAdder({
          guild,
          botId: actorId,
          botUsername: actorUsername,
          reason,
          monitored,
        });
        return;
      }

      logger.error(
        {
          guildId: guild.id,
          bot: formatUserIdentity(actorId, actorUsername),
          reason,
        },
        'Triggering malicious bot removal and lockdown',
      );

      const earliestActionMs = this.db.getEarliestRecentActionTimestamp(guild.id, actorId, windowMs);
      let deferredAdderDm: Promise<unknown> | null = null;

      await this.lockdownService.activateLockdown({
        guild,
        reason,
        incidentType: 'MALICIOUS_BOT',
        triggeredBy: { id: actorId, username: actorUsername },
        botToRemoveFirst: botMember,
        botIdToRemoveFirst: { id: actorId, username: actorUsername },
        // Ban adder concurrently with bot ban; defer DM await so DM latency NEVER delays lockdown!
        onBotRemovedFirst: async () => {
          const result = await this.banBotAdder({
            guild,
            botId: actorId,
            botUsername: actorUsername,
            reason,
            monitored,
          });
          deferredAdderDm = result.dmPromise;
        },
        incidentWindowStartMs: earliestActionMs,
      });

      if (deferredAdderDm !== null) {
        await deferredAdderDm;
      }
    } finally {
      this.activeTriggers.delete(triggerKey);
    }
  }

  private async banRaidingBotDuringLockdown(params: {
    guild: Guild;
    botId: string;
    botUsername: string;
    botMember: GuildMember | null;
    reason: string;
    incidentId: string;
  }): Promise<void> {
    const { guild, botId, botUsername, botMember, reason, incidentId } = params;
    const actionsTaken: string[] = [];
    const failures: ActionFailure[] = [];

    const botMe =
      guild.members.me ??
      (await runWithRetry(() => guild.members.fetchMe(), {
        context: 'lockdown_active_bot_fetch_me',
      }));

    if (botMember) {
      const check = checkMemberActionability(guild, botMe, botMember, 'ban');
      if (check.allowed) {
        if (this.dryRun) {
          actionsTaken.push(`[DRY RUN] WOULD BAN raiding bot ${formatUserIdentity(botId, botUsername)}`);
        } else {
          try {
            await runWithRetry(
              () => botMember.ban({ reason: `BRAF-RP Lockdown (${incidentId}): ${reason}` }),
              { context: 'lockdown_active_ban_bot', maxAttempts: 2, baseDelayMs: 120 },
            );
            actionsTaken.push(`Banned raiding bot ${formatUserIdentity(botId, botUsername)}`);
          } catch (error) {
            failures.push(
              toFailure('bot', botId, botUsername, 'ban_raiding_bot', error instanceof Error ? error.message : String(error)),
            );
          }
        }
      } else {
        failures.push(
          toFailure('bot', botId, botUsername, 'ban_raiding_bot', check.reason ?? 'Blocked by Discord hierarchy'),
        );
      }
    } else if (
      botId !== guild.ownerId &&
      botId !== botMe.id &&
      botMe.permissions.has(PermissionFlagsBits.BanMembers) &&
      typeof guild.members.ban === 'function'
    ) {
      if (this.dryRun) {
        actionsTaken.push(`[DRY RUN] WOULD BAN raiding bot ${formatUserIdentity(botId, botUsername)}`);
      } else {
        try {
          await runWithRetry(
            () => guild.members.ban(botId, { reason: `BRAF-RP Lockdown (${incidentId}): ${reason}` }),
            { context: 'lockdown_active_ban_bot_by_id', maxAttempts: 2, baseDelayMs: 120 },
          );
          actionsTaken.push(`Banned raiding bot ${formatUserIdentity(botId, botUsername)}`);
        } catch (error) {
          failures.push(
            toFailure('bot', botId, botUsername, 'ban_raiding_bot', error instanceof Error ? error.message : String(error)),
          );
        }
      }
    }

    await sendOwnerDmReport(guild, {
      title: `${this.dryRun ? '[DRY RUN] ' : ''}Raiding Bot During Active Lockdown [${incidentId}]`,
      severity: 'CRITICAL',
      dedupeKey: `active_lockdown_bot:${incidentId}:${botId}`,
      cooldownMs: 5 * 60_000,
      description:
        `A raiding bot acted while lockdown **${incidentId}** was already active on **${sanitizeDiscordText(guild.name, 80)}**.\n` +
        `${sanitizeDiscordText(reason, 400)}`,
      fields: [
        {
          name: 'Bot Action',
          value: actionsTaken.join('\n') || 'Failed to ban (see failures)',
          inline: false,
        },
      ],
      failures,
    }).catch(() => undefined);
  }

  private async banBotAdder(params: {
    guild: Guild;
    botId: string;
    botUsername: string;
    reason: string;
    monitored: MonitoredBotRecord | null;
  }): Promise<{ dmPromise: Promise<unknown> | null }> {
    const { guild, botId, botUsername, reason, monitored } = params;

    let adderId: string | null =
      monitored && monitored.botId === botId && monitored.adderId !== 'unknown'
        ? monitored.adderId
        : null;
    let adderUsername: string =
      monitored && monitored.botId === botId && monitored.adderUsername !== 'unknown'
        ? monitored.adderUsername
        : 'unknown';

    if (!adderId) {
      // Use a typed BotAdd lookup so channel/role delete spam doesn't push BotAdd out of an unfiltered log
      const resolved = await this.auditLogService.findActorForEvent({
        guild,
        action: AuditLogEvent.BotAdd,
        targetId: botId,
        maxAgeMs: 365 * 86_400_000,
        retryAttempts: 1,
        preferUnfiltered: false,
      });
      if (resolved) {
        adderId = resolved.executorId;
        adderUsername = resolved.executorUsername;
      }
    }

    if (!adderId) {
      return { dmPromise: null };
    }

    const dedupeKey = `${guild.id}:${botId}:${adderId}`;
    const lastHandled = this.handledAdders.get(dedupeKey) ?? 0;
    const now = Date.now();
    if (now - lastHandled < ADDER_BAN_DEDUPE_MS) {
      return { dmPromise: null };
    }
    this.handledAdders.set(dedupeKey, now);

    if (adderId === guild.client.user?.id) {
      return { dmPromise: null };
    }

    const actionsTaken: string[] = [];
    const failures: ActionFailure[] = [];

    if (adderId === guild.ownerId) {
      actionsTaken.push(
        `Did NOT ban ${formatUserIdentity(adderId, adderUsername)}: server owner is never banned.`,
      );
    } else if (this.db.isTrustedEntity(guild.id, adderId, 'user')) {
      actionsTaken.push(
        `Did NOT ban ${formatUserIdentity(adderId, adderUsername)}: user is on the trusted-users list.`,
      );
    } else {
      const botMe =
        guild.members.me ??
        (await runWithRetry(() => guild.members.fetchMe(), {
          context: 'ban_adder_fetch_me',
        }));
      const adderMember = guild.members.cache.get(adderId) ?? null;

      if (adderMember) {
        const check = checkMemberActionability(guild, botMe, adderMember, 'ban');
        if (check.allowed) {
          if (this.dryRun) {
            actionsTaken.push(
              `[DRY RUN] WOULD BAN raiding bot adder ${formatUserIdentity(adderId, adderUsername)}`,
            );
          } else {
            try {
              await runWithRetry(
                () =>
                  adderMember.ban({
                    reason: `BRAF-RP: Added raiding bot ${formatUserIdentity(botId, botUsername)} — ${reason}`,
                  }),
                { context: 'ban_raiding_bot_adder', maxAttempts: 2, baseDelayMs: 120 },
              );
              actionsTaken.push(`BANNED raiding bot adder ${formatUserIdentity(adderId, adderUsername)}`);
            } catch (error) {
              failures.push(
                toFailure(
                  'user',
                  adderId,
                  adderUsername,
                  'ban_bot_adder',
                  error instanceof Error ? error.message : String(error),
                ),
              );
            }
          }
        } else {
          failures.push(
            toFailure(
              'user',
              adderId,
              adderUsername,
              'ban_bot_adder',
              check.reason ?? 'Blocked by Discord hierarchy',
            ),
          );
        }
      } else if (
        botMe.permissions.has(PermissionFlagsBits.BanMembers) &&
        typeof guild.members.ban === 'function'
      ) {
        if (this.dryRun) {
          actionsTaken.push(
            `[DRY RUN] WOULD BAN raiding bot adder ${formatUserIdentity(adderId, adderUsername)}`,
          );
        } else {
          try {
            await runWithRetry(
              () =>
                guild.members.ban(adderId, {
                  reason: `BRAF-RP: Added raiding bot ${formatUserIdentity(botId, botUsername)} — ${reason}`,
                }),
              { context: 'ban_raiding_bot_adder_by_id', maxAttempts: 2, baseDelayMs: 120 },
            );
            actionsTaken.push(`BANNED raiding bot adder ${formatUserIdentity(adderId, adderUsername)}`);
          } catch (error) {
            failures.push(
              toFailure(
                'user',
                adderId,
                adderUsername,
                'ban_bot_adder',
                error instanceof Error ? error.message : String(error),
              ),
            );
          }
        }
      } else {
        failures.push(
          toFailure(
            'user',
            adderId,
            adderUsername,
            'ban_bot_adder',
            'BRAF-RP lacks BanMembers permission or direct ban API unavailable.',
          ),
        );
      }
    }

    const dmPromise = sendOwnerDmReport(guild, {
      title: `${this.dryRun ? '[DRY RUN] ' : ''}Raiding Bot Adder`,
      severity: 'CRITICAL',
      dedupeKey: `raiding_bot_adder:${botId}:${adderId}`,
      cooldownMs: 10 * 60_000,
      description:
        `Malicious bot **${formatUserIdentity(botId, botUsername)}** triggered automated defense on **${sanitizeDiscordText(guild.name, 80)}**.\n` +
        `Identified inviter: **${formatUserIdentity(adderId, adderUsername)}**.`,
      fields: [
        {
          name: 'Enforcement Action',
          value: actionsTaken.join('\n') || 'Action failed; review Platform Limits & Failures below.',
          inline: false,
        },
        {
          name: 'Trigger Reason',
          value: sanitizeDiscordText(reason, 400),
          inline: false,
        },
      ],
      failures,
    }).catch(() => undefined);
    return { dmPromise };
  }

  public static isEscalatedDangerousRoleMutation(oldRole: Role, newRole: Role): string | null {
    if (isAbusiveName(newRole.name)) {
      return `Abusive role rename: "${sanitizeDiscordText(newRole.name, 60)}"`;
    }
    const dangerousBits = [
      PermissionFlagsBits.Administrator,
      PermissionFlagsBits.ManageGuild,
      PermissionFlagsBits.ManageChannels,
      PermissionFlagsBits.ManageRoles,
      PermissionFlagsBits.BanMembers,
      PermissionFlagsBits.KickMembers,
    ];
    for (const bit of dangerousBits) {
      if (!oldRole.permissions.has(bit) && newRole.permissions.has(bit)) {
        return `Escalated dangerous permission on role "${sanitizeDiscordText(newRole.name, 50)}"`;
      }
    }
    return null;
  }

  public static isDangerousRoleMutation(oldRole: Role, newRole: Role): string | null {
    const escalated = BotMonitorModule.isEscalatedDangerousRoleMutation(oldRole, newRole);
    if (escalated) {
      return escalated;
    }
    if (oldRole.permissions.bitfield !== newRole.permissions.bitfield) {
      return `Modified permissions on role "${sanitizeDiscordText(newRole.name, 50)}"`;
    }
    return null;
  }
}
