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

export class BotMonitorModule {
  private readonly activeTriggers = new Set<string>();
  private readonly advisoryLookup: typeof runAdvisoryBotLookup;
  private readonly dryRun: boolean;
  private readonly handledAdders = new Map<string, number>();

  constructor(
    private readonly db: RaidDatabase,
    private readonly auditLogService: AuditLogService,
    private readonly lockdownService: LockdownService,
    options: BotMonitorModuleOptions = {},
  ) {
    this.advisoryLookup = options.advisoryLookup ?? runAdvisoryBotLookup;
    this.dryRun = options.dryRun ?? env.DRY_RUN;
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

    // IMMEDIATELY record unverified/untrusted bots BEFORE audit log or web lookup
    // so a raid bot that starts nuking within 1 second of joining is already monitored.
    if (!isVerified && !isTrusted) {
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

    const monitoringPolicy = isVerified
      ? 'Verified by Discord. Routine monitoring is relaxed, but bot remains STRICTLY subject to destructive-action limits.'
      : isTrusted
        ? 'On owner trusted-bots list. Routine monitoring is reduced, but bot remains STRICTLY subject to destructive-action limits.'
        : `UNVERIFIED & UNTRUSTED: High-alert monitoring active for ${config.unverifiedBotMonitorHours}h on BOTH the bot and adder (${formatUserIdentity(adderId, adderUsername)}). Adder is NOT auto-banned/stripped.`;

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
