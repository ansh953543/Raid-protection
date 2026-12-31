import crypto from 'node:crypto';
import {
  AuditLogEvent,
  PermissionFlagsBits,
  UserFlags,
  type Guild,
  type GuildMember,
  type Role,
} from 'discord.js';
import type { RaidDatabase } from '../db/database.js';
import { runAdvisoryBotLookup } from '../services/advisoryLookup.js';
import type { AuditLogService } from '../services/auditLogService.js';
import type { LockdownService } from '../services/lockdownService.js';
import { sendOwnerDmReport } from '../services/ownerNotifier.js';
import {
  checkMemberActionability,
  formatUserIdentity,
  isAbusiveName,
  sanitizeDiscordText,
  toFailure,
} from '../services/safetyChecks.js';
import { env } from '../config/env.js';
import { runWithRetry } from '../services/rateLimiter.js';
import type { ActionFailure } from '../types/raid.js';
import { logger } from '../utils/logger.js';

export interface BotMonitorModuleOptions {
  advisoryLookup?: typeof runAdvisoryBotLookup;
  dryRun?: boolean;
}

// Stops the queued events of one raid from banning and reporting the same adder repeatedly.
const ADDER_BAN_DEDUPE_MS = 60_000;
// Late events from a bot that is already banned are ignored for this long.
const REMOVED_BOT_QUIET_MS = 60_000;

export class BotMonitorModule {
  private readonly activeTriggers = new Set<string>();
  private readonly advisoryLookup: typeof runAdvisoryBotLookup;
  private readonly dryRun: boolean;
  private readonly handledAdders = new Map<string, number>();
  private readonly handledActions = new Set<string>();
  private readonly removedBots = new Map<string, number>();
  private readonly seenAdders = new Map<string, { id: string; username: string }>();

  constructor(
    private readonly db: RaidDatabase,
    private readonly auditLogService: AuditLogService,
    private readonly lockdownService: LockdownService,
    options: BotMonitorModuleOptions = {},
  ) {
    this.advisoryLookup = options.advisoryLookup ?? runAdvisoryBotLookup;
    this.dryRun = options.dryRun ?? env.DRY_RUN;
  }

  /** Called as soon as Discord reports who added a bot, so no lookup is needed during a raid. */
  public noteBotAdded(guildId: string, botId: string, adder: { id: string; username: string }): void {
    this.seenAdders.set(`${guildId}:${botId}`, adder);
    this.removedBots.delete(`${guildId}:${botId}`);
  }

  public async handleBotJoin(member: GuildMember): Promise<void> {
    if (!member.user.bot) {
      return;
    }

    const guild = member.guild;
    const botId = member.id;
    const botUsername = member.user.username;
    this.removedBots.delete(`${guild.id}:${botId}`);

    // Fetch user flags to accurately check VerifiedBot
    const fetchedUser = await member.user.fetch(true).catch(() => member.user);
    const isVerified = fetchedUser.flags?.has(UserFlags.VerifiedBot) ?? false;
    const isTrusted = this.db.isTrustedEntity(guild.id, botId, 'bot');

    // Find who added the bot from audit logs
    const adder = await this.auditLogService.findActorForEvent({
      guild,
      action: AuditLogEvent.BotAdd,
      targetId: botId,
      maxAgeMs: 60_000,
    });

    const adderId = adder?.executorId ?? 'unknown';
    const adderUsername = adder?.executorUsername ?? 'unknown';

    // Run hardened whole-internet advisory lookup
    const lookup = await this.advisoryLookup({
      botId,
      botUsername,
      discordVerifiedFlag: isVerified,
      inTrustedBotsList: isTrusted,
    });

    const config = this.db.getGuildConfig(guild.id);
    if (!isVerified && !isTrusted) {
      const monitorUntil = new Date(
        Date.now() + config.unverifiedBotMonitorHours * 3600_000,
      ).toISOString();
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
        : `UNVERIFIED & UNTRUSTED: High-alert monitoring active for ${config.unverifiedBotMonitorHours}h on BOTH the bot and adder (${formatUserIdentity(adderId, adderUsername)}). The adder is banned if this bot raids.`;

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

    const lockState = this.db.getLockdownState(guild.id);
    const lockdownWarning =
      lockState && lockState.phase !== 'IDLE'
        ? `\n**The server is still in lockdown (${lockState.incidentId}).** Run \`/raidprotection unlock\` before testing or resuming normal use.`
        : '';

    await sendOwnerDmReport(guild, {
      title: `${!isVerified && !isTrusted ? 'ALERT: Unverified' : 'Notice:'} Bot Joined [${incidentId}]`,
      severity: !isVerified && !isTrusted ? 'HIGH' : 'INFO',
      description:
        `A bot was added to **${sanitizeDiscordText(guild.name, 80)}**.\n` +
        `${lookup.advisoryOnlyNotice}${lockdownWarning}`,
      fields: [
        {
          name: 'Bot Identity',
          value: `${formatUserIdentity(botId, botUsername)}\nCreated: ${lookup.accountCreatedAt} (${lookup.accountAgeDays} day(s) old${lookup.isNewBot ? ' — NEW BOT' : ''})`,
          inline: false,
        },
        {
          name: 'Added By (Audit Log)',
          value: formatUserIdentity(adderId, adderUsername),
          inline: true,
        },
        {
          name: 'Verification & Trust',
          value: `Discord Verified Flag: ${isVerified ? 'YES' : 'NO'}\nOwner Trusted List: ${isTrusted ? 'YES' : 'NO'}`,
          inline: true,
        },
        {
          name: 'Monitoring Policy',
          value: monitoringPolicy,
          inline: false,
        },
        {
          name: 'Advisory Signals (No AI Summary)',
          value: sanitizeDiscordText(signalSummary, 1000),
          inline: false,
        },
        {
          name: 'Advisory Internet Lookup (Untrusted Data)',
          value: sourceLines.join('\n').slice(0, 1000) || 'No sources returned data.',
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

      await sendOwnerDmReport(guild, {
        title: `New Server App / Integration Installed [${incidentId}]`,
        severity: 'HIGH',
        description:
          `A new app or integration was installed in **${sanitizeDiscordText(guild.name, 80)}**.\n` +
          (isAlsoBotMember
            ? 'This app is also a bot member — Module 2 monitoring rules apply as well.'
            : 'Commands-only/server integration — Module 1 burst rules will monitor its commands.'),
        fields: [
          {
            name: 'App / Integration',
            value:
              `Name: ${sanitizeDiscordText(entry.integrationName, 80)}\n` +
              `Integration ID: ${entry.integrationId}\n` +
              `App ID: ${entry.appId ?? 'unknown'}`,
            inline: false,
          },
          {
            name: 'Installed By (Audit Log)',
            value: installerText,
            inline: true,
          },
          {
            name: 'Audit Log ID',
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

    if (Date.now() - (this.removedBots.get(`${guild.id}:${actorId}`) ?? 0) < REMOVED_BOT_QUIET_MS) {
      return;
    }
    // The same action arrives twice: from the live audit log and from its channel/role/member event.
    if (params.auditLogId) {
      const key = `${guild.id}:${params.auditLogId}`;
      if (this.handledActions.has(key)) {
        return;
      }
      this.handledActions.add(key);
      if (this.handledActions.size > 5000) {
        this.handledActions.delete(this.handledActions.values().next().value!);
      }
    }

    const config = this.db.getGuildConfig(guild.id);
    const monitored = this.db.getActiveMonitoredBotByActor(guild.id, actorId);

    // Sent without waiting, so a slow or rate-limited DM never delays the ban below.
    let monitoringReport: Promise<unknown> = Promise.resolve();

    // 1. If actor is a monitored unverified bot OR its adder, send detailed monitoring report to owner
    if (monitored) {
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

      monitoringReport = sendOwnerDmReport(guild, {
        title: `Monitored ${roleLabel} Activity`,
        severity: params.isDestructive || params.abusiveReason ? 'HIGH' : 'INFO',
        description:
          `${roleLabel} **${formatUserIdentity(actorId, actorUsername)}** performed \`${params.actionType}\` on **${sanitizeDiscordText(params.targetName, 80)}** (${params.targetId}).` +
          (params.abusiveReason ? `\nSuspicious signal: ${params.abusiveReason}` : ''),
        fields: [
          {
            name: 'Watched Pair',
            value: `Bot: ${formatUserIdentity(monitored.botId, monitored.botUsername)}\nAdder: ${formatUserIdentity(monitored.adderId, monitored.adderUsername)}`,
            inline: false,
          },
        ],
      });
    }

    try {
      await this.enforceBotLimit(params, config);
    } finally {
      await monitoringReport;
    }
  }

  private async enforceBotLimit(
    params: {
      guild: Guild;
      actorId: string;
      actorUsername: string;
      actorIsBot: boolean;
      isDestructive: boolean;
      abusiveReason?: string | null;
    },
    config: ReturnType<RaidDatabase['getGuildConfig']>,
  ): Promise<void> {
    const { guild, actorId, actorUsername, actorIsBot } = params;

    // 2. Enforce destructive-action limit for ALL bots (even verified and trusted bots!)
    if (!actorIsBot) {
      return;
    }
    if (!params.isDestructive && !params.abusiveReason) {
      return;
    }

    const windowMs = config.botDestructiveWindowSec * 1000;
    const recentCount = this.db.countRecentActions(guild.id, actorId, windowMs);

    const isAbusiveImmediate = Boolean(params.abusiveReason);
    const exceededLimit = recentCount >= config.botDestructiveThreshold;

    if (!isAbusiveImmediate && !exceededLimit) {
      return;
    }

    const triggerKey = `${guild.id}:${actorId}`;
    if (this.activeTriggers.has(triggerKey)) {
      return;
    }
    this.activeTriggers.add(triggerKey);

    try {
      const botMember = await guild.members.fetch(actorId).catch(() => null);
      const reason = params.abusiveReason
        ? `Malicious bot activity (${params.abusiveReason}) by ${formatUserIdentity(actorId, actorUsername)}`
        : `Bot destructive threshold exceeded (${recentCount}/${config.botDestructiveThreshold} in ${config.botDestructiveWindowSec}s) by ${formatUserIdentity(actorId, actorUsername)}`;

      logger.error(
        {
          guildId: guild.id,
          bot: formatUserIdentity(actorId, actorUsername),
          reason,
        },
        'Triggering malicious bot removal and lockdown',
      );

      const earliestActionMs = this.db.getEarliestRecentActionTimestamp(guild.id, actorId, windowMs);

      let adderReport: Promise<unknown> = Promise.resolve();
      await this.lockdownService.activateLockdown({
        guild,
        reason,
        triggeredBy: { id: actorId, username: actorUsername },
        botToRemoveFirst: botMember,
        incidentWindowStartMs: earliestActionMs,
        afterBotRemoved: async (banned) => {
          if (banned) {
            this.removedBots.set(triggerKey, Date.now());
          }
          try {
            ({ report: adderReport } = await this.banBotAdder(guild, actorId, actorUsername, reason));
          } catch (error) {
            logger.error(
              { guildId: guild.id, botId: actorId, err: error instanceof Error ? error.message : String(error) },
              'Failed to handle the adder of a raiding bot',
            );
          }
        },
      });
      await adderReport;
    } finally {
      this.activeTriggers.delete(triggerKey);
    }
  }

  private async findBotAdder(
    guild: Guild,
    botId: string,
  ): Promise<{ id: string; username: string } | null> {
    const seen = this.seenAdders.get(`${guild.id}:${botId}`);
    if (seen) {
      return seen;
    }
    const entry = await this.auditLogService.findActorForEvent({
      guild,
      action: AuditLogEvent.BotAdd,
      targetId: botId,
      maxAgeMs: Number.MAX_SAFE_INTEGER,
      retryAttempts: 1,
    });
    if (entry) {
      return { id: entry.executorId, username: entry.executorUsername };
    }

    // Audit entry no longer among the recent ones: use what was saved when the bot joined.
    const joined = this.db
      .listIncidents(guild.id, 50)
      .find((i) => i.type === 'BOT_JOIN' && i.details['botId'] === botId);
    const id = joined?.details['adderId'];
    if (typeof id !== 'string' || id === 'unknown') {
      return null;
    }
    return { id, username: String(joined?.details['adderUsername'] ?? 'unknown') };
  }

  /**
   * Bans the user who added a raiding bot. The server owner and trusted users are never banned.
   * Returns the pending owner DM wrapped in an object so the caller does not wait on it
   * before starting the lockdown.
   */
  private async banBotAdder(
    guild: Guild,
    botId: string,
    botUsername: string,
    reason: string,
  ): Promise<{ report: Promise<unknown> }> {
    const adder = await this.findBotAdder(guild, botId);
    const dedupeKey = `${guild.id}:${botId}:${adder?.id ?? 'unknown'}`;
    if (Date.now() - (this.handledAdders.get(dedupeKey) ?? 0) < ADDER_BAN_DEDUPE_MS) {
      return { report: Promise.resolve() };
    }
    this.handledAdders.set(dedupeKey, Date.now());

    const incidentId = `ADD-${crypto.randomUUID().slice(0, 8).toUpperCase()}`;
    const bot = formatUserIdentity(botId, botUsername);
    const who = adder ? formatUserIdentity(adder.id, adder.username) : 'unknown';
    const failures: ActionFailure[] = [];
    let outcome = '';
    const fail = (why: string): void => {
      failures.push(
        toFailure('user', adder?.id ?? 'unknown', adder?.username ?? 'unknown', 'ban_bot_adder', why),
      );
      outcome = `Adder NOT banned: ${why}`;
    };

    if (!adder) {
      fail('Could not find who added the bot.');
    } else if (adder.id === guild.ownerId) {
      fail('The server owner added this bot, and Discord does not allow banning the owner.');
    } else if (this.db.isTrustedEntity(guild.id, adder.id, 'user')) {
      fail('They are on your trusted-users list.');
    } else {
      try {
        const me = await guild.members.fetchMe();
        const member = await guild.members.fetch(adder.id).catch(() => null);
        const check = member ? checkMemberActionability(guild, me, member, 'ban') : null;
        if (check && !check.allowed) {
          fail(check.reason ?? 'Blocked by Discord hierarchy');
        } else if (this.dryRun) {
          outcome = `[DRY RUN] WOULD BAN bot adder ${who}`;
        } else {
          await runWithRetry(
            () =>
              guild.members.ban(adder.id, {
                reason: `BRAF-RP [${incidentId}]: added raiding bot ${bot}`,
              }),
            { context: 'ban_bot_adder' },
          );
          outcome = `Banned bot adder ${who}`;
        }
      } catch (error) {
        fail(error instanceof Error ? error.message : String(error));
      }
    }

    this.db.saveIncident({
      id: incidentId,
      guildId: guild.id,
      type: 'BOT_JOIN',
      severity: 'CRITICAL',
      summary: `${outcome} (added raiding bot ${bot})`.slice(0, 300),
      details: { raidingBotId: botId, adderId: adder?.id ?? 'unknown', reason },
      actionsTaken: [outcome],
      failures,
      createdAt: new Date().toISOString(),
    });

    const report = sendOwnerDmReport(guild, {
      title: `Raiding Bot Adder [${incidentId}]`,
      severity: 'CRITICAL',
      description: `${bot} raided the server.\nAdded by: ${who}\n${outcome}`,
      failures,
    });
    return { report };
  }

  public static isDangerousRoleMutation(oldRole: Role, newRole: Role): string | null {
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
    if (oldRole.permissions.bitfield !== newRole.permissions.bitfield) {
      return `Modified permissions on role "${sanitizeDiscordText(newRole.name, 50)}"`;
    }
    return null;
  }
}
