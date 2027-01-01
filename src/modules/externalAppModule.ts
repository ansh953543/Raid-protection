import crypto from 'node:crypto';
import {
  ApplicationIntegrationType,
  type Guild,
  type GuildTextBasedChannel,
  type Message,
} from 'discord.js';
import { env } from '../config/env.js';
import type { RaidDatabase } from '../db/database.js';
import type { AuditLogService } from '../services/auditLogService.js';
import { sendOwnerDmReport } from '../services/ownerNotifier.js';
import { runWithRetry } from '../services/rateLimiter.js';
import {
  checkMemberActionability,
  formatUserIdentity,
  sanitizeDiscordText,
  toFailure,
} from '../services/safetyChecks.js';
import { applyTimeoutWithAdminFallback } from '../services/timeoutService.js';
import type { ActionFailure } from '../types/raid.js';
import { logger } from '../utils/logger.js';

export type AppInstallKind = 'user_install' | 'guild_install';

export interface ExtractedAppInstallInfo {
  isAppInteraction: boolean;
  installKind: AppInstallKind | null;
  isUserInstalledApp: boolean;
  isGuildInstalledApp: boolean;
  installerId: string | null;
  triggererId: string | null;
  triggererUsername: string | null;
  commandName: string | null;
}

interface TrackedAppMessage {
  messageId: string;
  channelId: string;
  appId: string;
  appName: string;
  installKind: AppInstallKind;
  installerId: string | null;
  installerUsername: string | null;
  triggererId: string;
  triggererUsername: string;
  contentHash: string;
  commandName: string | null;
  timestampMs: number;
}

export interface ExternalAppModuleOptions {
  auditLogService?: AuditLogService;
  dryRun?: boolean;
  integrationRetryAttempts?: number;
  integrationRetryDelayMs?: number;
}

const KNOWN_FLOOD_COMMANDS = new Set([
  'troll',
  'flood',
  'flash',
  'spam',
  'nuke',
  'raid',
  'obliterate',
  'roastuser',
  'blame',
  'embed',
  'nitro',
  'say',
]);

const CACHED_INTERACTION_TTL_MS = 60_000;

interface CachedAppInteraction {
  installKind: AppInstallKind;
  installerId: string | null;
  installerUsername: string | null;
  triggererId: string;
  triggererUsername: string;
  timestampMs: number;
}

export class ExternalAppModule {
  // Key: `${guildId}:${appId}:${triggererKey}`
  private readonly recentMessages = new Map<string, TrackedAppMessage[]>();
  // Key: `${guildId}:${appId}` — bridges follow-up webhook messages missing interactionMetadata
  private readonly lastAppInteraction = new Map<string, CachedAppInteraction>();
  private readonly activeEnforcements = new Set<string>();
  private readonly auditLogService: AuditLogService | null;
  private readonly dryRun: boolean;
  private readonly integrationRetryAttempts: number;
  private readonly integrationRetryDelayMs: number;

  constructor(private readonly db: RaidDatabase, options: ExternalAppModuleOptions = {}) {
    this.auditLogService = options.auditLogService ?? null;
    this.dryRun = options.dryRun ?? env.DRY_RUN;
    this.integrationRetryAttempts = options.integrationRetryAttempts ?? 3;
    this.integrationRetryDelayMs = options.integrationRetryDelayMs ?? 450;
  }

  public static extractUserInstallInfo(message: Message): ExtractedAppInstallInfo {
    const rootMeta = message.interactionMetadata;
    if (!rootMeta) {
      return {
        isAppInteraction: false,
        installKind: null,
        isUserInstalledApp: false,
        isGuildInstalledApp: false,
        installerId: null,
        triggererId: null,
        triggererUsername: null,
        commandName: null,
      };
    }

    let userInstallOwnerId: string | null = null;
    let guildInstallOwnerId: string | null = null;
    let triggererId: string | null = rootMeta.user?.id ?? null;
    let triggererUsername: string | null = rootMeta.user?.username ?? null;
    let commandName: string | null = null;

    // Walk triggeringInteractionMetadata chain (component button clicks / follow-ups)
    let current: unknown = rootMeta;
    for (let depth = 0; depth < 4 && current && typeof current === 'object'; depth += 1) {
      const node = current as {
        user?: { id?: string; username?: string };
        commandName?: unknown;
        authorizingIntegrationOwners?: Record<string, string | undefined>;
        triggeringInteractionMetadata?: unknown;
      };
      if (!triggererId && node.user?.id) {
        triggererId = node.user.id;
      }
      if (!triggererUsername && node.user?.username) {
        triggererUsername = node.user.username;
      }
      if (!commandName && typeof node.commandName === 'string') {
        commandName = node.commandName;
      }
      const owners = node.authorizingIntegrationOwners;
      if (owners && typeof owners === 'object') {
        if (!userInstallOwnerId) {
          userInstallOwnerId =
            owners[String(ApplicationIntegrationType.UserInstall)] ?? owners['1'] ?? null;
        }
        if (!guildInstallOwnerId) {
          guildInstallOwnerId =
            owners[String(ApplicationIntegrationType.GuildInstall)] ?? owners['0'] ?? null;
        }
      }
      current = node.triggeringInteractionMetadata ?? null;
    }

    // Prefer user_install whenever a user-install authorizing owner ID is explicitly present.
    const isUserInstalledApp = userInstallOwnerId !== null;
    const isGuildInstalledApp = !isUserInstalledApp && guildInstallOwnerId !== null;
    const hasAppContext =
      isUserInstalledApp ||
      isGuildInstalledApp ||
      Boolean(message.webhookId && message.applicationId);

    const installKind: AppInstallKind | null = isUserInstalledApp
      ? 'user_install'
      : isGuildInstalledApp || hasAppContext
        ? 'guild_install'
        : null;

    return {
      isAppInteraction: installKind !== null,
      installKind,
      isUserInstalledApp,
      isGuildInstalledApp: installKind === 'guild_install',
      // For guild-installed apps, authorizingIntegrationOwners['0'] is the guild ID, NOT the installer user ID.
      installerId: isUserInstalledApp ? userInstallOwnerId : null,
      triggererId,
      triggererUsername,
      commandName,
    };
  }

  public static computeContentFingerprint(message: Message): string {
    const embedSig = message.embeds
      .map((e) => `${e.title ?? ''}|${e.description ?? ''}`)
      .join('||');
    return `${message.content.trim().toLowerCase()}::${embedSig.toLowerCase()}`;
  }

  public async handleMessageCreate(message: Message): Promise<void> {
    if (!message.guild || !message.inGuild()) {
      return;
    }

    const guild = message.guild;
    const nowMs = message.createdTimestamp || Date.now();
    const appId = message.applicationId ?? message.author.id;
    const appName = message.author.username;

    // Never flag BRAF-RP's own messages or owner-trusted bots
    if (
      message.author.id === message.client.user?.id ||
      appId === message.client.user?.id ||
      this.db.isTrustedEntity(guild.id, appId, 'bot')
    ) {
      return;
    }

    const appCacheKey = `${guild.id}:${appId}`;
    let info = ExternalAppModule.extractUserInstallInfo(message);
    let installerId: string | null = info.installerId;
    let installerUsername: string | null = null;
    let usedCachedFollowup = false;

    if (info.isAppInteraction && info.installKind && info.triggererId) {
      if (info.installKind === 'user_install' && installerId) {
        if (installerId === info.triggererId && info.triggererUsername) {
          installerUsername = info.triggererUsername;
        } else {
          try {
            const installerUser = await message.client.users.fetch(installerId);
            installerUsername = installerUser.username;
          } catch {
            installerUsername = 'unknown';
          }
        }
      }
      this.lastAppInteraction.set(appCacheKey, {
        installKind: info.installKind,
        installerId,
        installerUsername,
        triggererId: info.triggererId,
        triggererUsername: info.triggererUsername ?? 'unknown',
        timestampMs: nowMs,
      });
    } else if (message.webhookId && message.applicationId) {
      // Follow-up webhook messages from an app (e.g. button clicks / roasts replying to a deleted message)
      // sometimes omit interactionMetadata. Inherit recent context if available, else track as unknown triggerer.
      const cached = this.lastAppInteraction.get(appCacheKey);
      if (cached && nowMs - cached.timestampMs <= CACHED_INTERACTION_TTL_MS) {
        usedCachedFollowup = true;
        installerId = cached.installerId;
        installerUsername = cached.installerUsername;
        info = {
          isAppInteraction: true,
          installKind: cached.installKind,
          isUserInstalledApp: cached.installKind === 'user_install',
          isGuildInstalledApp: cached.installKind === 'guild_install',
          installerId: cached.installerId,
          triggererId: cached.triggererId,
          triggererUsername: cached.triggererUsername,
          commandName: null,
        };
      } else {
        info = {
          isAppInteraction: true,
          installKind: 'guild_install',
          isUserInstalledApp: false,
          isGuildInstalledApp: true,
          installerId: null,
          triggererId: null,
          triggererUsername: 'unknown',
          commandName: null,
        };
      }
    } else {
      return;
    }

    const triggererId = info.triggererId ?? 'unknown';
    const triggererUsername = info.triggererUsername ?? 'unknown';

    // Never auto-act against the server owner or a trusted user when there is no separate untrusted installer
    const triggererIsOwnerOrTrusted =
      triggererId !== 'unknown' &&
      (triggererId === guild.ownerId || this.db.isTrustedEntity(guild.id, triggererId, 'user'));
    const installerIsUntrustedOther =
      installerId !== null &&
      installerId !== triggererId &&
      installerId !== guild.ownerId &&
      !this.db.isTrustedEntity(guild.id, installerId, 'user');

    if (triggererIsOwnerOrTrusted && !installerIsUntrustedOther) {
      logger.debug(
        {
          guildId: guild.id,
          appId,
          appName,
          triggererId,
          triggererUsername,
          installKind: info.installKind,
        },
        'Skipped external/guild app message triggered by server owner or trusted user',
      );
      return;
    }

    const contentHash = ExternalAppModule.computeContentFingerprint(message);
    const config = this.db.getGuildConfig(guild.id);
    const windowMs = config.externalAppBurstWindowSec * 1000;
    const key = `${guild.id}:${appId}:${triggererId}`;

    const existing = (this.recentMessages.get(key) ?? []).filter(
      (item) => nowMs - item.timestampMs <= windowMs,
    );

    const record: TrackedAppMessage = {
      messageId: message.id,
      channelId: message.channelId,
      appId,
      appName,
      installKind: info.installKind ?? 'guild_install',
      installerId,
      installerUsername,
      triggererId,
      triggererUsername,
      contentHash,
      commandName: info.commandName,
      timestampMs: nowMs,
    };
    existing.push(record);
    this.recentMessages.set(key, existing);

    const repeatCount = existing.filter((m) => m.contentHash === contentHash).length;
    const isBurst = existing.length >= config.externalAppBurstThreshold;
    const isRepeat = repeatCount >= config.externalAppRepeatThreshold;
    const isKnownFloodCommand =
      info.commandName !== null && KNOWN_FLOOD_COMMANDS.has(info.commandName.toLowerCase());

    if (!isBurst && !isRepeat && !(isKnownFloodCommand && existing.length >= 2)) {
      return;
    }

    if (this.activeEnforcements.has(key)) {
      return;
    }
    this.activeEnforcements.add(key);

    const batchToEnforce = [...existing];
    const enforcedIds = new Set(batchToEnforce.map((m) => m.messageId));

    try {
      const effectiveInstallKind: AppInstallKind = info.installKind ?? 'guild_install';
      let installerLookupNote = usedCachedFollowup
        ? 'Linked follow-up app message to recent interaction metadata'
        : '';
      if (effectiveInstallKind === 'guild_install' && !installerId) {
        if (this.auditLogService) {
          const resolved = await this.auditLogService.findIntegrationInstallerWithRetries({
            guild,
            appId,
            appName,
            maxAttempts: this.integrationRetryAttempts,
            delayMs: this.integrationRetryDelayMs,
          });
          if (resolved) {
            installerId = resolved.installerId;
            installerUsername = resolved.installerUsername;
            installerLookupNote = `Resolved via ${resolved.source === 'database' ? 'persisted integration log' : 'IntegrationCreate audit log'}`;
          } else {
            installerId = null;
            installerUsername = null;
            installerLookupNote =
              triggererId === 'unknown'
                ? 'Discord omitted interactionMetadata on these webhook messages and installer was not found in IntegrationCreate audit log.'
                : 'Installer could not be found in IntegrationCreate audit log.';
          }
        } else {
          installerId = null;
          installerUsername = null;
          installerLookupNote = 'Audit log service unavailable; installer could not be found.';
        }
      }

      // Check if a guild-installed app is also present as a bot member (Module 2 rules apply too)
      let isBotMemberOfGuild = false;
      if (effectiveInstallKind === 'guild_install') {
        const botMemberCheck = await guild.members.fetch(appId).catch(() => null);
        isBotMemberOfGuild = Boolean(botMemberCheck?.user?.bot);
      }

      await this.enforceExternalAppRaid(guild, message.channel, batchToEnforce, {
        appId,
        appName,
        installKind: effectiveInstallKind,
        installerId,
        installerUsername,
        installerLookupNote,
        isBotMemberOfGuild,
        triggererId,
        triggererUsername,
        skipTriggererBan: triggererId === 'unknown' || triggererIsOwnerOrTrusted,
        timeoutMinutes: config.installerTimeoutMinutes,
        triggerReason: isRepeat
          ? `Repeated identical ${effectiveInstallKind === 'guild_install' ? 'guild-app' : 'external-app'} payload (${repeatCount}x)`
          : isBurst
            ? `${effectiveInstallKind === 'guild_install' ? 'Guild-app' : 'External-app'} burst (${batchToEnforce.length} messages in ${config.externalAppBurstWindowSec}s)`
            : `Suspicious flood command /${info.commandName ?? 'unknown'} (${batchToEnforce.length}x)`,
      });

      // Remove only the messages that were enforced so concurrent arriving messages are preserved
      const remaining = (this.recentMessages.get(key) ?? []).filter(
        (m) => !enforcedIds.has(m.messageId),
      );
      if (remaining.length > 0) {
        this.recentMessages.set(key, remaining);
      } else {
        this.recentMessages.delete(key);
      }
    } finally {
      this.activeEnforcements.delete(key);
    }
  }

  private async enforceExternalAppRaid(
    guild: Guild,
    channel: GuildTextBasedChannel,
    trackedMessages: TrackedAppMessage[],
    meta: {
      appId: string;
      appName: string;
      installKind: AppInstallKind;
      installerId: string | null;
      installerUsername: string | null;
      installerLookupNote: string;
      isBotMemberOfGuild: boolean;
      triggererId: string;
      triggererUsername: string;
      skipTriggererBan?: boolean;
      timeoutMinutes: number;
      triggerReason: string;
    },
  ): Promise<void> {
    const incidentId = `EXT-${crypto.randomUUID().slice(0, 8).toUpperCase()}`;
    const actionsTaken: string[] = [];
    const failures: ActionFailure[] = [];

    const botMember = await runWithRetry(() => guild.members.fetchMe(), {
      context: 'ext_app_fetch_me',
    });

    const sameAccount =
      meta.installerId !== null && meta.installerId === meta.triggererId;

    // 1. BAN the triggerer (or the single account if user-install installer === triggerer)
    const triggererMember = meta.skipTriggererBan
      ? null
      : await guild.members.fetch(meta.triggererId).catch(() => null);
    if (meta.skipTriggererBan) {
      failures.push(
        toFailure(
          'user',
          meta.triggererId,
          meta.triggererUsername,
          'ban_triggerer',
          meta.triggererId === 'unknown'
            ? 'Discord omitted interactionMetadata on these messages, so the triggerer could not be identified.'
            : 'Skipped ban because triggerer is the server owner or on the trusted-users list.',
        ),
      );
    } else if (triggererMember) {
      const banCheck = checkMemberActionability(guild, botMember, triggererMember, 'ban');
      if (banCheck.allowed) {
        if (this.dryRun) {
          actionsTaken.push(
            `[DRY RUN] WOULD BAN ${sameAccount ? 'installer/triggerer' : 'triggerer'} ${formatUserIdentity(meta.triggererId, meta.triggererUsername)}`,
          );
        } else {
          try {
            await runWithRetry(
              () =>
                guild.members.ban(meta.triggererId, {
                  deleteMessageSeconds: 600,
                  reason: `BRAF-RP App Raid [${incidentId}] (${meta.installKind}): ${meta.triggerReason} via app ${meta.appName} (${meta.appId})`,
                }),
              { context: 'ext_app_ban_triggerer' },
            );
            actionsTaken.push(
              `BANNED ${sameAccount ? 'installer/triggerer' : 'triggerer'} ${formatUserIdentity(meta.triggererId, meta.triggererUsername)}`,
            );
          } catch (error) {
            failures.push(
              toFailure(
                'user',
                meta.triggererId,
                meta.triggererUsername,
                'ban_triggerer',
                error instanceof Error ? error.message : String(error),
              ),
            );
          }
        }
      } else {
        failures.push(
          toFailure(
            'user',
            meta.triggererId,
            meta.triggererUsername,
            'ban_triggerer',
            banCheck.reason ?? 'Blocked by Discord hierarchy',
          ),
        );
      }
    } else if (meta.triggererId !== guild.ownerId) {
      if (this.dryRun) {
        actionsTaken.push(
          `[DRY RUN] WOULD BAN triggerer by ID ${formatUserIdentity(meta.triggererId, meta.triggererUsername)}`,
        );
      } else {
        try {
          await runWithRetry(
            () =>
              guild.members.ban(meta.triggererId, {
                deleteMessageSeconds: 600,
                reason: `BRAF-RP App Raid [${incidentId}] (${meta.installKind}): ${meta.triggerReason}`,
              }),
            { context: 'ext_app_ban_triggerer_by_id' },
          );
          actionsTaken.push(
            `BANNED triggerer by ID ${formatUserIdentity(meta.triggererId, meta.triggererUsername)}`,
          );
        } catch (error) {
          failures.push(
            toFailure(
              'user',
              meta.triggererId,
              meta.triggererUsername,
              'ban_triggerer',
              error instanceof Error ? error.message : String(error),
            ),
          );
        }
      }
    } else {
      failures.push(
        toFailure(
          'user',
          meta.triggererId,
          meta.triggererUsername,
          'ban_triggerer',
          'Cannot ban server owner.',
        ),
      );
    }

    // 2. If installer is known and DIFFERENT from triggerer, TIMEOUT the installer
    if (meta.installerId === null) {
      failures.push(
        toFailure(
          'user',
          'unknown',
          'unknown',
          'timeout_installer',
          meta.installerLookupNote || 'Installer could not be found in audit logs.',
        ),
      );
    } else if (!sameAccount) {
      const installerId = meta.installerId;
      const installerUsername = meta.installerUsername ?? 'unknown';
      const installerMember = await guild.members.fetch(installerId).catch(() => null);
      if (!installerMember) {
        failures.push(
          toFailure(
            'user',
            installerId,
            installerUsername,
            'timeout_installer',
            'Installer is not a member of this server (cannot apply guild timeout).',
          ),
        );
      } else {
        const timeoutResult = await applyTimeoutWithAdminFallback({
          db: this.db,
          guild,
          botMember,
          target: installerMember,
          timeoutMinutes: meta.timeoutMinutes,
          incidentId,
          reason: `BRAF-RP App Raid [${incidentId}] (${meta.installKind}): App installer whose app was triggered by ${formatUserIdentity(meta.triggererId, meta.triggererUsername)}`,
          dryRun: this.dryRun,
        });
        if (timeoutResult.actionSummary) {
          actionsTaken.push(timeoutResult.actionSummary);
        }
        failures.push(...timeoutResult.failures);
      }
    }

    // 3. Delete spam messages
    const msgIds = [...new Set(trackedMessages.map((m) => m.messageId))];
    let deletedCount = 0;
    if (this.dryRun) {
      actionsTaken.push(
        `[DRY RUN] WOULD BULK-DELETE ${msgIds.length} spam message(s) in #${channel.name}`,
      );
    } else {
      try {
        const deleted = await runWithRetry(() => channel.bulkDelete(msgIds, true), {
          context: 'ext_app_bulk_delete',
        });
        deletedCount = deleted.size;
        actionsTaken.push(
          `Deleted ${deletedCount}/${msgIds.length} spam message(s) in #${channel.name}`,
        );
      } catch (error) {
        failures.push(
          toFailure(
            'channel',
            channel.id,
            channel.name,
            'delete_spam_messages',
            error instanceof Error ? error.message : String(error),
          ),
        );
      }
    }

    const occurredAt = new Date().toISOString();
    const installLabel =
      meta.installKind === 'guild_install'
        ? 'Guild-Installed App (Server)'
        : 'User-Installed App (External)';
    const installerDisplay = meta.installerId
      ? formatUserIdentity(meta.installerId, meta.installerUsername ?? 'unknown') +
        (meta.installerLookupNote ? ` — ${meta.installerLookupNote}` : '')
      : `NOT FOUND — ${meta.installerLookupNote || 'Installer could not be determined from audit log.'}`;

    this.db.saveIncident({
      id: incidentId,
      guildId: guild.id,
      type: 'EXTERNAL_APP',
      severity: 'HIGH',
      summary: `${this.dryRun ? '[DRY RUN] ' : ''}${installLabel} raid detected: ${meta.appName} (${meta.appId}) in #${channel.name}`,
      details: {
        dryRun: this.dryRun,
        installKind: meta.installKind,
        appId: meta.appId,
        appName: meta.appName,
        isBotMemberOfGuild: meta.isBotMemberOfGuild,
        installerId: meta.installerId,
        installerUsername: meta.installerUsername,
        installerLookupNote: meta.installerLookupNote,
        triggererId: meta.triggererId,
        triggererUsername: meta.triggererUsername,
        sameAccount,
        channelId: channel.id,
        channelName: channel.name,
        messageCount: msgIds.length,
        deletedCount,
        triggerReason: meta.triggerReason,
      },
      actionsTaken,
      failures,
      createdAt: occurredAt,
    });

    await sendOwnerDmReport(guild, {
      title: `${this.dryRun ? '[DRY RUN] ' : ''}${installLabel} Raid [${incidentId}]`,
      severity: 'HIGH',
      description:
        `${this.dryRun ? 'Dry-run mode is enabled. No enforcement actions were executed.\n' : ''}` +
        `Detected ${installLabel.toLowerCase()} flood in **#${sanitizeDiscordText(channel.name, 80)}**.` +
        (meta.isBotMemberOfGuild
          ? '\nNote: This app is also a bot member of the server, so Module 2 rules apply as well.'
          : ''),
      fields: [
        {
          name: 'App & Install Type',
          value: `${sanitizeDiscordText(meta.appName, 60)} (${meta.appId})\nType: ${installLabel}`,
          inline: true,
        },
        {
          name: 'Channel & Count',
          value: `#${sanitizeDiscordText(channel.name, 50)} (${channel.id}) — ${msgIds.length} msg(s) (${this.dryRun ? '0 deleted — dry run' : `${deletedCount} deleted`})`,
          inline: true,
        },
        {
          name: 'Triggerer (Used App)',
          value: formatUserIdentity(meta.triggererId, meta.triggererUsername),
          inline: false,
        },
        {
          name: 'Installer (Authorized App)',
          value: installerDisplay,
          inline: false,
        },
        {
          name: 'Trigger Reason & Time',
          value: `${meta.triggerReason}\n${occurredAt}`,
          inline: false,
        },
        {
          name: this.dryRun ? 'Actions It WOULD Take' : 'Actions Taken',
          value: actionsTaken.length > 0 ? actionsTaken.join('\n') : 'None succeeded (see failures)',
          inline: false,
        },
      ],
      failures,
    });

    logger.warn(
      {
        incidentId,
        dryRun: this.dryRun,
        guildId: guild.id,
        installKind: meta.installKind,
        appId: meta.appId,
        installerId: meta.installerId,
        triggererId: meta.triggererId,
        deletedCount,
      },
      'App raid handled',
    );
  }
}
