import crypto from 'node:crypto';
import type { Guild } from 'discord.js';
import type { RaidDatabase } from '../db/database.js';
import type { LockdownService } from '../services/lockdownService.js';
import { sendOwnerDmReport } from '../services/ownerNotifier.js';
import { runWithRetry } from '../services/rateLimiter.js';
import {
  checkMemberActionability,
  formatUserIdentity,
  toFailure,
} from '../services/safetyChecks.js';
import { env } from '../config/env.js';
import type { ActionFailure } from '../types/raid.js';
import { logger } from '../utils/logger.js';

export interface MemberRaidModuleOptions {
  dryRun?: boolean;
}

export const MEMBER_DESTRUCTIVE_ACTION_TYPES: string[] = [
  'channel_create',
  'channel_delete',
  'channel_update',
  'role_create',
  'role_delete',
  'role_update',
  'guild_update',
];

export const MEMBER_MODERATION_ACTION_TYPES: string[] = ['member_kick', 'member_ban'];

export class MemberRaidModule {
  private readonly activeTriggers = new Set<string>();
  private readonly dryRun: boolean;

  constructor(
    private readonly db: RaidDatabase,
    private readonly lockdownService: LockdownService,
    options: MemberRaidModuleOptions = {},
  ) {
    this.dryRun = options.dryRun ?? env.DRY_RUN;
  }

  private wasRecentlyKickedInWindow(guildId: string, actorId: string, windowMs: number): boolean {
    const pending = this.db.getPendingKickedRaider(guildId, actorId);
    if (!pending) {
      return false;
    }
    const kickedMs = Date.parse(pending.kickedAt);
    return Number.isFinite(kickedMs) && Date.now() - kickedMs < windowMs;
  }

  public async handleHumanMemberRejoin(guild: Guild, userId: string, username: string): Promise<void> {
    const kicked = this.db.getPendingKickedRaider(guild.id, userId);
    if (!kicked) {
      return;
    }

    const incidentId = `REJ-${crypto.randomUUID().slice(0, 8).toUpperCase()}`;
    const actionsTaken: string[] = [];
    const failures: ActionFailure[] = [];

    const botMember = await runWithRetry(() => guild.members.fetchMe(), {
      context: 'rejoin_fetch_me',
    });
    const targetMember = await guild.members.fetch(userId).catch(() => null);

    if (targetMember) {
      const banCheck = checkMemberActionability(guild, botMember, targetMember, 'ban');
      if (banCheck.allowed) {
        if (this.dryRun) {
          actionsTaken.push(
            `[DRY RUN] WOULD BAN rejoined raider ${formatUserIdentity(userId, username)}`,
          );
        } else {
          try {
            await runWithRetry(
              () =>
                targetMember.ban({
                  reason: `BRAF-RP Member Raid Rejoin [${incidentId}]: Rejoined after raid kick (${kicked.reason})`,
                }),
              { context: 'rejoin_ban_raider' },
            );
            this.db.markKickedRaiderBannedOnRejoin(guild.id, userId);
            actionsTaken.push(`BANNED rejoined raider ${formatUserIdentity(userId, username)}`);
          } catch (error) {
            failures.push(
              toFailure(
                'user',
                userId,
                username,
                'ban_on_rejoin',
                error instanceof Error ? error.message : String(error),
              ),
            );
          }
        }
      } else {
        failures.push(
          toFailure(
            'user',
            userId,
            username,
            'ban_on_rejoin',
            banCheck.reason ?? 'Blocked by Discord hierarchy',
          ),
        );
      }
    }

    this.db.saveIncident({
      id: incidentId,
      guildId: guild.id,
      type: 'MEMBER_RAID',
      severity: 'CRITICAL',
      summary: `${this.dryRun ? '[DRY RUN] ' : ''}Kicked raider ${formatUserIdentity(userId, username)} rejoined and triggered auto-ban`,
      details: {
        dryRun: this.dryRun,
        userId,
        username,
        originalKickReason: kicked.reason,
        originalKickedAt: kicked.kickedAt,
      },
      actionsTaken,
      failures,
      createdAt: new Date().toISOString(),
    });

    await sendOwnerDmReport(guild, {
      title: `${this.dryRun ? '[DRY RUN] ' : ''}Kicked Raider Rejoined — ${this.dryRun ? 'Would Ban' : 'Banned'} [${incidentId}]`,
      severity: 'CRITICAL',
      description: `${this.dryRun ? 'Dry-run mode is enabled. No enforcement actions were executed.\n' : ''}A previously removed raider, **${formatUserIdentity(userId, username)}**, rejoined **${guild.name}**.`,
      fields: [
        {
          name: 'Original Kick Reason & Time',
          value: `${kicked.reason}\nKicked at: ${kicked.kickedAt}`,
          inline: false,
        },
        {
          name: 'Action Taken',
          value: actionsTaken.join('\n') || 'Failed (see failures)',
          inline: false,
        },
      ],
      failures,
    });
  }

  public async evaluateHumanMassModerationAction(params: {
    guild: Guild;
    actorId: string;
    actorUsername: string;
    actionType: 'member_kick' | 'member_ban';
    targetId: string;
    targetName: string;
  }): Promise<void> {
    const { guild, actorId, actorUsername } = params;

    if (actorId === guild.ownerId || actorId === guild.client.user?.id) {
      return;
    }

    if (this.db.isTrustedEntity(guild.id, actorId, 'user')) {
      return;
    }

    const config = this.db.getGuildConfig(guild.id);
    const windowMs = config.memberModerationWindowSec * 1000;
    const recentCount = this.db.countRecentActions(
      guild.id,
      actorId,
      windowMs,
      Date.now(),
      MEMBER_MODERATION_ACTION_TYPES,
    );

    if (recentCount < config.memberModerationThreshold) {
      return;
    }

    if (this.wasRecentlyKickedInWindow(guild.id, actorId, windowMs)) {
      return;
    }

    const triggerKey = `mod:${guild.id}:${actorId}`;
    if (this.activeTriggers.has(triggerKey)) {
      return;
    }
    this.activeTriggers.add(triggerKey);

    try {
      const recentActions = this.db.getRecentActionsForActor(
        guild.id,
        actorId,
        windowMs,
        Date.now(),
        MEMBER_MODERATION_ACTION_TYPES,
      );
      const incidentId = `MMD-${crypto.randomUUID().slice(0, 8).toUpperCase()}`;
      const actionsTaken: string[] = [];
      const failures: ActionFailure[] = [];

      const botMember = await runWithRetry(() => guild.members.fetchMe(), {
        context: 'mass_mod_fetch_me',
      });
      const targetMember = await guild.members.fetch(actorId).catch(() => null);
      const reason = `Exceeded mass kick/ban threshold (${recentCount}/${config.memberModerationThreshold} within ${config.memberModerationWindowSec}s)`;

      if (targetMember) {
        const kickCheck = checkMemberActionability(guild, botMember, targetMember, 'kick');
        if (kickCheck.allowed) {
          if (this.dryRun) {
            actionsTaken.push(
              `[DRY RUN] WOULD KICK ${formatUserIdentity(actorId, actorUsername)} (and record for auto-ban on rejoin)`,
            );
          } else {
            try {
              await runWithRetry(
                () =>
                  targetMember.kick(`BRAF-RP Mass Kick/Ban [${incidentId}]: ${reason}`),
                { context: 'mass_mod_kick' },
              );
              this.db.recordKickedRaider({
                guildId: guild.id,
                userId: actorId,
                username: actorUsername,
                reason,
              });
              actionsTaken.push(
                `KICKED ${formatUserIdentity(actorId, actorUsername)} (recorded for auto-ban on rejoin)`,
              );
            } catch (error) {
              failures.push(
                toFailure(
                  'user',
                  actorId,
                  actorUsername,
                  'kick_mass_mod_raider',
                  error instanceof Error ? error.message : String(error),
                ),
              );
            }
          }
        } else {
          failures.push(
            toFailure(
              'user',
              actorId,
              actorUsername,
              'kick_mass_mod_raider',
              kickCheck.reason ?? 'Blocked by Discord hierarchy',
            ),
          );
        }
      } else {
        failures.push(
          toFailure(
            'user',
            actorId,
            actorUsername,
            'kick_mass_mod_raider',
            'Member left server before kick could execute; recorded for auto-ban on rejoin.',
          ),
        );
        if (!this.dryRun) {
          this.db.recordKickedRaider({
            guildId: guild.id,
            userId: actorId,
            username: actorUsername,
            reason,
          });
        }
      }

      const actionLines = recentActions.slice(0, 10).map(
        (a) =>
          `• \`${a.actionType}\` on ${a.targetName} (${a.targetId}) at ${new Date(a.occurredAt).toISOString()}`,
      );

      this.db.saveIncident({
        id: incidentId,
        guildId: guild.id,
        type: 'MEMBER_RAID',
        severity: 'CRITICAL',
        summary: `${this.dryRun ? '[DRY RUN] ' : ''}Mass kick/ban raid triggered by ${formatUserIdentity(actorId, actorUsername)}: ${reason}`,
        details: {
          dryRun: this.dryRun,
          subType: 'mass_kick_ban',
          actorId,
          actorUsername,
          recentCount,
          threshold: config.memberModerationThreshold,
          windowSec: config.memberModerationWindowSec,
          recentActions,
        },
        actionsTaken,
        failures,
        createdAt: new Date().toISOString(),
      });

      await sendOwnerDmReport(guild, {
        title: `${this.dryRun ? '[DRY RUN] ' : ''}Mass Kick/Ban Raid Detected [${incidentId}]`,
        severity: 'CRITICAL',
        description: `${this.dryRun ? 'Dry-run mode is enabled. No enforcement actions were executed.\n' : ''}Mass kick/ban activity was detected from **${formatUserIdentity(actorId, actorUsername)}** in **${guild.name}**.`,
        fields: [
          {
            name: this.dryRun ? 'Trigger & Actions It WOULD Take' : 'Trigger & Actions Taken',
            value: `${reason}\n${actionsTaken.join('\n') || 'Kick blocked (see failures)'}`,
            inline: false,
          },
          {
            name: 'Affected Members (Kicks/Bans)',
            value: actionLines.join('\n').slice(0, 1000) || 'None',
            inline: false,
          },
        ],
        failures,
      });

      logger.warn(
        {
          incidentId,
          guildId: guild.id,
          actor: formatUserIdentity(actorId, actorUsername),
          recentCount,
        },
        'Mass kick/ban raid handler completed',
      );
    } finally {
      this.activeTriggers.delete(triggerKey);
    }
  }

  public async evaluateHumanDestructiveAction(params: {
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
      | 'guild_update';
    targetId: string;
    targetName: string;
    structuralDamageOccurred: boolean;
  }): Promise<void> {
    const { guild, actorId, actorUsername } = params;

    if (actorId === guild.ownerId || actorId === guild.client.user?.id) {
      return;
    }

    // Owner-managed trusted users list: bot never acts against trusted users
    if (this.db.isTrustedEntity(guild.id, actorId, 'user')) {
      return;
    }

    const config = this.db.getGuildConfig(guild.id);
    const windowMs = config.memberActionWindowSec * 1000;
    const recentCount = this.db.countRecentActions(
      guild.id,
      actorId,
      windowMs,
      Date.now(),
      MEMBER_DESTRUCTIVE_ACTION_TYPES,
    );

    if (recentCount < config.memberActionThreshold) {
      return;
    }

    if (this.wasRecentlyKickedInWindow(guild.id, actorId, windowMs)) {
      return;
    }

    const triggerKey = `${guild.id}:${actorId}`;
    if (this.activeTriggers.has(triggerKey)) {
      return;
    }
    this.activeTriggers.add(triggerKey);

    try {
      const recentActions = this.db.getRecentActionsForActor(
        guild.id,
        actorId,
        windowMs,
        Date.now(),
        MEMBER_DESTRUCTIVE_ACTION_TYPES,
      );
      const incidentId = `MRD-${crypto.randomUUID().slice(0, 8).toUpperCase()}`;
      const actionsTaken: string[] = [];
      const failures: ActionFailure[] = [];

      const botMember =
        guild.members.me ??
        (await runWithRetry(() => guild.members.fetchMe(), {
          context: 'member_raid_fetch_me',
        }));
      const targetMember =
        guild.members.cache.get(actorId) ??
        (await guild.members.fetch(actorId).catch(() => null));
      const reason = `Exceeded destructive action threshold (${recentCount}/${config.memberActionThreshold} within ${config.memberActionWindowSec}s)`;

      if (targetMember) {
        const kickCheck = checkMemberActionability(guild, botMember, targetMember, 'kick');
        if (kickCheck.allowed) {
          if (this.dryRun) {
            actionsTaken.push(
              `[DRY RUN] WOULD KICK ${formatUserIdentity(actorId, actorUsername)} (and record for auto-ban on rejoin)`,
            );
          } else {
            try {
              await runWithRetry(
                () =>
                  targetMember.kick(`BRAF-RP Member Raid [${incidentId}]: ${reason}`),
                { context: 'member_raid_kick', maxAttempts: 2, baseDelayMs: 120 },
              );
              this.db.recordKickedRaider({
                guildId: guild.id,
                userId: actorId,
                username: actorUsername,
                reason,
              });
              actionsTaken.push(
                `KICKED ${formatUserIdentity(actorId, actorUsername)} (recorded for auto-ban on rejoin)`,
              );
            } catch (error) {
              failures.push(
                toFailure(
                  'user',
                  actorId,
                  actorUsername,
                  'kick_raider',
                  error instanceof Error ? error.message : String(error),
                ),
              );
            }
          }
        } else {
          failures.push(
            toFailure(
              'user',
              actorId,
              actorUsername,
              'kick_raider',
              kickCheck.reason ?? 'Blocked by Discord hierarchy',
            ),
          );
        }
      } else {
        failures.push(
          toFailure(
            'user',
            actorId,
            actorUsername,
            'kick_raider',
            'Member left server before kick could execute; recorded for auto-ban on rejoin.',
          ),
        );
        if (!this.dryRun) {
          this.db.recordKickedRaider({
            guildId: guild.id,
            userId: actorId,
            username: actorUsername,
            reason,
          });
        }
      }

      const actionLines = recentActions.slice(0, 10).map(
        (a) =>
          `• \`${a.actionType}\` on ${a.targetName} (${a.targetId}) at ${new Date(a.occurredAt).toISOString()}`,
      );

      this.db.saveIncident({
        id: incidentId,
        guildId: guild.id,
        type: 'MEMBER_RAID',
        severity: 'CRITICAL',
        summary: `${this.dryRun ? '[DRY RUN] ' : ''}Member raid triggered by ${formatUserIdentity(actorId, actorUsername)}: ${reason}`,
        details: {
          dryRun: this.dryRun,
          actorId,
          actorUsername,
          recentCount,
          threshold: config.memberActionThreshold,
          windowSec: config.memberActionWindowSec,
          recentActions,
          structuralDamageOccurred: params.structuralDamageOccurred,
        },
        actionsTaken,
        failures,
        createdAt: new Date().toISOString(),
      });

      const dmPromise = sendOwnerDmReport(guild, {
        title: `${this.dryRun ? '[DRY RUN] ' : ''}Member Raid Action Taken [${incidentId}]`,
        severity: 'CRITICAL',
        description: `${this.dryRun ? 'Dry-run mode is enabled. No enforcement actions were executed.\n' : ''}Destructive member activity was detected from **${formatUserIdentity(actorId, actorUsername)}** in **${guild.name}**.`,
        fields: [
          {
            name: this.dryRun ? 'Trigger & Actions It WOULD Take' : 'Trigger & Actions Taken',
            value: `${reason}\n${actionsTaken.join('\n') || 'Kick blocked (see failures)'}`,
            inline: false,
          },
          {
            name: 'Recorded Destructive Actions',
            value: actionLines.join('\n').slice(0, 1000) || 'None',
            inline: false,
          },
        ],
        failures,
      }).catch(() => undefined);

      // If damage happened on this OR any earlier action in the burst window and auto-lockdown is enabled,
      // activate lockdown IMMEDIATELY without waiting for owner DM delivery.
      const structuralActionTypes = new Set(MEMBER_DESTRUCTIVE_ACTION_TYPES);
      const anyStructuralDamageInWindow =
        params.structuralDamageOccurred ||
        recentActions.some((a) => structuralActionTypes.has(a.actionType));

      if (anyStructuralDamageInWindow && config.autoLockdownOnDamage) {
        const earliestActionMs = this.db.getEarliestRecentActionTimestamp(
          guild.id,
          actorId,
          windowMs,
          Date.now(),
          MEMBER_DESTRUCTIVE_ACTION_TYPES,
        );
        try {
          await this.lockdownService.activateLockdown({
            guild,
            reason: `Member raid damage by ${formatUserIdentity(actorId, actorUsername)} (${incidentId})`,
            incidentType: 'MEMBER_RAID',
            triggeredBy: { id: actorId, username: actorUsername },
            incidentWindowStartMs: earliestActionMs,
          });
        } catch (error) {
          logger.error(
            {
              incidentId,
              guildId: guild.id,
              actor: formatUserIdentity(actorId, actorUsername),
              err: error instanceof Error ? error.message : String(error),
            },
            'Failed to activate lockdown after member raid kick',
          );
        }
      }

      await dmPromise;

      logger.warn(
        {
          incidentId,
          guildId: guild.id,
          actor: formatUserIdentity(actorId, actorUsername),
          recentCount,
        },
        'Member raid handler completed',
      );
    } finally {
      this.activeTriggers.delete(triggerKey);
    }
  }
}
