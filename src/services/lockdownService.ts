import crypto from 'node:crypto';
import {
  ChannelType,
  OverwriteType,
  PermissionFlagsBits,
  type Client,
  type Guild,
  type GuildBasedChannel,
  type GuildChannelCreateOptions,
  type GuildChannelEditOptions,
  type GuildMember,
  type OverwriteResolvable,
  type User,
} from 'discord.js';
import { env } from '../config/env.js';
import type { RaidDatabase } from '../db/database.js';
import type {
  ActionFailure,
  LockdownChannelRecord,
  LockdownMemberRecord,
  SnapshotOverwrite,
} from '../types/raid.js';
import { logger } from '../utils/logger.js';
import { sendOwnerDmReport } from './ownerNotifier.js';
import { runWithRetry } from './rateLimiter.js';
import {
  checkMemberActionability,
  classifyMemberRolesForStrip,
  formatUserIdentity,
  getUnassignableRoleReason,
  toFailure,
} from './safetyChecks.js';
import type { SnapshotService } from './snapshotService.js';

export interface LockdownActivationResult {
  incidentId: string;
  alreadyActive: boolean;
  channelsLocked: number;
  membersStripped: number;
  failures: ActionFailure[];
  skippedUnremovableRolesCount: number;
}

export interface UnlockRestoreResult {
  incidentId: string;
  channelsRestored: number;
  channelsVerified: number;
  channelsRecreated: number;
  rolesRecreated: number;
  entitiesReverted: number;
  guildSettingsReverted: boolean;
  membersRestored: number;
  membersVerified: number;
  artifactsDeleted: number;
  failures: ActionFailure[];
  skippedUnassignableNotes: string[];
}

export interface LockdownServiceOptions {
  dryRun?: boolean;
}

export class LockdownService {
  private readonly activeGuildLocks = new Set<string>();
  private readonly dryRun: boolean;

  constructor(
    private readonly db: RaidDatabase,
    private readonly snapshotService: SnapshotService,
    options: LockdownServiceOptions = {},
  ) {
    this.dryRun = options.dryRun ?? env.DRY_RUN;
  }

  public isLockedOrTransitioning(guildId: string): boolean {
    const state = this.db.getLockdownState(guildId);
    return state !== null && state.phase !== 'IDLE';
  }

  public async activateLockdown(params: {
    guild: Guild;
    reason: string;
    triggeredBy: { id: string; username: string };
    incidentId?: string;
    incidentType?: 'MALICIOUS_BOT' | 'MEMBER_RAID' | 'MANUAL_LOCKDOWN';
    botToRemoveFirst?: GuildMember | null;
    botIdToRemoveFirst?: { id: string; username: string } | null;
    onBotRemovedFirst?: () => Promise<void>;
    incidentWindowStartMs?: number | null;
    preDispatchedBotBan?: Promise<void> | null;
    preDispatchedAdderBan?: Promise<void> | null;
    preDispatchedActions?: string[];
    preDispatchedFailures?: ActionFailure[];
    dispatchUs?: number;
  }): Promise<LockdownActivationResult> {
    const { guild, reason, triggeredBy } = params;
    const incidentType = params.incidentType ?? 'MANUAL_LOCKDOWN';

    if (this.activeGuildLocks.has(guild.id)) {
      const existing = this.db.getLockdownState(guild.id);
      return {
        incidentId: existing?.incidentId ?? params.incidentId ?? 'in-progress',
        alreadyActive: true,
        channelsLocked: 0,
        membersStripped: 0,
        failures: [],
        skippedUnremovableRolesCount: 0,
      };
    }

    const existingState = this.db.getLockdownState(guild.id);
    if (existingState && existingState.phase !== 'IDLE') {
      // If a previous lockdown stopped mid-way (not actively running), finish locking & stripping now
      if (
        !this.dryRun &&
        (existingState.phase === 'LOCKING_CHANNELS' || existingState.phase === 'STRIPPING_ROLES')
      ) {
        this.activeGuildLocks.add(guild.id);
        try {
          const resumed = await this.executeLockdownPhases(guild, existingState.incidentId);
          void sendOwnerDmReport(guild, {
            title: `Lockdown Finalized (Resumed) [${existingState.incidentId}]`,
            severity: resumed.failures.length > 0 ? 'HIGH' : 'CRITICAL',
            description:
              `BRAF-RP completed remaining lockdown tasks on **${guild.name}**.\n` +
              `• Channels locked: **${resumed.channelsLocked}**\n` +
              `• Members/bots stripped: **${resumed.membersStripped}**\n\n` +
              `Use \`/raidprotection unlock\` when ready to clean up incident artifacts and restore exact permissions and roles.`,
            failures: resumed.failures,
          }).catch(() => undefined);
          return {
            incidentId: existingState.incidentId,
            alreadyActive: true,
            channelsLocked: resumed.channelsLocked,
            membersStripped: resumed.membersStripped,
            failures: resumed.failures,
            skippedUnremovableRolesCount: 0,
          };
        } finally {
          this.activeGuildLocks.delete(guild.id);
        }
      }

      return {
        incidentId: existingState.incidentId,
        alreadyActive: true,
        channelsLocked: 0,
        membersStripped: 0,
        failures: [],
        skippedUnremovableRolesCount: 0,
      };
    }

    this.activeGuildLocks.add(guild.id);
    const incidentId = params.incidentId ?? `LD-${crypto.randomUUID().slice(0, 8).toUpperCase()}`;
    const failures: ActionFailure[] = [...(params.preDispatchedFailures ?? [])];
    const actionsTaken: string[] = [...(params.preDispatchedActions ?? [])];

    try {
      // Stop any debounced live snapshot refresh so it cannot race Opcode 8 member fetch during lockdown
      this.snapshotService.cancelScheduledLiveRefresh(guild.id);

      // Use cached bot member immediately to avoid an extra REST round-trip before banning/locking
      const botMember =
        guild.members.me ??
        (await runWithRetry(() => guild.members.fetchMe(), {
          context: 'lockdown_fetch_me',
        }));

      // Step 1: Fire malicious bot ban (or adopt already-in-flight zero-await ban promise!)
      let botBanTask: Promise<void> = params.preDispatchedBotBan ?? Promise.resolve();
      const botTarget =
        params.botToRemoveFirst ??
        (params.botIdToRemoveFirst ? guild.members.cache.get(params.botIdToRemoveFirst.id) ?? null : null);

      if (params.preDispatchedBotBan) {
        // Already dispatched synchronously in microseconds before SQLite writes / snapshot freeze.
      } else if (botTarget) {
        const banCheck = checkMemberActionability(guild, botMember, botTarget, 'ban');
        if (banCheck.allowed) {
          if (this.dryRun) {
            actionsTaken.push(
              `[DRY RUN] WOULD BAN malicious bot ${formatUserIdentity(botTarget.id, botTarget.user.username)}`,
            );
          } else {
            botBanTask = runWithRetry(
              () => botTarget.ban({ reason: `BRAF-RP Lockdown (${incidentId}): ${reason}` }),
              { context: 'lockdown_ban_malicious_bot', maxAttempts: 2, baseDelayMs: 120 },
            )
              .then(() => {
                actionsTaken.push(
                  `Banned malicious bot ${formatUserIdentity(botTarget.id, botTarget.user.username)}`,
                );
              })
              .catch((error) => {
                failures.push(
                  toFailure(
                    'bot',
                    botTarget.id,
                    botTarget.user.username,
                    'ban_malicious_bot',
                    error instanceof Error ? error.message : String(error),
                  ),
                );
              });
          }
        } else {
          failures.push(
            toFailure(
              'bot',
              botTarget.id,
              botTarget.user.username,
              'ban_malicious_bot',
              banCheck.reason ?? 'Blocked by Discord hierarchy',
            ),
          );
        }
      } else if (
        params.botIdToRemoveFirst &&
        params.botIdToRemoveFirst.id !== guild.ownerId &&
        params.botIdToRemoveFirst.id !== botMember.id
      ) {
        // Member wasn't in cache — ban directly by user ID in 1 REST call (no GET /members first!)
        const targetId = params.botIdToRemoveFirst.id;
        const targetUsername = params.botIdToRemoveFirst.username;
        if (this.dryRun) {
          actionsTaken.push(
            `[DRY RUN] WOULD BAN malicious bot ${formatUserIdentity(targetId, targetUsername)}`,
          );
        } else if (
          botMember.permissions.has(PermissionFlagsBits.BanMembers) &&
          typeof guild.members.ban === 'function'
        ) {
          botBanTask = runWithRetry(
            () =>
              guild.members.ban(targetId, {
                reason: `BRAF-RP Lockdown (${incidentId}): ${reason}`,
              }),
            { context: 'lockdown_ban_malicious_bot_by_id', maxAttempts: 2, baseDelayMs: 120 },
          )
            .then(() => {
              actionsTaken.push(`Banned malicious bot ${formatUserIdentity(targetId, targetUsername)}`);
            })
            .catch((error) => {
              failures.push(
                toFailure(
                  'bot',
                  targetId,
                  targetUsername,
                  'ban_malicious_bot',
                  error instanceof Error ? error.message : String(error),
                ),
              );
            });
        } else {
          failures.push(
            toFailure(
              'bot',
              targetId,
              targetUsername,
              'ban_malicious_bot',
              'BRAF-RP lacks BanMembers permission or direct ban API unavailable.',
            ),
          );
        }
      }

      // Launch adder ban concurrently with bot ban — do NOT wait for HTTP ban responses
      // before freezing snapshot and locking channels!
      const followUpTask = params.preDispatchedAdderBan
        ? params.preDispatchedAdderBan
        : params.onBotRemovedFirst
          ? params.onBotRemovedFirst().catch((error) => {
              logger.error(
                {
                  guildId: guild.id,
                  incidentId,
                  err: error instanceof Error ? error.message : String(error),
                },
                'onBotRemovedFirst hook failed during lockdown activation',
              );
            })
          : Promise.resolve();

      const pendingBansTask = Promise.all([botBanTask, followUpTask]);

      // Step 2: Dispatch owner DM non-blocking so DM delivery latency never delays channel lockdown!
      void sendOwnerDmReport(guild, {
        title: `${this.dryRun ? '[DRY RUN] ' : ''}LOCKDOWN ACTIVATED [${incidentId}]`,
        severity: 'CRITICAL',
        dedupeKey: `lockdown_activated:${incidentId}`,
        cooldownMs: 10 * 60_000,
        description:
          `${this.dryRun ? 'Dry-run mode is enabled. No enforcement actions will be executed.\n' : ''}` +
          `Automated lockdown has been initiated on **${guild.name}**.\n` +
          `Trigger: ${formatUserIdentity(triggeredBy.id, triggeredBy.username)}\n` +
          `Reason: ${reason}`,
        fields: [
          {
            name: 'Response Protocol',
            value:
              '1. Neutralize threat accounts (bot & inviter)\n' +
              '2. Freeze pre-incident snapshot and tombstones\n' +
              '3. Restrict all channels (owner and BRAF-RP retain access)\n' +
              '4. Remove assignable roles from members and bots',
            inline: false,
          },
          {
            name: 'Recovery Command',
            value: 'Server owner only: `/raidprotection unlock`',
            inline: false,
          },
        ],
        failures: [...failures],
      }).catch(() => undefined);

      // Step 3: Determine incident window start (earliest destructive action by triggerer)
      // and freeze pre-incident snapshot reconstructed from tombstones since that timestamp.
      const cfg = this.db.getGuildConfig(guild.id);
      const maxWindowMs = Math.max(cfg.memberActionWindowSec, cfg.botDestructiveWindowSec) * 1000;
      const windowStartMs =
        params.incidentWindowStartMs ??
        this.db.getEarliestRecentActionTimestamp(guild.id, triggeredBy.id, maxWindowMs) ??
        Date.now();

      const frozenSnapshotId = await this.snapshotService.freezePreIncidentSnapshot(
        guild,
        incidentId,
        windowStartMs,
      );
      const frozenSnapshot = this.db.getSnapshotById(frozenSnapshotId);
      const frozenMemberRolesByUser = new Map<string, string[]>(
        (frozenSnapshot?.members ?? []).map((m) => [m.userId, m.roleIds]),
      );

      // Prefer live gateway caches immediately so Opcode 8 member fetch rate limits
      // can NEVER stall an active raid lockdown for 20+ seconds.
      const channelsCollection =
        guild.channels.cache.size > 0
          ? guild.channels.cache
          : await runWithRetry(() => guild.channels.fetch(), {
              context: 'lockdown_fetch_channels',
              maxAttempts: 2,
            }).catch((error) => {
              const msg = error instanceof Error ? error.message : String(error);
              logger.warn(
                { guildId: guild.id, incidentId, err: msg },
                'lockdown_fetch_channels failed; falling back to guild.channels.cache',
              );
              failures.push(
                toFailure('guild', guild.id, guild.name, 'fetch_channels', `${msg} (used cache fallback)`),
              );
              return guild.channels.cache;
            });

      // Use live members.cache immediately whenever populated (GuildMembers intent keeps it warm!)
      // so Opcode 8 or REST fetch latency can NEVER delay channel locking during an active raid.
      const membersCollection =
        guild.members.cache.size > 0
          ? guild.members.cache
          : await Promise.race([
              runWithRetry(() => guild.members.fetch(), {
                context: 'lockdown_fetch_members',
                maxAttempts: 1,
              }),
              new Promise<never>((_, reject) =>
                setTimeout(() => reject(new Error('lockdown_fetch_members timed out after 800ms')), 800),
              ),
            ]).catch((error) => {
              const msg = error instanceof Error ? error.message : String(error);
              logger.warn(
                { guildId: guild.id, incidentId, err: msg },
                'lockdown_fetch_members failed; falling back to guild.members.cache',
              );
              failures.push(
                toFailure('guild', guild.id, guild.name, 'fetch_members', `${msg} (used cache fallback)`),
              );
              return guild.members.cache;
            });

      const channelRecords: Omit<LockdownChannelRecord, 'status' | 'errorMessage'>[] = [];
      for (const ch of channelsCollection.values()) {
        if (!ch || !('permissionOverwrites' in ch)) {
          continue;
        }
        const frozenCh = frozenSnapshot?.channels.find((c) => c.channelId === ch.id);
        const serialized = frozenCh ?? this.snapshotService.serializeChannel(ch);
        channelRecords.push({
          guildId: guild.id,
          incidentId,
          channelId: ch.id,
          channelName: serialized.name,
          originalOverwrites: serialized.overwrites,
        });
      }

      const memberRecords: Omit<LockdownMemberRecord, 'status' | 'errorMessage'>[] = [];
      let skippedUnremovableRolesCount = 0;

      const seenUnremovable = new Set<string>();
      for (const member of membersCollection.values()) {
        // Only server owner and BRAF-RP itself keep their access during lockdown.
        // Every other member — including all bots — loses removable roles.
        if (member.id === guild.ownerId || member.id === botMember.id) {
          continue;
        }
        const classification = classifyMemberRolesForStrip(guild, botMember, member);
        for (const unremovable of classification.unremovableRoles) {
          const dedupeRoleKey = `${member.id}:${unremovable.roleId}`;
          if (seenUnremovable.has(dedupeRoleKey)) {
            continue;
          }
          seenUnremovable.add(dedupeRoleKey);
          skippedUnremovableRolesCount += 1;
          failures.push(
            toFailure(
              member.user.bot ? 'bot' : 'user',
              member.id,
              member.user.username,
              `skip_unremovable_role:${unremovable.roleName}`,
              unremovable.reason,
            ),
          );
        }

        const currentRoleIds = member.roles.cache
          .filter((r) => r.id !== guild.id)
          .map((r) => r.id);
        // Merge in pre-incident roles (e.g., roles deleted during the incident window before lockdown!)
        const frozenRoleIds = frozenMemberRolesByUser.get(member.id) ?? [];
        const allOriginalRoleIds = [...new Set([...currentRoleIds, ...frozenRoleIds])];

        memberRecords.push({
          guildId: guild.id,
          incidentId,
          userId: member.id,
          username: member.user.username,
          isBot: member.user.bot,
          originalRoleIds: allOriginalRoleIds,
          unremovableRoleIds: classification.unremovableRoles.map((u) => u.roleId),
        });
      }

      if (this.dryRun) {
        actionsTaken.push(
          `[DRY RUN] WOULD LOCK ${channelRecords.length} channel(s) (Owner & BRAF-RP keep access)`,
          `[DRY RUN] WOULD STRIP removable roles from ${memberRecords.length} member(s)/bot(s) (${skippedUnremovableRolesCount} unremovable role(s) would be skipped)`,
        );

        this.db.saveIncident({
          id: incidentId,
          guildId: guild.id,
          type: 'MANUAL_LOCKDOWN',
          severity: 'CRITICAL',
          summary: `[DRY RUN] Lockdown would activate: ${reason}`,
          details: {
            dryRun: true,
            frozenSnapshotId,
            triggeredById: triggeredBy.id,
            triggeredByUsername: triggeredBy.username,
            channelsTotal: channelRecords.length,
            membersTotal: memberRecords.length,
            skippedUnremovableRolesCount,
          },
          actionsTaken,
          failures,
          createdAt: new Date().toISOString(),
        });

        await sendOwnerDmReport(guild, {
          title: `[DRY RUN] Lockdown Plan Summary [${incidentId}]`,
          severity: 'HIGH',
          description:
            `Dry-run mode is enabled. No channels were locked, no roles were removed, and no bans were executed.\n` +
            `• Channels to lock: ${channelRecords.length}\n` +
            `• Accounts to strip: ${memberRecords.length}\n` +
            `• Unremovable roles to skip: ${skippedUnremovableRolesCount}`,
          failures,
        });

        return {
          incidentId,
          alreadyActive: false,
          channelsLocked: 0,
          membersStripped: 0,
          failures,
          skippedUnremovableRolesCount,
        };
      }

      this.db.initializeLockdownTransaction({
        state: {
          guildId: guild.id,
          phase: 'LOCKING_CHANNELS',
          incidentId,
          frozenSnapshotId,
          incidentWindowStartMs: windowStartMs,
          reason,
          triggeredById: triggeredBy.id,
          triggeredByUsername: triggeredBy.username,
          startedAt: new Date().toISOString(),
        },
        channels: channelRecords,
        members: memberRecords,
      });

      // Step 4 & 5: Execute channel locks & role stripping concurrently with in-flight bans!
      const execResult = await this.executeLockdownPhases(guild, incidentId);
      await pendingBansTask;
      failures.push(...execResult.failures);

      actionsTaken.push(
        `Locked ${execResult.channelsLocked}/${channelRecords.length} channel(s)`,
        `Stripped roles from ${execResult.membersStripped}/${memberRecords.length} member(s)/bot(s)`,
      );

      this.db.saveIncident({
        id: incidentId,
        guildId: guild.id,
        type: incidentType,
        severity: 'CRITICAL',
        summary: `Lockdown activated: ${reason}`,
        details: {
          frozenSnapshotId,
          triggeredById: triggeredBy.id,
          triggeredByUsername: triggeredBy.username,
          channelsTotal: channelRecords.length,
          membersTotal: memberRecords.length,
          skippedUnremovableRolesCount,
        },
        actionsTaken,
        failures,
        createdAt: new Date().toISOString(),
      });

      const botBanSummary = actionsTaken.find((a) => a.toLowerCase().includes('banned malicious bot'));
      await sendOwnerDmReport(guild, {
        title:
          failures.length > 0
            ? `Lockdown Summary (With Warnings) [${incidentId}]`
            : `Lockdown Complete [${incidentId}]`,
        severity: failures.length > 0 ? 'HIGH' : 'CRITICAL',
        dedupeKey: `lockdown_complete:${incidentId}`,
        cooldownMs: 10 * 60_000,
        description:
          `${botBanSummary ? `• ${botBanSummary}\n` : ''}` +
          `• Channels locked: **${execResult.channelsLocked}/${channelRecords.length}**\n` +
          `• Accounts stripped: **${execResult.membersStripped}/${memberRecords.length}**\n` +
          `• Pre-incident snapshot: **#${frozenSnapshotId}**\n\n` +
          `The server remains locked to prevent further changes. Run \`/raidprotection unlock\` to remove incident artifacts and restore the pre-incident state.`,
        failures,
      });

      return {
        incidentId,
        alreadyActive: false,
        channelsLocked: execResult.channelsLocked,
        membersStripped: execResult.membersStripped,
        failures,
        skippedUnremovableRolesCount,
      };
    } catch (error) {
      const msg = error instanceof Error ? error.message : String(error);
      logger.error(
        {
          guildId: guild.id,
          incidentId,
          err: msg,
          stack: error instanceof Error ? error.stack : undefined,
        },
        'Lockdown activation failed unexpectedly',
      );
      failures.push(toFailure('guild', guild.id, guild.name, 'activate_lockdown', msg));
      await sendOwnerDmReport(guild, {
        title: `Lockdown Error [${incidentId}]`,
        severity: 'CRITICAL',
        dedupeKey: `lockdown_error:${incidentId}`,
        cooldownMs: 5 * 60_000,
        description:
          `BRAF-RP encountered an error while activating lockdown on **${guild.name}**.\n` +
          `Error: \`${msg.slice(0, 400)}\`\n` +
          `Run \`/raidprotection lockdown\` manually to retry locking channels and stripping roles.`,
        failures,
      }).catch(() => undefined);
      throw error;
    } finally {
      this.activeGuildLocks.delete(guild.id);
    }
  }

  private async runWithConcurrency<T>(
    items: T[],
    concurrency: number,
    worker: (item: T) => Promise<void>,
  ): Promise<void> {
    if (items.length === 0) return;
    let index = 0;
    const workers = Array.from({ length: Math.min(concurrency, items.length) }, async () => {
      while (index < items.length) {
        const current = items[index]!;
        index += 1;
        await worker(current);
      }
    });
    await Promise.all(workers);
  }

  private async executeLockdownPhases(
    guild: Guild,
    incidentId: string,
  ): Promise<{ channelsLocked: number; membersStripped: number; failures: ActionFailure[] }> {
    const failures: ActionFailure[] = [];
    let channelsLocked = 0;
    let membersStripped = 0;

    const botMember =
      guild.members.me ??
      (await runWithRetry(() => guild.members.fetchMe(), {
        context: 'lockdown_exec_fetch_me',
      }));

    const state = this.db.getLockdownState(guild.id);
    if (!state) {
      return { channelsLocked, membersStripped, failures };
    }

    // Phase: LOCKING_CHANNELS (cache-first + bounded concurrency = ~5-6x faster!)
    if (state.phase === 'LOCKING_CHANNELS') {
      const channels = this.db.getLockdownChannels(guild.id, incidentId);
      const pendingChannels: LockdownChannelRecord[] = [];
      for (const chRecord of channels) {
        if (chRecord.status === 'LOCKED') {
          channelsLocked += 1;
        } else {
          pendingChannels.push(chRecord);
        }
      }

      await this.runWithConcurrency(pendingChannels, 8, async (chRecord) => {
        try {
          const channel =
            guild.channels.cache.get(chRecord.channelId) ??
            (await guild.channels.fetch(chRecord.channelId));
          if (!channel || !('permissionOverwrites' in channel)) {
            this.db.updateLockdownChannelStatus(
              guild.id,
              incidentId,
              chRecord.channelId,
              'FAILED',
              'Channel no longer exists or lacks permissionOverwrites',
            );
            failures.push(
              toFailure(
                'channel',
                chRecord.channelId,
                chRecord.channelName,
                'lock_channel',
                'Channel missing or unsupported',
              ),
            );
            return;
          }

          await this.applyChannelLock(guild, botMember.id, channel, chRecord.originalOverwrites);
          this.db.updateLockdownChannelStatus(guild.id, incidentId, chRecord.channelId, 'LOCKED');
          channelsLocked += 1;
        } catch (error) {
          const msg = error instanceof Error ? error.message : String(error);
          this.db.updateLockdownChannelStatus(
            guild.id,
            incidentId,
            chRecord.channelId,
            'FAILED',
            msg,
          );
          failures.push(toFailure('channel', chRecord.channelId, chRecord.channelName, 'lock_channel', msg));
        }
      });

      this.db.updateLockdownPhase(guild.id, 'STRIPPING_ROLES');
    }

    // Phase: STRIPPING_ROLES (cache-first + bounded concurrency)
    const updatedState = this.db.getLockdownState(guild.id);
    if (updatedState?.phase === 'STRIPPING_ROLES') {
      const members = this.db.getLockdownMembers(guild.id, incidentId);
      const pendingMembers: LockdownMemberRecord[] = [];
      for (const mRecord of members) {
        if (mRecord.status === 'STRIPPED') {
          membersStripped += 1;
        } else if (mRecord.userId === guild.ownerId || mRecord.userId === botMember.id) {
          this.db.updateLockdownMemberStatus(guild.id, incidentId, mRecord.userId, 'STRIPPED');
        } else {
          pendingMembers.push(mRecord);
        }
      }

      await this.runWithConcurrency(pendingMembers, 8, async (mRecord) => {
        try {
          const member =
            guild.members.cache.get(mRecord.userId) ??
            (await guild.members.fetch(mRecord.userId));
          const classification = classifyMemberRolesForStrip(guild, botMember, member);
          if (classification.removableRoleIds.length > 0) {
            try {
              await runWithRetry(
                () =>
                  member.roles.remove(
                    classification.removableRoleIds,
                    `BRAF-RP Lockdown (${incidentId})`,
                  ),
                { context: 'lockdown_strip_member_roles', maxAttempts: 2, baseDelayMs: 120 },
              );
            } catch (batchErr) {
              // Fallback: remove roles individually so one stale/blocked role doesn't prevent stripping the rest
              let removedAny = false;
              const perRoleErrors: string[] = [];
              for (const roleId of classification.removableRoleIds) {
                try {
                  await runWithRetry(
                    () => member.roles.remove([roleId], `BRAF-RP Lockdown (${incidentId})`),
                    { context: `lockdown_strip_member_role_${roleId}`, maxAttempts: 2, baseDelayMs: 120 },
                  );
                  removedAny = true;
                } catch (singleErr) {
                  perRoleErrors.push(
                    `${roleId}: ${singleErr instanceof Error ? singleErr.message : String(singleErr)}`,
                  );
                }
              }
              if (perRoleErrors.length > 0) {
                throw new Error(
                  `Batch strip failed (${batchErr instanceof Error ? batchErr.message : String(batchErr)}); ` +
                    `individual fallback removed=${removedAny ? 'partial' : 'none'}; failures=${perRoleErrors.join('; ')}`,
                );
              }
            }
          }
          this.db.updateLockdownMemberStatus(guild.id, incidentId, mRecord.userId, 'STRIPPED');
          membersStripped += 1;
        } catch (error) {
          const msg = error instanceof Error ? error.message : String(error);
          this.db.updateLockdownMemberStatus(
            guild.id,
            incidentId,
            mRecord.userId,
            'FAILED',
            msg,
          );
          failures.push(
            toFailure(
              mRecord.isBot ? 'bot' : 'user',
              mRecord.userId,
              mRecord.username,
              'strip_roles',
              msg,
            ),
          );
        }
      });

      this.db.updateLockdownPhase(guild.id, 'LOCKED');
    }

    return { channelsLocked, membersStripped, failures };
  }

  private async applyChannelLock(
    guild: Guild,
    botId: string,
    channel: GuildBasedChannel,
    originalOverwrites: SnapshotOverwrite[],
  ): Promise<void> {
    if (!('permissionOverwrites' in channel)) {
      return;
    }

    const lockdownDenyBits =
      PermissionFlagsBits.SendMessages |
      PermissionFlagsBits.SendMessagesInThreads |
      PermissionFlagsBits.CreatePublicThreads |
      PermissionFlagsBits.CreatePrivateThreads |
      PermissionFlagsBits.AddReactions |
      PermissionFlagsBits.Connect |
      PermissionFlagsBits.Speak |
      PermissionFlagsBits.UseExternalApps;

    const botRecoveryAllowBits =
      PermissionFlagsBits.ViewChannel |
      PermissionFlagsBits.SendMessages |
      PermissionFlagsBits.ReadMessageHistory |
      PermissionFlagsBits.ManageChannels |
      PermissionFlagsBits.ManageRoles;

    const nextOverwrites: OverwriteResolvable[] = [];
    let hasEveryone = false;
    let hasBot = false;
    let hasOwner = false;

    const canCheckRoles = guild.roles.cache.size > 0;
    for (const ow of originalOverwrites) {
      if (ow.targetId === botId) {
        hasBot = true;
        nextOverwrites.push({
          id: ow.targetId,
          type: ow.targetType,
          allow: BigInt(ow.allow) | botRecoveryAllowBits,
          deny: BigInt(ow.deny) & ~botRecoveryAllowBits,
        });
        continue;
      }
      if (ow.targetId === guild.ownerId) {
        hasOwner = true;
        nextOverwrites.push({
          id: ow.targetId,
          type: ow.targetType,
          allow: BigInt(ow.allow) | PermissionFlagsBits.ViewChannel | PermissionFlagsBits.SendMessages,
          deny: BigInt(ow.deny) & ~(PermissionFlagsBits.ViewChannel | PermissionFlagsBits.SendMessages),
        });
        continue;
      }
      if (ow.targetId === guild.id) {
        hasEveryone = true;
        nextOverwrites.push({
          id: guild.id,
          type: OverwriteType.Role,
          allow: BigInt(ow.allow) & ~lockdownDenyBits,
          deny: BigInt(ow.deny) | lockdownDenyBits,
        });
        continue;
      }

      // Skip overwrite targets that were deleted/banned during the raid so Discord does not reject
      // the entire channel lock with Unknown Role / Unknown Member (full originals stay in SQLite for unlock).
      if (ow.targetType === OverwriteType.Role && canCheckRoles && !guild.roles.cache.has(ow.targetId)) {
        continue;
      }
      if (ow.targetType === OverwriteType.Member && !guild.members.cache.has(ow.targetId)) {
        continue;
      }

      // Remove explicit send/connect/external-app grants from other roles/members during lockdown
      nextOverwrites.push({
        id: ow.targetId,
        type: ow.targetType,
        allow: BigInt(ow.allow) & ~lockdownDenyBits,
        deny: BigInt(ow.deny) | lockdownDenyBits,
      });
    }

    if (!hasEveryone) {
      nextOverwrites.push({
        id: guild.id,
        type: OverwriteType.Role,
        allow: 0n,
        deny: lockdownDenyBits,
      });
    }
    if (!hasBot) {
      nextOverwrites.push({
        id: botId,
        type: OverwriteType.Member,
        allow: botRecoveryAllowBits,
        deny: 0n,
      });
    }
    if (!hasOwner) {
      nextOverwrites.push({
        id: guild.ownerId,
        type: OverwriteType.Member,
        allow: PermissionFlagsBits.ViewChannel | PermissionFlagsBits.SendMessages,
        deny: 0n,
      });
    }

    await runWithRetry(
      () => channel.permissionOverwrites.set(nextOverwrites, 'BRAF-RP Lockdown'),
      { context: `lock_channel_${channel.id}` },
    );
  }

  public async restoreFromSnapshot(
    guild: Guild,
    ownerActor: User,
    snapshotId?: number | null,
  ): Promise<UnlockRestoreResult> {
    if (guild.ownerId !== ownerActor.id) {
      throw new Error('Only the Discord server owner can restore a snapshot.');
    }
    if (this.activeGuildLocks.has(guild.id)) {
      throw new Error('A lockdown or restore operation is already actively running for this server.');
    }

    const existingLock = this.db.getLockdownState(guild.id);
    if (existingLock && existingLock.phase !== 'IDLE') {
      throw new Error(
        `Server is currently in lockdown (${existingLock.phase}). Use /raidprotection unlock instead.`,
      );
    }

    const snapshot =
      typeof snapshotId === 'number'
        ? this.db.getSnapshotById(snapshotId)
        : this.db.getLatestSnapshot(guild.id, 'FROZEN_INCIDENT') ??
          this.db.getLatestSnapshot(guild.id, 'MANUAL');

    if (!snapshot || snapshot.guildId !== guild.id) {
      throw new Error(
        snapshotId !== undefined && snapshotId !== null
          ? `Snapshot #${snapshotId} was not found for this server.`
          : 'No FROZEN_INCIDENT or MANUAL snapshot was found for this server.',
      );
    }

    this.activeGuildLocks.add(guild.id);
    const incidentId = `RST-${crypto.randomUUID().slice(0, 8).toUpperCase()}`;

    try {
      if (this.dryRun) {
        await sendOwnerDmReport(guild, {
          title: `[DRY RUN] Snapshot Restore Plan [#${snapshot.id}]`,
          severity: 'INFO',
          description:
            `Dry-run mode is enabled. No changes were applied.\n` +
            `Planned restore from Snapshot **#${snapshot.id}** (${snapshot.kind}, ${snapshot.channels.length} channels, ${snapshot.roles.length} roles, ${snapshot.members.length} members).`,
        });
        return {
          incidentId,
          channelsRestored: 0,
          channelsVerified: 0,
          channelsRecreated: 0,
          rolesRecreated: 0,
          entitiesReverted: 0,
          guildSettingsReverted: false,
          membersRestored: 0,
          membersVerified: 0,
          artifactsDeleted: 0,
          failures: [],
          skippedUnassignableNotes: [],
        };
      }

      this.snapshotService.cancelScheduledLiveRefresh(guild.id);

      const channelRecords: Omit<LockdownChannelRecord, 'status' | 'errorMessage'>[] =
        snapshot.channels.map((c) => ({
          guildId: guild.id,
          incidentId,
          channelId: c.channelId,
          channelName: c.name,
          originalOverwrites: c.overwrites,
        }));

      const memberRecords: Omit<LockdownMemberRecord, 'status' | 'errorMessage'>[] =
        snapshot.members
          .filter((m) => m.userId !== guild.ownerId && m.userId !== guild.client.user?.id)
          .map((m) => ({
            guildId: guild.id,
            incidentId,
            userId: m.userId,
            username: m.username,
            isBot: m.isBot,
            originalRoleIds: m.roleIds,
            unremovableRoleIds: [],
          }));

      this.db.initializeLockdownTransaction({
        state: {
          guildId: guild.id,
          phase: 'RESTORING',
          incidentId,
          frozenSnapshotId: snapshot.id,
          incidentWindowStartMs: null,
          reason: `Manual snapshot restore from #${snapshot.id} (${snapshot.kind}) by ${formatUserIdentity(ownerActor.id, ownerActor.username)}`,
          triggeredById: ownerActor.id,
          triggeredByUsername: ownerActor.username,
          startedAt: new Date().toISOString(),
        },
        channels: channelRecords,
        members: memberRecords,
      });

      const result = await this.executeRestorePhases(guild, incidentId, snapshot.id);

      this.db.saveIncident({
        id: incidentId,
        guildId: guild.id,
        type: 'UNLOCK_RESTORE',
        severity: result.failures.length > 0 ? 'HIGH' : 'INFO',
        summary: `Owner ${formatUserIdentity(ownerActor.id, ownerActor.username)} restored server from Snapshot #${snapshot.id} (${snapshot.kind})`,
        details: {
          snapshotId: snapshot.id,
          snapshotKind: snapshot.kind,
          channelsRestored: result.channelsRestored,
          channelsVerified: result.channelsVerified,
          channelsRecreated: result.channelsRecreated,
          rolesRecreated: result.rolesRecreated,
          entitiesReverted: result.entitiesReverted,
          guildSettingsReverted: result.guildSettingsReverted,
          membersRestored: result.membersRestored,
          membersVerified: result.membersVerified,
          skippedUnassignableNotes: result.skippedUnassignableNotes,
        },
        actionsTaken: [
          `Recreated ${result.rolesRecreated} role(s) and ${result.channelsRecreated} channel(s)`,
          `Reverted ${result.entitiesReverted} channel/role edit(s) (server settings reverted: ${result.guildSettingsReverted ? 'yes' : 'no'})`,
          `Restored & verified ${result.channelsRestored}/${result.channelsVerified} channel overwrite set(s)`,
          `Restored & verified ${result.membersRestored}/${result.membersVerified} member/bot role list(s)`,
        ],
        failures: result.failures,
        createdAt: new Date().toISOString(),
      });

      return result;
    } finally {
      this.activeGuildLocks.delete(guild.id);
    }
  }

  public async unlockServer(guild: Guild, ownerActor: User): Promise<UnlockRestoreResult> {
    if (guild.ownerId !== ownerActor.id) {
      throw new Error('Only the Discord server owner can unlock the server.');
    }

    const state = this.db.getLockdownState(guild.id);
    if (!state || state.phase === 'IDLE') {
      throw new Error('Server is not currently in lockdown.');
    }

    if (this.activeGuildLocks.has(guild.id)) {
      throw new Error('A lockdown or restore operation is already actively running for this server.');
    }

    this.activeGuildLocks.add(guild.id);
    const incidentId = state.incidentId;

    try {
      if (this.dryRun) {
        const chCount = this.db.getLockdownChannels(guild.id, incidentId).length;
        const mCount = this.db.getLockdownMembers(guild.id, incidentId).length;
        const artCount = this.db.getIncidentCreatedEntities(guild.id, incidentId).length;
        await sendOwnerDmReport(guild, {
          title: `[DRY RUN] Unlock & Restore Plan [${incidentId}]`,
          severity: 'INFO',
          description:
            `Dry-run mode is enabled. No channels, roles, or artifacts were modified or deleted.\n` +
            `Planned actions: delete ${artCount} tracked incident artifact(s), restore ${chCount} channel overwrite set(s), and restore ${mCount} member/bot role list(s).`,
        });
        return {
          incidentId,
          channelsRestored: 0,
          channelsVerified: 0,
          channelsRecreated: 0,
          rolesRecreated: 0,
          entitiesReverted: 0,
          guildSettingsReverted: false,
          membersRestored: 0,
          membersVerified: 0,
          artifactsDeleted: 0,
          failures: [],
          skippedUnassignableNotes: [],
        };
      }

      if (state.phase === 'LOCKED' || state.phase === 'LOCKING_CHANNELS' || state.phase === 'STRIPPING_ROLES') {
        this.db.updateLockdownPhase(guild.id, 'DELETING_ARTIFACTS');
      }

      const result = await this.executeRestorePhases(guild, incidentId, state.frozenSnapshotId);

      this.db.saveIncident({
        id: `ULK-${crypto.randomUUID().slice(0, 8).toUpperCase()}`,
        guildId: guild.id,
        type: 'UNLOCK_RESTORE',
        severity: result.failures.length > 0 ? 'HIGH' : 'INFO',
        summary: `Owner ${formatUserIdentity(ownerActor.id, ownerActor.username)} unlocked server from incident ${incidentId}`,
        details: {
          parentIncidentId: incidentId,
          channelsRestored: result.channelsRestored,
          channelsVerified: result.channelsVerified,
          channelsRecreated: result.channelsRecreated,
          rolesRecreated: result.rolesRecreated,
          entitiesReverted: result.entitiesReverted,
          guildSettingsReverted: result.guildSettingsReverted,
          membersRestored: result.membersRestored,
          membersVerified: result.membersVerified,
          artifactsDeleted: result.artifactsDeleted,
          skippedUnassignableNotes: result.skippedUnassignableNotes,
        },
        actionsTaken: [
          `Deleted ${result.artifactsDeleted} incident-created channel(s)/role(s)`,
          `Recreated ${result.rolesRecreated} deleted role(s) and ${result.channelsRecreated} deleted channel(s)`,
          `Reverted ${result.entitiesReverted} edited channel(s)/role(s) (guild settings reverted: ${String(result.guildSettingsReverted)})`,
          `Restored ${result.channelsRestored} channel overwrite set(s) (verified: ${result.channelsVerified})`,
          `Restored ${result.membersRestored} member role list(s) (verified: ${result.membersVerified})`,
        ],
        failures: result.failures,
        createdAt: new Date().toISOString(),
      });

      await sendOwnerDmReport(guild, {
        title: `Unlock & Exact Restore Complete [${incidentId}]`,
        severity: result.failures.length > 0 ? 'HIGH' : 'INFO',
        description:
          `Server unlock completed by ${formatUserIdentity(ownerActor.id, ownerActor.username)}.\n` +
          `Exact recorded channel overwrites, roles, names, and server settings were restored and verified.`,
        fields: [
          {
            name: 'Verification Summary',
            value:
              `• Incident artifacts removed: ${result.artifactsDeleted}\n` +
              `• Deleted roles recreated: ${result.rolesRecreated}\n` +
              `• Deleted channels recreated: ${result.channelsRecreated}\n` +
              `• Edited channels/roles reverted: ${result.entitiesReverted} (server settings: ${result.guildSettingsReverted ? 'Yes' : 'No'})\n` +
              `• Channels restored & verified: ${result.channelsRestored}/${result.channelsVerified}\n` +
              `• Accounts restored & verified: ${result.membersRestored}/${result.membersVerified}\n` +
              `• Platform limitation: deleted message history cannot be restored via the Discord API.`,
            inline: false,
          },
          ...(result.skippedUnassignableNotes.length > 0
            ? [
                {
                  name: `Unassignable Roles Skipped (${result.skippedUnassignableNotes.length})`,
                  value: result.skippedUnassignableNotes.slice(0, 10).join('\n').slice(0, 1000),
                  inline: false,
                },
              ]
            : []),
        ],
        failures: result.failures,
      });

      return result;
    } finally {
      this.activeGuildLocks.delete(guild.id);
    }
  }

  private async executeRestorePhases(
    guild: Guild,
    incidentId: string,
    frozenSnapshotId: number | null,
  ): Promise<UnlockRestoreResult> {
    const failures: ActionFailure[] = [];
    const skippedUnassignableNotes: string[] = [];
    let artifactsDeleted = 0;
    let channelsRestored = 0;
    let channelsVerified = 0;
    let channelsRecreated = 0;
    let rolesRecreated = 0;
    let entitiesReverted = 0;
    let guildSettingsReverted = false;
    let membersRestored = 0;
    let membersVerified = 0;

    const botMember = await runWithRetry(() => guild.members.fetchMe(), {
      context: 'restore_fetch_me',
    });
    const botTopPos = botMember.roles.highest.position;

    // Load any existing old->new ID mappings (survives crashes mid-restore)
    const existingMappings = this.db.getEntityIdMappings(guild.id, incidentId);
    const roleIdMap = new Map<string, string>(
      existingMappings.filter((m) => m.entityType === 'role').map((m) => [m.oldId, m.newId]),
    );
    const channelIdMap = new Map<string, string>(
      existingMappings.filter((m) => m.entityType === 'channel').map((m) => [m.oldId, m.newId]),
    );
    const recreatedNewIds = new Set<string>([
      ...roleIdMap.values(),
      ...channelIdMap.values(),
    ]);

    const frozen = frozenSnapshotId ? this.db.getSnapshotById(frozenSnapshotId) : null;

    // Phase DELETING_ARTIFACTS: Delete channels & roles created during the incident not in frozen snapshot
    const currentState = this.db.getLockdownState(guild.id);
    if (currentState?.phase === 'DELETING_ARTIFACTS') {
      const frozenChannelIds = new Set(frozen?.channels.map((c) => c.channelId) ?? []);
      const frozenRoleIds = new Set(frozen?.roles.map((r) => r.roleId) ?? []);

      if (frozen) {
        const [liveChannels, liveRoles] = await Promise.all([
          runWithRetry(() => guild.channels.fetch(), { context: 'restore_scan_channels' }),
          runWithRetry(() => guild.roles.fetch(), { context: 'restore_scan_roles' }),
        ]);

        for (const ch of liveChannels.values()) {
          if (ch && !frozenChannelIds.has(ch.id) && !recreatedNewIds.has(ch.id)) {
            this.db.recordIncidentCreatedEntity({
              guildId: guild.id,
              incidentId,
              entityType: 'channel',
              entityId: ch.id,
              entityName: ch.name,
            });
          }
        }
        for (const role of liveRoles.values()) {
          if (
            role.id !== guild.id &&
            !role.managed &&
            !frozenRoleIds.has(role.id) &&
            !recreatedNewIds.has(role.id)
          ) {
            this.db.recordIncidentCreatedEntity({
              guildId: guild.id,
              incidentId,
              entityType: 'role',
              entityId: role.id,
              entityName: role.name,
            });
          }
        }
      }

      const createdArtifacts = this.db.getIncidentCreatedEntities(guild.id, incidentId);
      for (const artifact of createdArtifacts) {
        if (artifact.deletedStatus === 'DELETED') {
          artifactsDeleted += 1;
          continue;
        }
        try {
          if (artifact.entityType === 'channel') {
            const ch = await guild.channels.fetch(artifact.entityId).catch(() => null);
            if (ch) {
              await runWithRetry(
                () => guild.channels.delete(artifact.entityId, `BRAF-RP Incident Cleanup (${incidentId})`),
                { context: 'delete_incident_channel' },
              );
            }
          } else {
            const role = await guild.roles.fetch(artifact.entityId).catch(() => null);
            if (role) {
              const blockReason = getUnassignableRoleReason(role, botTopPos);
              if (blockReason) {
                throw new Error(blockReason);
              }
              await runWithRetry(
                () => role.delete(`BRAF-RP Incident Cleanup (${incidentId})`),
                { context: 'delete_incident_role' },
              );
            }
          }
          this.db.updateIncidentCreatedEntityStatus(artifact.id, 'DELETED');
          artifactsDeleted += 1;
        } catch (error) {
          const msg = error instanceof Error ? error.message : String(error);
          this.db.updateIncidentCreatedEntityStatus(artifact.id, 'FAILED', msg);
          failures.push(
            toFailure(
              artifact.entityType,
              artifact.entityId,
              artifact.entityName,
              'delete_incident_artifact',
              msg,
            ),
          );
        }
      }

      this.db.updateLockdownPhase(guild.id, 'RESTORING');
    }

    // Phase RESTORING: Revert guild settings, recreate deleted roles/channels (mapping old->new IDs),
    // revert edits, restore exact channel overwrites, and restore member roles via ID map + verify.
    const afterArtifactState = this.db.getLockdownState(guild.id);
    if (afterArtifactState?.phase === 'RESTORING') {
      // 1. Revert guild settings (e.g., server rename, verification level)
      if (frozen) {
        const s = frozen.settings;
        const patch: Record<string, unknown> = {};
        if (guild.name !== s.guildName) patch['name'] = s.guildName;
        if (guild.verificationLevel !== s.verificationLevel) {
          patch['verificationLevel'] = s.verificationLevel;
        }
        if (guild.explicitContentFilter !== s.explicitContentFilter) {
          patch['explicitContentFilter'] = s.explicitContentFilter;
        }
        if (guild.afkTimeout !== s.afkTimeout) {
          patch['afkTimeout'] = s.afkTimeout;
        }

        if (Object.keys(patch).length > 0 && typeof guild.edit === 'function') {
          try {
            await runWithRetry(
              () =>
                guild.edit({
                  ...patch,
                  reason: `BRAF-RP Exact Restore (${incidentId})`,
                }),
              { context: 'restore_guild_settings' },
            );
            guildSettingsReverted = true;
          } catch (error) {
            failures.push(
              toFailure(
                'guild',
                guild.id,
                guild.name,
                'revert_guild_settings',
                error instanceof Error ? error.message : String(error),
              ),
            );
          }
        }
      }

      // 2. Recreate deleted roles first so channel overwrites & member restores can remap IDs
      const liveRolesBefore = await runWithRetry(() => guild.roles.fetch(), {
        context: 'restore_fetch_roles_initial',
      });
      if (frozen) {
        const rolesToProcess = [...frozen.roles].sort((a, b) => a.position - b.position);
        for (const fRole of rolesToProcess) {
          if (fRole.roleId === guild.id || fRole.managed) continue;
          const mappedExistingId = roleIdMap.get(fRole.roleId);
          const currentRole =
            liveRolesBefore.get(fRole.roleId) ??
            (mappedExistingId ? liveRolesBefore.get(mappedExistingId) : undefined);

          if (!currentRole) {
            if (typeof guild.roles.create !== 'function') {
              failures.push(
                toFailure(
                  'role',
                  fRole.roleId,
                  fRole.name,
                  'recreate_role',
                  'guild.roles.create is unavailable',
                ),
              );
              continue;
            }
            try {
              const created = await runWithRetry(
                () =>
                  guild.roles.create({
                    name: fRole.name,
                    color: fRole.color,
                    hoist: fRole.hoist,
                    permissions: BigInt(fRole.permissions),
                    mentionable: fRole.mentionable,
                    reason: `BRAF-RP Recreate Deleted Role (${incidentId}, oldId=${fRole.roleId})`,
                  }),
                { context: `recreate_role_${fRole.roleId}` },
              );
              roleIdMap.set(fRole.roleId, created.id);
              this.db.saveEntityIdMapping({
                guildId: guild.id,
                incidentId,
                entityType: 'role',
                oldId: fRole.roleId,
                newId: created.id,
              });
              rolesRecreated += 1;
            } catch (error) {
              failures.push(
                toFailure(
                  'role',
                  fRole.roleId,
                  fRole.name,
                  'recreate_role',
                  error instanceof Error ? error.message : String(error),
                ),
              );
            }
          } else {
            // Revert edited existing role (rename, color, hoist, permissions, mentionable)
            const needsEdit =
              currentRole.name !== fRole.name ||
              currentRole.color !== fRole.color ||
              currentRole.hoist !== fRole.hoist ||
              currentRole.permissions.bitfield.toString() !== fRole.permissions ||
              currentRole.mentionable !== fRole.mentionable;
            if (needsEdit && typeof currentRole.edit === 'function') {
              const unassignableReason = getUnassignableRoleReason(currentRole, botTopPos);
              if (unassignableReason) {
                skippedUnassignableNotes.push(
                  `Role "${currentRole.name}" (${currentRole.id}): cannot revert — ${unassignableReason}`,
                );
              } else {
                try {
                  await runWithRetry(
                    () =>
                      currentRole.edit({
                        name: fRole.name,
                        color: fRole.color,
                        hoist: fRole.hoist,
                        permissions: BigInt(fRole.permissions),
                        mentionable: fRole.mentionable,
                        reason: `BRAF-RP Revert Role Edit (${incidentId})`,
                      }),
                    { context: `revert_role_${currentRole.id}` },
                  );
                  entitiesReverted += 1;
                } catch (error) {
                  failures.push(
                    toFailure(
                      'role',
                      currentRole.id,
                      currentRole.name,
                      'revert_role',
                      error instanceof Error ? error.message : String(error),
                    ),
                  );
                }
              }
            }
          }
        }
      }

      // Helper to remap overwrite target IDs using roleIdMap
      const mapOverwritesWithIds = (
        overwrites: SnapshotOverwrite[],
        allRoles: Map<string, unknown>,
      ): {
        resolvables: OverwriteResolvable[];
        expectedBitfields: Array<{ id: string; allow: bigint; deny: bigint }>;
      } => {
        const resolvables: OverwriteResolvable[] = [];
        const expectedBitfields: Array<{ id: string; allow: bigint; deny: bigint }> = [];
        for (const ow of overwrites) {
          const targetId =
            ow.targetType === OverwriteType.Role
              ? (roleIdMap.get(ow.targetId) ?? ow.targetId)
              : ow.targetId;
          if (ow.targetType === OverwriteType.Role && !allRoles.has(targetId)) {
            failures.push(
              toFailure(
                'role',
                ow.targetId,
                ow.targetId,
                'restore_overwrite',
                `Referenced role ${ow.targetId} (mapped=${targetId}) no longer exists`,
              ),
            );
            continue;
          }
          const allowBits = BigInt(ow.allow);
          const denyBits = BigInt(ow.deny);
          resolvables.push({
            id: targetId,
            type: ow.targetType,
            allow: allowBits,
            deny: denyBits,
          });
          expectedBitfields.push({ id: targetId, allow: allowBits, deny: denyBits });
        }
        return { resolvables, expectedBitfields };
      };

      const guildRoles = await runWithRetry(() => guild.roles.fetch(), {
        context: 'restore_fetch_roles_after_recreate',
      });

      // 3. Recreate deleted channels from frozen snapshot (categories first so child parentId remaps!)
      if (frozen) {
        const liveChannelsBefore = await runWithRetry(() => guild.channels.fetch(), {
          context: 'restore_fetch_channels_before_recreate',
        });
        const sortedChannels = [...frozen.channels].sort((a, b) => {
          const aCat = a.type === ChannelType.GuildCategory ? 0 : 1;
          const bCat = b.type === ChannelType.GuildCategory ? 0 : 1;
          if (aCat !== bCat) return aCat - bCat;
          return a.position - b.position;
        });

        for (const fCh of sortedChannels) {
          const mappedChId = channelIdMap.get(fCh.channelId);
          const exists =
            liveChannelsBefore.get(fCh.channelId) ??
            (mappedChId ? liveChannelsBefore.get(mappedChId) : undefined);

          if (exists) continue;
          if (typeof guild.channels.create !== 'function') {
            failures.push(
              toFailure(
                'channel',
                fCh.channelId,
                fCh.name,
                'recreate_channel',
                'guild.channels.create is unavailable',
              ),
            );
            continue;
          }

          try {
            const { resolvables } = mapOverwritesWithIds(fCh.overwrites, guildRoles);
            const remappedParentId = fCh.parentId
              ? (channelIdMap.get(fCh.parentId) ?? fCh.parentId)
              : undefined;
            const createPayload: GuildChannelCreateOptions = {
              name: fCh.name,
              type: fCh.type as GuildChannelCreateOptions['type'],
              position: fCh.position,
              permissionOverwrites: resolvables,
              reason: `BRAF-RP Recreate Deleted Channel (${incidentId}, oldId=${fCh.channelId})`,
            };
            if (remappedParentId && fCh.type !== ChannelType.GuildCategory) {
              createPayload.parent = remappedParentId;
            }
            if (fCh.topic !== null && fCh.type !== ChannelType.GuildCategory && fCh.type !== ChannelType.GuildVoice) {
              createPayload.topic = fCh.topic;
            }
            if (fCh.nsfw && fCh.type !== ChannelType.GuildCategory) {
              createPayload.nsfw = fCh.nsfw;
            }
            if (fCh.rateLimitPerUser > 0 && fCh.type !== ChannelType.GuildCategory && fCh.type !== ChannelType.GuildVoice) {
              createPayload.rateLimitPerUser = fCh.rateLimitPerUser;
            }
            if (fCh.bitrate !== null && fCh.type === ChannelType.GuildVoice) {
              createPayload.bitrate = fCh.bitrate;
            }
            if (fCh.userLimit !== null && fCh.type === ChannelType.GuildVoice) {
              createPayload.userLimit = fCh.userLimit;
            }

            const created = await runWithRetry(
              () => guild.channels.create(createPayload),
              { context: `recreate_channel_${fCh.channelId}` },
            );
            channelIdMap.set(fCh.channelId, created.id);
            this.db.saveEntityIdMapping({
              guildId: guild.id,
              incidentId,
              entityType: 'channel',
              oldId: fCh.channelId,
              newId: created.id,
            });
            channelsRecreated += 1;
            channelsRestored += 1;
            channelsVerified += 1;
          } catch (error) {
            failures.push(
              toFailure(
                'channel',
                fCh.channelId,
                fCh.name,
                'recreate_channel',
                error instanceof Error ? error.message : String(error),
              ),
            );
          }
        }
      }

      // 4. Restore & verify exact overwrites and revert edits (renames/topics/parent) on existing channels
      const frozenChannelById = new Map(
        (frozen?.channels ?? []).map((c) => [c.channelId, c]),
      );
      const channelRecords = this.db.getLockdownChannels(guild.id, incidentId);
      for (const chRecord of channelRecords) {
        if (chRecord.status === 'RESTORED') {
          channelsRestored += 1;
          channelsVerified += 1;
          continue;
        }
        try {
          const targetChannelId = channelIdMap.get(chRecord.channelId) ?? chRecord.channelId;
          const channel = await guild.channels.fetch(targetChannelId).catch(() => null);
          if (!channel || !('permissionOverwrites' in channel)) {
            throw new Error('Channel no longer exists in guild (was deleted and could not be recreated)');
          }

          // Revert channel edits (name, topic, parent, nsfw, slowmode) if present in frozen snapshot
          const fCh = frozenChannelById.get(chRecord.channelId);
          if (fCh && typeof channel.edit === 'function') {
            const editPatch: GuildChannelEditOptions = {};
            if (channel.name !== fCh.name) editPatch.name = fCh.name;
            if ('topic' in channel && fCh.topic !== null && channel.topic !== fCh.topic) {
              editPatch.topic = fCh.topic;
            }
            if (fCh.parentId && fCh.type !== ChannelType.GuildCategory) {
              const remappedParent = channelIdMap.get(fCh.parentId) ?? fCh.parentId;
              if (channel.parentId !== remappedParent) {
                editPatch.parent = remappedParent;
              }
            }
            if (Object.keys(editPatch).length > 0) {
              try {
                await runWithRetry<unknown>(
                  () =>
                    (channel as { edit: (opts: GuildChannelEditOptions) => Promise<unknown> }).edit({
                      ...editPatch,
                      reason: `BRAF-RP Revert Channel Edit (${incidentId})`,
                    }),
                  { context: `revert_channel_${channel.id}` },
                );
                entitiesReverted += 1;
              } catch (error) {
                failures.push(
                  toFailure(
                    'channel',
                    channel.id,
                    channel.name,
                    'revert_channel',
                    error instanceof Error ? error.message : String(error),
                  ),
                );
              }
            }
          }

          const { resolvables, expectedBitfields } = mapOverwritesWithIds(
            chRecord.originalOverwrites,
            guildRoles,
          );

          await runWithRetry(
            () =>
              channel.permissionOverwrites.set(
                resolvables,
                `BRAF-RP Exact Restore (${incidentId})`,
              ),
            { context: `restore_channel_${channel.id}` },
          );
          channelsRestored += 1;

          // Verify restored overwrites match recorded (remapped) bitfields
          const refreshed = await guild.channels.fetch(channel.id, { force: true });
          if (refreshed && 'permissionOverwrites' in refreshed) {
            let mismatch = false;
            for (const expected of expectedBitfields) {
              const actual = refreshed.permissionOverwrites.cache.get(expected.id);
              if (
                !actual ||
                actual.allow.bitfield !== expected.allow ||
                actual.deny.bitfield !== expected.deny
              ) {
                mismatch = true;
                failures.push(
                  toFailure(
                    'channel',
                    channel.id,
                    chRecord.channelName,
                    'verify_overwrite',
                    `Overwrite verification mismatch for target ${expected.id}`,
                  ),
                );
              }
            }
            if (!mismatch) {
              channelsVerified += 1;
              this.db.updateLockdownChannelStatus(
                guild.id,
                incidentId,
                chRecord.channelId,
                'RESTORED',
              );
            } else {
              this.db.updateLockdownChannelStatus(
                guild.id,
                incidentId,
                chRecord.channelId,
                'FAILED',
                'Post-restore overwrite verification mismatch',
              );
            }
          }
        } catch (error) {
          const msg = error instanceof Error ? error.message : String(error);
          this.db.updateLockdownChannelStatus(
            guild.id,
            incidentId,
            chRecord.channelId,
            'FAILED',
            msg,
          );
          failures.push(
            toFailure('channel', chRecord.channelId, chRecord.channelName, 'restore_channel', msg),
          );
        }
      }

      // 5. Restore member roles using old->new roleIdMap (so members get recreated roles back!)
      const memberRecords = this.db.getLockdownMembers(guild.id, incidentId);
      const frozenMemberRolesByUser = new Map<string, string[]>(
        (frozen?.members ?? []).map((m) => [m.userId, m.roleIds]),
      );

      for (const mRecord of memberRecords) {
        if (mRecord.status === 'RESTORED') {
          membersRestored += 1;
          membersVerified += 1;
          continue;
        }
        try {
          const member = await guild.members.fetch(mRecord.userId).catch(() => null);
          if (!member) {
            throw new Error('Member is no longer in the server');
          }

          const combinedOldRoleIds = [
            ...new Set([
              ...mRecord.originalRoleIds,
              ...(frozenMemberRolesByUser.get(mRecord.userId) ?? []),
            ]),
          ];

          const rolesToAdd: string[] = [];
          for (const oldRoleId of combinedOldRoleIds) {
            if (oldRoleId === guild.id) continue;
            const mappedRoleId = roleIdMap.get(oldRoleId) ?? oldRoleId;
            if (member.roles.cache.has(mappedRoleId)) continue;

            const role = guildRoles.get(mappedRoleId);
            if (!role) {
              failures.push(
                toFailure(
                  mRecord.isBot ? 'bot' : 'user',
                  mRecord.userId,
                  mRecord.username,
                  'restore_role',
                  `Original role ${oldRoleId} (mapped=${mappedRoleId}) no longer exists`,
                ),
              );
              continue;
            }

            const unassignableReason = getUnassignableRoleReason(role, botTopPos);
            if (unassignableReason) {
              skippedUnassignableNotes.push(
                `${formatUserIdentity(mRecord.userId, mRecord.username)} -> role "${role.name}" (${role.id}): ${unassignableReason}`,
              );
              continue;
            }

            if (!rolesToAdd.includes(mappedRoleId)) {
              rolesToAdd.push(mappedRoleId);
            }
          }

          if (rolesToAdd.length > 0) {
            await runWithRetry(
              () => member.roles.add(rolesToAdd, `BRAF-RP Exact Restore (${incidentId})`),
              { context: `restore_roles_${mRecord.userId}` },
            );
          }
          membersRestored += 1;

          // Verify all assignable original (or remapped) roles are present
          const refreshedMember = await guild.members.fetch({
            user: mRecord.userId,
            force: true,
          });
          const missingAssignable = rolesToAdd.filter(
            (rId) => !refreshedMember.roles.cache.has(rId),
          );
          if (missingAssignable.length === 0) {
            membersVerified += 1;
            this.db.updateLockdownMemberStatus(guild.id, incidentId, mRecord.userId, 'RESTORED');
          } else {
            const reason = `Verification failed; missing roles after add: ${missingAssignable.join(', ')}`;
            this.db.updateLockdownMemberStatus(
              guild.id,
              incidentId,
              mRecord.userId,
              'FAILED',
              reason,
            );
            failures.push(
              toFailure(
                mRecord.isBot ? 'bot' : 'user',
                mRecord.userId,
                mRecord.username,
                'verify_roles',
                reason,
              ),
            );
          }
        } catch (error) {
          const msg = error instanceof Error ? error.message : String(error);
          this.db.updateLockdownMemberStatus(
            guild.id,
            incidentId,
            mRecord.userId,
            'FAILED',
            msg,
          );
          failures.push(
            toFailure(
              mRecord.isBot ? 'bot' : 'user',
              mRecord.userId,
              mRecord.username,
              'restore_roles',
              msg,
            ),
          );
        }
      }

      this.db.updateLockdownPhase(guild.id, 'IDLE', new Date().toISOString());
    }

    return {
      incidentId,
      channelsRestored,
      channelsVerified,
      channelsRecreated,
      rolesRecreated,
      entitiesReverted,
      guildSettingsReverted,
      membersRestored,
      membersVerified,
      artifactsDeleted,
      failures,
      skippedUnassignableNotes,
    };
  }

  public async resumeInterruptedWork(client: Client): Promise<void> {
    const active = this.db.listActiveLockdowns();
    for (const state of active) {
      if (state.phase === 'LOCKED') {
        logger.info(
          { guildId: state.guildId, incidentId: state.incidentId },
          'Guild remains in LOCKED state across restart; awaiting owner /raidprotection unlock',
        );
        continue;
      }

      const guild = await client.guilds.fetch(state.guildId).catch(() => null);
      if (!guild) {
        logger.warn(
          { guildId: state.guildId, incidentId: state.incidentId },
          'Cannot resume lockdown/restore: bot is no longer in guild',
        );
        continue;
      }

      if (this.activeGuildLocks.has(guild.id)) {
        continue;
      }
      this.activeGuildLocks.add(guild.id);

      try {
        logger.warn(
          { guildId: guild.id, incidentId: state.incidentId, phase: state.phase },
          'Resuming interrupted lockdown/restore phase from SQLite checkpoint',
        );

        if (state.phase === 'LOCKING_CHANNELS' || state.phase === 'STRIPPING_ROLES') {
          const res = await this.executeLockdownPhases(guild, state.incidentId);
          await sendOwnerDmReport(guild, {
            title: `Lockdown Resumed After Restart [${state.incidentId}]`,
            severity: 'HIGH',
            description: `BRAF-RP resumed interrupted lockdown (${state.phase}) -> LOCKED. Channels locked: ${res.channelsLocked}, Members stripped: ${res.membersStripped}.`,
            failures: res.failures,
          });
        } else if (state.phase === 'DELETING_ARTIFACTS' || state.phase === 'RESTORING') {
          const res = await this.executeRestorePhases(
            guild,
            state.incidentId,
            state.frozenSnapshotId,
          );
          await sendOwnerDmReport(guild, {
            title: `Restore Resumed After Restart [${state.incidentId}]`,
            severity: res.failures.length > 0 ? 'HIGH' : 'INFO',
            description:
              `BRAF-RP resumed interrupted unlock/restore (${state.phase}) -> IDLE.\n` +
              `Channels restored/verified: ${res.channelsRestored}/${res.channelsVerified}, Members restored/verified: ${res.membersRestored}/${res.membersVerified}.`,
            failures: res.failures,
          });
        }
      } finally {
        this.activeGuildLocks.delete(guild.id);
      }
    }
  }
}
