import {
  PermissionFlagsBits,
  type Guild,
  type GuildBasedChannel,
  type Role,
} from 'discord.js';
import type { RaidDatabase } from '../db/database.js';
import type {
  GuildSnapshot,
  SnapshotChannel,
  SnapshotGuildSettings,
  SnapshotKind,
  SnapshotMemberRole,
  SnapshotOverwrite,
  SnapshotRole,
  TombstoneEntityType,
  TombstoneEventType,
} from '../types/raid.js';
import { logger } from '../utils/logger.js';
import { runWithRetry } from './rateLimiter.js';

export interface ExternalAppExposure {
  channelId: string;
  channelName: string;
  channelType: number;
  exposedTargets: Array<{ targetId: string; targetName: string; source: 'everyone_role' | 'role' | 'channel_overwrite' }>;
}

const LIVE_MEMBERS_FETCH_MIN_INTERVAL_MS = 5 * 60_000;
const DEFAULT_OPCODE8_COOLDOWN_MS = 35_000;

export class SnapshotService {
  private readonly pendingLiveRefreshTimers = new Map<string, NodeJS.Timeout>();
  private readonly lastKnownChannels = new Map<string, Map<string, SnapshotChannel>>();
  private readonly lastKnownRoles = new Map<string, Map<string, SnapshotRole>>();
  private readonly lastKnownSettings = new Map<string, SnapshotGuildSettings>();
  private readonly lastMembersFetchAt = new Map<string, number>();
  private readonly membersFetchCooldownUntil = new Map<string, number>();

  constructor(private readonly db: RaidDatabase) {}

  public scheduleLiveSnapshotRefresh(guild: Guild, delayMs = 5000): void {
    const lockdown = this.db.getLockdownState(guild.id);
    if (lockdown && lockdown.phase !== 'IDLE') {
      // Do NOT overwrite the live/pre-incident baseline during an active lockdown or restore
      return;
    }

    const existing = this.pendingLiveRefreshTimers.get(guild.id);
    if (existing) {
      clearTimeout(existing);
    }

    const timer = setTimeout(() => {
      this.pendingLiveRefreshTimers.delete(guild.id);
      void this.captureSnapshot(guild, 'LIVE').catch((err) => {
        logger.error(
          { guildId: guild.id, err: err instanceof Error ? err.message : String(err) },
          'Failed scheduled live snapshot refresh',
        );
      });
    }, delayMs);

    this.pendingLiveRefreshTimers.set(guild.id, timer);
  }

  public cancelScheduledLiveRefresh(guildId: string): void {
    const existing = this.pendingLiveRefreshTimers.get(guildId);
    if (existing) {
      clearTimeout(existing);
      this.pendingLiveRefreshTimers.delete(guildId);
    }
  }

  private async fetchMembersWithOpcode8Guard(
    guild: Guild,
    kind: SnapshotKind,
  ): Promise<Guild['members']['cache']> {
    const now = Date.now();
    const lastFetch = this.lastMembersFetchAt.get(guild.id) ?? 0;
    const cooldownUntil = this.membersFetchCooldownUntil.get(guild.id) ?? 0;
    const hasCache = guild.members.cache.size > 0;

    // Respect active Discord Gateway Opcode 8 cooldown window
    if (now < cooldownUntil && hasCache) {
      return guild.members.cache;
    }

    // With GuildMembers intent enabled, discord.js keeps members.cache updated live.
    // Skip redundant Opcode 8 full-guild fetches on frequent LIVE snapshot refreshes.
    if (kind === 'LIVE' && hasCache && now - lastFetch < LIVE_MEMBERS_FETCH_MIN_INTERVAL_MS) {
      return guild.members.cache;
    }

    try {
      const fetched = await guild.members.fetch();
      this.lastMembersFetchAt.set(guild.id, Date.now());
      this.membersFetchCooldownUntil.delete(guild.id);
      return fetched;
    } catch (err) {
      const message = err instanceof Error ? err.message : String(err);
      const retryMatch = /retry after\s+([\d.]+)\s*s/i.exec(message);
      const isOpcode8RateLimit = /opcode\s*8|rate\s*limit/i.test(message);
      if (isOpcode8RateLimit) {
        const retrySec = retryMatch ? Number.parseFloat(retryMatch[1] ?? '') : NaN;
        const cooldownMs =
          Number.isFinite(retrySec) && retrySec > 0
            ? Math.ceil((retrySec + 2) * 1000)
            : DEFAULT_OPCODE8_COOLDOWN_MS;
        this.membersFetchCooldownUntil.set(guild.id, Date.now() + cooldownMs);
        // Treat cached members as fresh enough during cooldown so we don't keep hammering Opcode 8
        if (hasCache) {
          this.lastMembersFetchAt.set(guild.id, Date.now());
          logger.debug(
            { guildId: guild.id, cooldownSec: Math.round(cooldownMs / 1000) },
            'snapshot_fetch_members skipped due to Discord opcode 8 rate limit; using live members.cache',
          );
          return guild.members.cache;
        }
      }
      logger.warn(
        { guildId: guild.id, err: message },
        'snapshot_fetch_members failed; falling back to members.cache',
      );
      return guild.members.cache;
    }
  }

  public async captureSnapshot(
    guild: Guild,
    kind: SnapshotKind = 'LIVE',
    incidentId?: string,
  ): Promise<GuildSnapshot> {
    const [rolesCollection, channelsCollection, membersCollection] = await Promise.all([
      runWithRetry(() => guild.roles.fetch(), { context: 'snapshot_fetch_roles' }).catch((err) => {
        logger.warn(
          { guildId: guild.id, err: err instanceof Error ? err.message : String(err) },
          'snapshot_fetch_roles failed; falling back to roles.cache',
        );
        return guild.roles.cache;
      }),
      runWithRetry(() => guild.channels.fetch(), { context: 'snapshot_fetch_channels' }).catch((err) => {
        logger.warn(
          { guildId: guild.id, err: err instanceof Error ? err.message : String(err) },
          'snapshot_fetch_channels failed; falling back to channels.cache',
        );
        return guild.channels.cache;
      }),
      this.fetchMembersWithOpcode8Guard(guild, kind),
    ]);

    const settings = this.serializeGuildSettings(guild);

    const roles: SnapshotRole[] = [];
    for (const role of rolesCollection.values()) {
      roles.push(this.serializeRole(role));
    }

    const channels: SnapshotChannel[] = [];
    for (const channel of channelsCollection.values()) {
      if (!channel) {
        continue;
      }
      channels.push(this.serializeChannel(channel));
    }

    const members: SnapshotMemberRole[] = [];
    for (const member of membersCollection.values()) {
      const roleIds = member.roles.cache
        .filter((r) => r.id !== guild.id)
        .map((r) => r.id);
      members.push({
        userId: member.id,
        username: member.user.username,
        isBot: member.user.bot,
        roleIds,
      });
    }

    if (kind === 'LIVE') {
      this.cacheLastKnownState(guild.id, settings, roles, channels);
      // Opportunistically prune only tombstones strictly older than 24h
      this.db.pruneExpiredTombstones();
    }

    const capturedAt = new Date().toISOString();
    const id = this.db.saveSnapshot({
      guildId: guild.id,
      kind,
      incidentId: incidentId ?? null,
      capturedAt,
      settings,
      roles,
      channels,
      members,
    });

    const saved = this.db.getSnapshotById(id);
    if (!saved) {
      throw new Error(`Snapshot ${id} could not be read back after save`);
    }

    logger.debug(
      {
        guildId: guild.id,
        snapshotId: id,
        kind,
        rolesCount: roles.length,
        channelsCount: channels.length,
        membersCount: members.length,
      },
      'Captured guild snapshot',
    );
    return saved;
  }

  private cacheLastKnownState(
    guildId: string,
    settings: SnapshotGuildSettings,
    roles: SnapshotRole[],
    channels: SnapshotChannel[],
  ): void {
    this.lastKnownSettings.set(guildId, settings);
    this.lastKnownRoles.set(
      guildId,
      new Map(roles.map((r) => [r.roleId, r])),
    );
    this.lastKnownChannels.set(
      guildId,
      new Map(channels.map((c) => [c.channelId, c])),
    );
  }

  public getLastKnownChannel(guildId: string, channelId: string): SnapshotChannel | null {
    const cached = this.lastKnownChannels.get(guildId)?.get(channelId);
    if (cached) return cached;
    const live = this.db.getLatestSnapshot(guildId, 'LIVE');
    return live?.channels.find((c) => c.channelId === channelId) ?? null;
  }

  public getLastKnownRole(guildId: string, roleId: string): SnapshotRole | null {
    const cached = this.lastKnownRoles.get(guildId)?.get(roleId);
    if (cached) return cached;
    const live = this.db.getLatestSnapshot(guildId, 'LIVE');
    return live?.roles.find((r) => r.roleId === roleId) ?? null;
  }

  public getLastKnownGuildSettings(guildId: string): SnapshotGuildSettings | null {
    const cached = this.lastKnownSettings.get(guildId);
    if (cached) return cached;
    const live = this.db.getLatestSnapshot(guildId, 'LIVE');
    return live?.settings ?? null;
  }

  public recordTombstone(params: {
    guildId: string;
    entityType: TombstoneEntityType;
    eventType: TombstoneEventType;
    entityId: string;
    entityName: string;
    state: SnapshotChannel | SnapshotRole | SnapshotGuildSettings;
    actorId?: string | null;
    actorUsername?: string | null;
    occurredAt?: number;
  }): number {
    return this.db.recordTombstone(params);
  }

  public async freezePreIncidentSnapshot(
    guild: Guild,
    incidentId: string,
    incidentWindowStartMs?: number | null,
  ): Promise<number> {
    const existingFrozen = this.db.getLatestSnapshot(guild.id, 'FROZEN_INCIDENT');
    if (existingFrozen && existingFrozen.incidentId === incidentId) {
      return existingFrozen.id;
    }

    // Start from the latest LIVE snapshot (or capture fresh state if none exists yet)
    const baseSnapshot =
      this.db.getLatestSnapshot(guild.id, 'LIVE') ??
      (await this.captureSnapshot(guild, 'LIVE'));

    // Reconstruct true pre-incident state by replaying the EARLIEST tombstone per entity
    // inside the incident window [incidentWindowStartMs, now].
    const windowStart =
      typeof incidentWindowStartMs === 'number' && Number.isFinite(incidentWindowStartMs)
        ? incidentWindowStartMs
        : Date.now();
    const tombstones = this.db.getTombstonesSince(guild.id, windowStart);

    const roleMap = new Map<string, SnapshotRole>(
      baseSnapshot.roles.map((r) => [r.roleId, r]),
    );
    const channelMap = new Map<string, SnapshotChannel>(
      baseSnapshot.channels.map((c) => [c.channelId, c]),
    );
    let settings: SnapshotGuildSettings = { ...baseSnapshot.settings };

    const seenFirstChannel = new Set<string>();
    const seenFirstRole = new Set<string>();
    let seenFirstGuild = false;

    // Tombstones are ordered oldest-first (occurred_at ASC, id ASC),
    // so the FIRST tombstone seen for each entity holds its true pre-incident state.
    for (const tb of tombstones) {
      if (tb.entityType === 'channel') {
        if (!seenFirstChannel.has(tb.entityId)) {
          seenFirstChannel.add(tb.entityId);
          channelMap.set(tb.entityId, tb.state as SnapshotChannel);
        }
      } else if (tb.entityType === 'role') {
        if (!seenFirstRole.has(tb.entityId)) {
          seenFirstRole.add(tb.entityId);
          roleMap.set(tb.entityId, tb.state as SnapshotRole);
        }
      } else if (tb.entityType === 'guild') {
        if (!seenFirstGuild) {
          seenFirstGuild = true;
          settings = { ...(tb.state as SnapshotGuildSettings) };
        }
      }
    }

    return this.db.saveSnapshot({
      guildId: guild.id,
      kind: 'FROZEN_INCIDENT',
      incidentId,
      capturedAt: new Date(windowStart).toISOString(),
      settings,
      roles: [...roleMap.values()],
      channels: [...channelMap.values()],
      members: baseSnapshot.members,
    });
  }

  public serializeGuildSettings(guild: Guild): SnapshotGuildSettings {
    return {
      guildId: guild.id,
      guildName: guild.name,
      guildIcon: guild.icon,
      verificationLevel: guild.verificationLevel,
      explicitContentFilter: guild.explicitContentFilter,
      afkChannelId: guild.afkChannelId,
      afkTimeout: guild.afkTimeout,
      systemChannelId: guild.systemChannelId,
      rulesChannelId: guild.rulesChannelId,
      publicUpdatesChannelId: guild.publicUpdatesChannelId,
    };
  }

  public serializeRole(role: Role): SnapshotRole {
    return {
      roleId: role.id,
      name: role.name,
      color: role.color,
      hoist: role.hoist,
      position: role.position,
      permissions: role.permissions.bitfield.toString(),
      mentionable: role.mentionable,
      managed: role.managed,
      tagsJson: role.tags ? JSON.stringify(role.tags) : null,
    };
  }

  public serializeChannel(channel: GuildBasedChannel): SnapshotChannel {
    const overwrites: SnapshotOverwrite[] = [];
    if ('permissionOverwrites' in channel && channel.permissionOverwrites) {
      for (const ow of channel.permissionOverwrites.cache.values()) {
        overwrites.push({
          channelId: channel.id,
          targetId: ow.id,
          targetType: ow.type,
          allow: ow.allow.bitfield.toString(),
          deny: ow.deny.bitfield.toString(),
        });
      }
    }

    const topic = 'topic' in channel && typeof channel.topic === 'string' ? channel.topic : null;
    const nsfw = 'nsfw' in channel && typeof channel.nsfw === 'boolean' ? channel.nsfw : false;
    const rateLimitPerUser =
      'rateLimitPerUser' in channel && typeof channel.rateLimitPerUser === 'number'
        ? channel.rateLimitPerUser
        : 0;
    const bitrate =
      'bitrate' in channel && typeof channel.bitrate === 'number' ? channel.bitrate : null;
    const userLimit =
      'userLimit' in channel && typeof channel.userLimit === 'number' ? channel.userLimit : null;
    const position = 'position' in channel && typeof channel.position === 'number' ? channel.position : 0;

    return {
      channelId: channel.id,
      name: channel.name,
      type: channel.type,
      parentId: channel.parentId ?? null,
      position,
      topic,
      nsfw,
      rateLimitPerUser,
      bitrate,
      userLimit,
      overwrites,
    };
  }

  public async scanExternalAppsAllowed(guild: Guild): Promise<ExternalAppExposure[]> {
    const [channelsCollection, rolesCollection] = await Promise.all([
      runWithRetry(() => guild.channels.fetch(), { context: 'scan_ext_apps_channels' }),
      runWithRetry(() => guild.roles.fetch(), { context: 'scan_ext_apps_roles' }),
    ]);

    const everyoneRole = rolesCollection.get(guild.id);
    const everyoneAllowsExtApps = everyoneRole?.permissions.has(PermissionFlagsBits.UseExternalApps) ?? false;

    const rolesAllowingExtApps = [...rolesCollection.values()].filter(
      (r) => r.id !== guild.id && !r.managed && r.permissions.has(PermissionFlagsBits.UseExternalApps),
    );

    const exposures: ExternalAppExposure[] = [];

    for (const channel of channelsCollection.values()) {
      if (!channel || !channel.isTextBased() || !('permissionOverwrites' in channel)) {
        continue;
      }

      const exposedTargets: ExternalAppExposure['exposedTargets'] = [];
      const everyoneOw = channel.permissionOverwrites.cache.get(guild.id);

      const everyoneExplicitAllow = everyoneOw?.allow.has(PermissionFlagsBits.UseExternalApps) ?? false;
      const everyoneExplicitDeny = everyoneOw?.deny.has(PermissionFlagsBits.UseExternalApps) ?? false;

      if (everyoneExplicitAllow || (everyoneAllowsExtApps && !everyoneExplicitDeny)) {
        exposedTargets.push({
          targetId: guild.id,
          targetName: '@everyone',
          source: everyoneExplicitAllow ? 'channel_overwrite' : 'everyone_role',
        });
      }

      for (const role of rolesAllowingExtApps) {
        const permsInChannel = channel.permissionsFor(role);
        if (permsInChannel?.has(PermissionFlagsBits.UseExternalApps)) {
          exposedTargets.push({
            targetId: role.id,
            targetName: role.name,
            source: 'role',
          });
        }
      }

      for (const ow of channel.permissionOverwrites.cache.values()) {
        if (ow.id === guild.id) continue;
        if (ow.allow.has(PermissionFlagsBits.UseExternalApps)) {
          const roleName = rolesCollection.get(ow.id)?.name ?? `Target ${ow.id}`;
          if (!exposedTargets.some((t) => t.targetId === ow.id)) {
            exposedTargets.push({
              targetId: ow.id,
              targetName: roleName,
              source: 'channel_overwrite',
            });
          }
        }
      }

      if (exposedTargets.length > 0) {
        exposures.push({
          channelId: channel.id,
          channelName: channel.name,
          channelType: channel.type,
          exposedTargets,
        });
      }
    }

    return exposures;
  }
}
