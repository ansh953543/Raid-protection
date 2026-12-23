import Database from 'better-sqlite3';
import fs from 'node:fs';
import path from 'node:path';
import { DEFAULT_GUILD_CONFIG } from '../config/env.js';
import type {
  ActionFailure,
  EntityIdMapRecord,
  EntityTombstoneRecord,
  GuildConfigRecord,
  GuildIntegrationRecord,
  GuildSnapshot,
  IncidentCreatedEntityRecord,
  IncidentRecord,
  KickedRaiderRecord,
  LockdownChannelRecord,
  LockdownMemberRecord,
  LockdownPhase,
  LockdownStateRecord,
  MemberRoleSnapshotRecord,
  MonitoredBotRecord,
  SkippedRoleRecord,
  SnapshotChannel,
  SnapshotGuildSettings,
  SnapshotKind,
  SnapshotMemberRole,
  SnapshotOverwrite,
  SnapshotRole,
  TombstoneEntityType,
  TombstoneEventType,
  TrustedEntityRecord,
  TrustedEntityType,
} from '../types/raid.js';
import { applySchema } from './schema.js';

export interface SaveSnapshotInput {
  guildId: string;
  kind: SnapshotKind;
  incidentId?: string | null;
  capturedAt: string;
  settings: SnapshotGuildSettings;
  roles: SnapshotRole[];
  channels: SnapshotChannel[];
  members: SnapshotMemberRole[];
}

export class RaidDatabase {
  public readonly db: Database.Database;

  constructor(dbPath: string) {
    if (dbPath !== ':memory:') {
      const dir = path.dirname(dbPath);
      fs.mkdirSync(dir, { recursive: true });
    }
    this.db = new Database(dbPath);
    applySchema(this.db);
  }

  public close(): void {
    this.db.close();
  }

  public ping(): boolean {
    const row = this.db.prepare('SELECT 1 AS ok').get() as { ok: number } | undefined;
    return row?.ok === 1;
  }

  // -------------------- Guild Config --------------------

  public getGuildConfig(guildId: string): GuildConfigRecord {
    const row = this.db
      .prepare('SELECT * FROM guild_configs WHERE guild_id = ?')
      .get(guildId) as Record<string, unknown> | undefined;

    if (!row) {
      const now = new Date().toISOString();
      this.db
        .prepare(
          `INSERT INTO guild_configs (
            guild_id, member_action_threshold, member_action_window_sec,
            member_moderation_threshold, member_moderation_window_sec,
            bot_destructive_threshold, bot_destructive_window_sec,
            external_app_burst_threshold, external_app_burst_window_sec,
            external_app_repeat_threshold, installer_timeout_minutes,
            unverified_bot_monitor_hours, auto_lockdown_on_damage, updated_at
          ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
        )
        .run(
          guildId,
          DEFAULT_GUILD_CONFIG.memberActionThreshold,
          DEFAULT_GUILD_CONFIG.memberActionWindowSec,
          DEFAULT_GUILD_CONFIG.memberModerationThreshold,
          DEFAULT_GUILD_CONFIG.memberModerationWindowSec,
          DEFAULT_GUILD_CONFIG.botDestructiveThreshold,
          DEFAULT_GUILD_CONFIG.botDestructiveWindowSec,
          DEFAULT_GUILD_CONFIG.externalAppBurstThreshold,
          DEFAULT_GUILD_CONFIG.externalAppBurstWindowSec,
          DEFAULT_GUILD_CONFIG.externalAppRepeatThreshold,
          DEFAULT_GUILD_CONFIG.installerTimeoutMinutes,
          DEFAULT_GUILD_CONFIG.unverifiedBotMonitorHours,
          DEFAULT_GUILD_CONFIG.autoLockdownOnDamage ? 1 : 0,
          now,
        );
      return {
        guildId,
        ...DEFAULT_GUILD_CONFIG,
        updatedAt: now,
      };
    }

    return {
      guildId: String(row['guild_id']),
      memberActionThreshold: Number(row['member_action_threshold']),
      memberActionWindowSec: Number(row['member_action_window_sec']),
      memberModerationThreshold:
        row['member_moderation_threshold'] !== undefined && row['member_moderation_threshold'] !== null
          ? Number(row['member_moderation_threshold'])
          : DEFAULT_GUILD_CONFIG.memberModerationThreshold,
      memberModerationWindowSec:
        row['member_moderation_window_sec'] !== undefined && row['member_moderation_window_sec'] !== null
          ? Number(row['member_moderation_window_sec'])
          : DEFAULT_GUILD_CONFIG.memberModerationWindowSec,
      botDestructiveThreshold: Number(row['bot_destructive_threshold']),
      botDestructiveWindowSec: Number(row['bot_destructive_window_sec']),
      externalAppBurstThreshold: Number(row['external_app_burst_threshold']),
      externalAppBurstWindowSec: Number(row['external_app_burst_window_sec']),
      externalAppRepeatThreshold: Number(row['external_app_repeat_threshold']),
      installerTimeoutMinutes: Number(row['installer_timeout_minutes']),
      unverifiedBotMonitorHours: Number(row['unverified_bot_monitor_hours']),
      autoLockdownOnDamage: Number(row['auto_lockdown_on_damage']) === 1,
      updatedAt: String(row['updated_at']),
    };
  }

  public updateGuildConfig(
    guildId: string,
    patch: Partial<Omit<GuildConfigRecord, 'guildId' | 'updatedAt'>>,
  ): GuildConfigRecord {
    const current = this.getGuildConfig(guildId);
    const updated: GuildConfigRecord = {
      ...current,
      ...patch,
      updatedAt: new Date().toISOString(),
    };

    this.db
      .prepare(
        `UPDATE guild_configs SET
          member_action_threshold = ?,
          member_action_window_sec = ?,
          member_moderation_threshold = ?,
          member_moderation_window_sec = ?,
          bot_destructive_threshold = ?,
          bot_destructive_window_sec = ?,
          external_app_burst_threshold = ?,
          external_app_burst_window_sec = ?,
          external_app_repeat_threshold = ?,
          installer_timeout_minutes = ?,
          unverified_bot_monitor_hours = ?,
          auto_lockdown_on_damage = ?,
          updated_at = ?
        WHERE guild_id = ?`,
      )
      .run(
        updated.memberActionThreshold,
        updated.memberActionWindowSec,
        updated.memberModerationThreshold,
        updated.memberModerationWindowSec,
        updated.botDestructiveThreshold,
        updated.botDestructiveWindowSec,
        updated.externalAppBurstThreshold,
        updated.externalAppBurstWindowSec,
        updated.externalAppRepeatThreshold,
        updated.installerTimeoutMinutes,
        updated.unverifiedBotMonitorHours,
        updated.autoLockdownOnDamage ? 1 : 0,
        updated.updatedAt,
        guildId,
      );

    return updated;
  }

  // -------------------- Trusted Entities --------------------

  public addTrustedEntity(entry: Omit<TrustedEntityRecord, 'createdAt'>): TrustedEntityRecord {
    const createdAt = new Date().toISOString();
    this.db
      .prepare(
        `INSERT INTO trusted_entities (
          guild_id, entity_id, entity_type, label, added_by_id, added_by_username, created_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?)
        ON CONFLICT (guild_id, entity_id, entity_type) DO UPDATE SET
          label = excluded.label,
          added_by_id = excluded.added_by_id,
          added_by_username = excluded.added_by_username,
          created_at = excluded.created_at`,
      )
      .run(
        entry.guildId,
        entry.entityId,
        entry.entityType,
        entry.label,
        entry.addedById,
        entry.addedByUsername,
        createdAt,
      );

    return { ...entry, createdAt };
  }

  public removeTrustedEntity(
    guildId: string,
    entityId: string,
    entityType: TrustedEntityType,
  ): boolean {
    const res = this.db
      .prepare('DELETE FROM trusted_entities WHERE guild_id = ? AND entity_id = ? AND entity_type = ?')
      .run(guildId, entityId, entityType);
    return res.changes > 0;
  }

  public isTrustedEntity(
    guildId: string,
    entityId: string,
    entityType: TrustedEntityType,
  ): boolean {
    const row = this.db
      .prepare(
        'SELECT 1 FROM trusted_entities WHERE guild_id = ? AND entity_id = ? AND entity_type = ?',
      )
      .get(guildId, entityId, entityType);
    return row !== undefined;
  }

  public listTrustedEntities(
    guildId: string,
    entityType?: TrustedEntityType,
  ): TrustedEntityRecord[] {
    const rows = entityType
      ? (this.db
          .prepare(
            'SELECT * FROM trusted_entities WHERE guild_id = ? AND entity_type = ? ORDER BY created_at DESC',
          )
          .all(guildId, entityType) as Record<string, unknown>[])
      : (this.db
          .prepare('SELECT * FROM trusted_entities WHERE guild_id = ? ORDER BY entity_type, created_at DESC')
          .all(guildId) as Record<string, unknown>[]);

    return rows.map((row) => ({
      guildId: String(row['guild_id']),
      entityId: String(row['entity_id']),
      entityType: row['entity_type'] as TrustedEntityType,
      label: String(row['label']),
      addedById: String(row['added_by_id']),
      addedByUsername: String(row['added_by_username']),
      createdAt: String(row['created_at']),
    }));
  }

  // -------------------- Snapshots --------------------

  public saveSnapshot(input: SaveSnapshotInput): number {
    const tx = this.db.transaction((data: SaveSnapshotInput): number => {
      if (data.kind === 'LIVE') {
        // Keep only the latest LIVE snapshot per guild so disk remains compact,
        // while NEVER touching FROZEN_INCIDENT snapshots.
        const oldLive = this.db
          .prepare("SELECT id FROM snapshots WHERE guild_id = ? AND kind = 'LIVE'")
          .all(data.guildId) as Array<{ id: number }>;
        for (const item of oldLive) {
          this.db.prepare('DELETE FROM snapshots WHERE id = ?').run(item.id);
        }
      }

      const info = this.db
        .prepare(
          `INSERT INTO snapshots (
            guild_id, kind, incident_id, captured_at,
            guild_name, guild_icon, verification_level, explicit_content_filter,
            afk_channel_id, afk_timeout, system_channel_id, rules_channel_id, public_updates_channel_id
          ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
        )
        .run(
          data.guildId,
          data.kind,
          data.incidentId ?? null,
          data.capturedAt,
          data.settings.guildName,
          data.settings.guildIcon,
          data.settings.verificationLevel,
          data.settings.explicitContentFilter,
          data.settings.afkChannelId,
          data.settings.afkTimeout,
          data.settings.systemChannelId,
          data.settings.rulesChannelId,
          data.settings.publicUpdatesChannelId,
        );

      const snapshotId = Number(info.lastInsertRowid);

      const insertRole = this.db.prepare(
        `INSERT INTO snapshot_roles (
          snapshot_id, role_id, name, color, hoist, position, permissions, mentionable, managed, tags_json
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      );
      for (const role of data.roles) {
        insertRole.run(
          snapshotId,
          role.roleId,
          role.name,
          role.color,
          role.hoist ? 1 : 0,
          role.position,
          role.permissions,
          role.mentionable ? 1 : 0,
          role.managed ? 1 : 0,
          role.tagsJson,
        );
      }

      const insertChannel = this.db.prepare(
        `INSERT INTO snapshot_channels (
          snapshot_id, channel_id, name, type, parent_id, position, topic, nsfw,
          rate_limit_per_user, bitrate, user_limit
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      );
      const insertOverwrite = this.db.prepare(
        `INSERT INTO snapshot_overwrites (
          snapshot_id, channel_id, target_id, target_type, allow, deny
        ) VALUES (?, ?, ?, ?, ?, ?)`,
      );
      for (const channel of data.channels) {
        insertChannel.run(
          snapshotId,
          channel.channelId,
          channel.name,
          channel.type,
          channel.parentId,
          channel.position,
          channel.topic,
          channel.nsfw ? 1 : 0,
          channel.rateLimitPerUser,
          channel.bitrate,
          channel.userLimit,
        );
        for (const ow of channel.overwrites) {
          insertOverwrite.run(
            snapshotId,
            channel.channelId,
            ow.targetId,
            ow.targetType,
            ow.allow,
            ow.deny,
          );
        }
      }

      const insertMember = this.db.prepare(
        `INSERT INTO snapshot_member_roles (
          snapshot_id, user_id, username, is_bot, role_ids_json
        ) VALUES (?, ?, ?, ?, ?)`,
      );
      for (const member of data.members) {
        insertMember.run(
          snapshotId,
          member.userId,
          member.username,
          member.isBot ? 1 : 0,
          JSON.stringify(member.roleIds),
        );
      }

      return snapshotId;
    });

    return tx(input);
  }

  public cloneLatestLiveSnapshotAsFrozen(
    guildId: string,
    incidentId: string,
  ): number | null {
    const existingFrozen = this.db
      .prepare(
        "SELECT id FROM snapshots WHERE guild_id = ? AND kind = 'FROZEN_INCIDENT' AND incident_id = ?",
      )
      .get(guildId, incidentId) as { id: number } | undefined;
    if (existingFrozen) {
      return existingFrozen.id;
    }

    const live = this.getLatestSnapshot(guildId, 'LIVE');
    if (!live) {
      return null;
    }

    return this.saveSnapshot({
      guildId,
      kind: 'FROZEN_INCIDENT',
      incidentId,
      capturedAt: live.capturedAt,
      settings: live.settings,
      roles: live.roles,
      channels: live.channels,
      members: live.members,
    });
  }

  public getSnapshotById(snapshotId: number): GuildSnapshot | null {
    const head = this.db
      .prepare('SELECT * FROM snapshots WHERE id = ?')
      .get(snapshotId) as Record<string, unknown> | undefined;
    if (!head) {
      return null;
    }

    const roleRows = this.db
      .prepare('SELECT * FROM snapshot_roles WHERE snapshot_id = ? ORDER BY position DESC')
      .all(snapshotId) as Record<string, unknown>[];

    const channelRows = this.db
      .prepare('SELECT * FROM snapshot_channels WHERE snapshot_id = ? ORDER BY position ASC')
      .all(snapshotId) as Record<string, unknown>[];

    const overwriteRows = this.db
      .prepare('SELECT * FROM snapshot_overwrites WHERE snapshot_id = ?')
      .all(snapshotId) as Record<string, unknown>[];

    const memberRows = this.db
      .prepare('SELECT * FROM snapshot_member_roles WHERE snapshot_id = ?')
      .all(snapshotId) as Record<string, unknown>[];

    const overwritesByChannel = new Map<string, SnapshotOverwrite[]>();
    for (const ow of overwriteRows) {
      const chId = String(ow['channel_id']);
      const list = overwritesByChannel.get(chId) ?? [];
      list.push({
        channelId: chId,
        targetId: String(ow['target_id']),
        targetType: Number(ow['target_type']),
        allow: String(ow['allow']),
        deny: String(ow['deny']),
      });
      overwritesByChannel.set(chId, list);
    }

    return {
      id: Number(head['id']),
      guildId: String(head['guild_id']),
      kind: head['kind'] as SnapshotKind,
      incidentId: head['incident_id'] ? String(head['incident_id']) : null,
      capturedAt: String(head['captured_at']),
      settings: {
        guildId: String(head['guild_id']),
        guildName: String(head['guild_name']),
        guildIcon: head['guild_icon'] ? String(head['guild_icon']) : null,
        verificationLevel: Number(head['verification_level']),
        explicitContentFilter: Number(head['explicit_content_filter']),
        afkChannelId: head['afk_channel_id'] ? String(head['afk_channel_id']) : null,
        afkTimeout: Number(head['afk_timeout']),
        systemChannelId: head['system_channel_id'] ? String(head['system_channel_id']) : null,
        rulesChannelId: head['rules_channel_id'] ? String(head['rules_channel_id']) : null,
        publicUpdatesChannelId: head['public_updates_channel_id']
          ? String(head['public_updates_channel_id'])
          : null,
      },
      roles: roleRows.map((r) => ({
        roleId: String(r['role_id']),
        name: String(r['name']),
        color: Number(r['color']),
        hoist: Number(r['hoist']) === 1,
        position: Number(r['position']),
        permissions: String(r['permissions']),
        mentionable: Number(r['mentionable']) === 1,
        managed: Number(r['managed']) === 1,
        tagsJson: r['tags_json'] ? String(r['tags_json']) : null,
      })),
      channels: channelRows.map((c) => {
        const chId = String(c['channel_id']);
        return {
          channelId: chId,
          name: String(c['name']),
          type: Number(c['type']),
          parentId: c['parent_id'] ? String(c['parent_id']) : null,
          position: Number(c['position']),
          topic: c['topic'] ? String(c['topic']) : null,
          nsfw: Number(c['nsfw']) === 1,
          rateLimitPerUser: Number(c['rate_limit_per_user']),
          bitrate: c['bitrate'] !== null ? Number(c['bitrate']) : null,
          userLimit: c['user_limit'] !== null ? Number(c['user_limit']) : null,
          overwrites: overwritesByChannel.get(chId) ?? [],
        };
      }),
      members: memberRows.map((m) => ({
        userId: String(m['user_id']),
        username: String(m['username']),
        isBot: Number(m['is_bot']) === 1,
        roleIds: JSON.parse(String(m['role_ids_json'])) as string[],
      })),
    };
  }

  public getLatestSnapshot(guildId: string, kind?: SnapshotKind): GuildSnapshot | null {
    const row = kind
      ? (this.db
          .prepare('SELECT id FROM snapshots WHERE guild_id = ? AND kind = ? ORDER BY id DESC LIMIT 1')
          .get(guildId, kind) as { id: number } | undefined)
      : (this.db
          .prepare('SELECT id FROM snapshots WHERE guild_id = ? ORDER BY id DESC LIMIT 1')
          .get(guildId) as { id: number } | undefined);
    if (!row) {
      return null;
    }
    return this.getSnapshotById(row.id);
  }

  public listSnapshots(
    guildId: string,
    limit = 10,
  ): Array<{
    id: number;
    kind: SnapshotKind;
    incidentId: string | null;
    capturedAt: string;
    guildName: string;
    rolesCount: number;
    channelsCount: number;
    membersCount: number;
  }> {
    const rows = this.db
      .prepare(
        `SELECT s.id, s.kind, s.incident_id, s.captured_at, s.guild_name,
          (SELECT COUNT(*) FROM snapshot_roles sr WHERE sr.snapshot_id = s.id) AS roles_count,
          (SELECT COUNT(*) FROM snapshot_channels sc WHERE sc.snapshot_id = s.id) AS channels_count,
          (SELECT COUNT(*) FROM snapshot_member_roles sm WHERE sm.snapshot_id = s.id) AS members_count
         FROM snapshots s
         WHERE s.guild_id = ?
         ORDER BY s.id DESC
         LIMIT ?`,
      )
      .all(guildId, limit) as Record<string, unknown>[];

    return rows.map((r) => ({
      id: Number(r['id']),
      kind: r['kind'] as SnapshotKind,
      incidentId: r['incident_id'] ? String(r['incident_id']) : null,
      capturedAt: String(r['captured_at']),
      guildName: String(r['guild_name']),
      rolesCount: Number(r['roles_count']),
      channelsCount: Number(r['channels_count']),
      membersCount: Number(r['members_count']),
    }));
  }

  // -------------------- Lockdown & Crash-Safe Restore --------------------

  public getLockdownState(guildId: string): LockdownStateRecord | null {
    const row = this.db
      .prepare('SELECT * FROM lockdown_state WHERE guild_id = ?')
      .get(guildId) as Record<string, unknown> | undefined;
    if (!row) {
      return null;
    }
    return {
      guildId: String(row['guild_id']),
      phase: row['phase'] as LockdownPhase,
      incidentId: String(row['incident_id']),
      frozenSnapshotId: row['frozen_snapshot_id'] !== null ? Number(row['frozen_snapshot_id']) : null,
      incidentWindowStartMs:
        row['incident_window_start_ms'] !== null && row['incident_window_start_ms'] !== undefined
          ? Number(row['incident_window_start_ms'])
          : null,
      reason: String(row['reason']),
      triggeredById: String(row['triggered_by_id']),
      triggeredByUsername: String(row['triggered_by_username']),
      startedAt: String(row['started_at']),
      updatedAt: String(row['updated_at']),
      completedAt: row['completed_at'] ? String(row['completed_at']) : null,
    };
  }

  public listActiveLockdowns(): LockdownStateRecord[] {
    const rows = this.db
      .prepare("SELECT * FROM lockdown_state WHERE phase != 'IDLE'")
      .all() as Record<string, unknown>[];
    return rows.map((row) => ({
      guildId: String(row['guild_id']),
      phase: row['phase'] as LockdownPhase,
      incidentId: String(row['incident_id']),
      frozenSnapshotId: row['frozen_snapshot_id'] !== null ? Number(row['frozen_snapshot_id']) : null,
      incidentWindowStartMs:
        row['incident_window_start_ms'] !== null && row['incident_window_start_ms'] !== undefined
          ? Number(row['incident_window_start_ms'])
          : null,
      reason: String(row['reason']),
      triggeredById: String(row['triggered_by_id']),
      triggeredByUsername: String(row['triggered_by_username']),
      startedAt: String(row['started_at']),
      updatedAt: String(row['updated_at']),
      completedAt: row['completed_at'] ? String(row['completed_at']) : null,
    }));
  }

  public initializeLockdownTransaction(params: {
    state: Omit<LockdownStateRecord, 'updatedAt' | 'completedAt' | 'incidentWindowStartMs'> & {
      incidentWindowStartMs?: number | null;
    };
    channels: Omit<LockdownChannelRecord, 'status' | 'errorMessage'>[];
    members: Omit<LockdownMemberRecord, 'status' | 'errorMessage'>[];
  }): void {
    const tx = this.db.transaction(() => {
      const now = new Date().toISOString();
      this.db
        .prepare(
          `INSERT INTO lockdown_state (
            guild_id, phase, incident_id, frozen_snapshot_id, incident_window_start_ms, reason,
            triggered_by_id, triggered_by_username, started_at, updated_at, completed_at
          ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, NULL)
          ON CONFLICT (guild_id) DO UPDATE SET
            phase = excluded.phase,
            incident_id = excluded.incident_id,
            frozen_snapshot_id = excluded.frozen_snapshot_id,
            incident_window_start_ms = excluded.incident_window_start_ms,
            reason = excluded.reason,
            triggered_by_id = excluded.triggered_by_id,
            triggered_by_username = excluded.triggered_by_username,
            started_at = excluded.started_at,
            updated_at = excluded.updated_at,
            completed_at = NULL`,
        )
        .run(
          params.state.guildId,
          params.state.phase,
          params.state.incidentId,
          params.state.frozenSnapshotId,
          params.state.incidentWindowStartMs ?? null,
          params.state.reason,
          params.state.triggeredById,
          params.state.triggeredByUsername,
          params.state.startedAt,
          now,
        );

      const insertChannel = this.db.prepare(
        `INSERT OR IGNORE INTO lockdown_channel_state (
          guild_id, incident_id, channel_id, channel_name, original_overwrites_json, status, error_message
        ) VALUES (?, ?, ?, ?, ?, 'PENDING', NULL)`,
      );
      for (const ch of params.channels) {
        insertChannel.run(
          ch.guildId,
          ch.incidentId,
          ch.channelId,
          ch.channelName,
          JSON.stringify(ch.originalOverwrites),
        );
      }

      const insertMember = this.db.prepare(
        `INSERT OR IGNORE INTO lockdown_member_state (
          guild_id, incident_id, user_id, username, is_bot,
          original_role_ids_json, unremovable_role_ids_json, status, error_message
        ) VALUES (?, ?, ?, ?, ?, ?, ?, 'PENDING', NULL)`,
      );
      for (const member of params.members) {
        insertMember.run(
          member.guildId,
          member.incidentId,
          member.userId,
          member.username,
          member.isBot ? 1 : 0,
          JSON.stringify(member.originalRoleIds),
          JSON.stringify(member.unremovableRoleIds),
        );
      }
    });
    tx();
  }

  public updateLockdownPhase(
    guildId: string,
    phase: LockdownPhase,
    completedAt: string | null = null,
  ): void {
    this.db
      .prepare(
        'UPDATE lockdown_state SET phase = ?, updated_at = ?, completed_at = ? WHERE guild_id = ?',
      )
      .run(phase, new Date().toISOString(), completedAt, guildId);
  }

  public getLockdownChannels(guildId: string, incidentId: string): LockdownChannelRecord[] {
    const rows = this.db
      .prepare('SELECT * FROM lockdown_channel_state WHERE guild_id = ? AND incident_id = ?')
      .all(guildId, incidentId) as Record<string, unknown>[];

    return rows.map((row) => ({
      guildId: String(row['guild_id']),
      incidentId: String(row['incident_id']),
      channelId: String(row['channel_id']),
      channelName: String(row['channel_name']),
      originalOverwrites: JSON.parse(String(row['original_overwrites_json'])) as SnapshotOverwrite[],
      status: row['status'] as LockdownChannelRecord['status'],
      errorMessage: row['error_message'] ? String(row['error_message']) : null,
    }));
  }

  public updateLockdownChannelStatus(
    guildId: string,
    incidentId: string,
    channelId: string,
    status: LockdownChannelRecord['status'],
    errorMessage: string | null = null,
  ): void {
    this.db
      .prepare(
        `UPDATE lockdown_channel_state SET status = ?, error_message = ?
         WHERE guild_id = ? AND incident_id = ? AND channel_id = ?`,
      )
      .run(status, errorMessage, guildId, incidentId, channelId);
  }

  public getLockdownMembers(guildId: string, incidentId: string): LockdownMemberRecord[] {
    const rows = this.db
      .prepare('SELECT * FROM lockdown_member_state WHERE guild_id = ? AND incident_id = ?')
      .all(guildId, incidentId) as Record<string, unknown>[];

    return rows.map((row) => ({
      guildId: String(row['guild_id']),
      incidentId: String(row['incident_id']),
      userId: String(row['user_id']),
      username: String(row['username']),
      isBot: Number(row['is_bot']) === 1,
      originalRoleIds: JSON.parse(String(row['original_role_ids_json'])) as string[],
      unremovableRoleIds: JSON.parse(String(row['unremovable_role_ids_json'])) as string[],
      status: row['status'] as LockdownMemberRecord['status'],
      errorMessage: row['error_message'] ? String(row['error_message']) : null,
    }));
  }

  public updateLockdownMemberStatus(
    guildId: string,
    incidentId: string,
    userId: string,
    status: LockdownMemberRecord['status'],
    errorMessage: string | null = null,
  ): void {
    this.db
      .prepare(
        `UPDATE lockdown_member_state SET status = ?, error_message = ?
         WHERE guild_id = ? AND incident_id = ? AND user_id = ?`,
      )
      .run(status, errorMessage, guildId, incidentId, userId);
  }

  public recordIncidentCreatedEntity(params: {
    guildId: string;
    incidentId: string;
    entityType: 'channel' | 'role';
    entityId: string;
    entityName: string;
  }): void {
    this.db
      .prepare(
        `INSERT OR IGNORE INTO incident_created_entities (
          guild_id, incident_id, entity_type, entity_id, entity_name, created_at, deleted_status, error_message
        ) VALUES (?, ?, ?, ?, ?, ?, 'PENDING', NULL)`,
      )
      .run(
        params.guildId,
        params.incidentId,
        params.entityType,
        params.entityId,
        params.entityName,
        new Date().toISOString(),
      );
  }

  public getIncidentCreatedEntities(
    guildId: string,
    incidentId: string,
  ): IncidentCreatedEntityRecord[] {
    const rows = this.db
      .prepare('SELECT * FROM incident_created_entities WHERE guild_id = ? AND incident_id = ?')
      .all(guildId, incidentId) as Record<string, unknown>[];

    return rows.map((row) => ({
      id: Number(row['id']),
      guildId: String(row['guild_id']),
      incidentId: String(row['incident_id']),
      entityType: row['entity_type'] as 'channel' | 'role',
      entityId: String(row['entity_id']),
      entityName: String(row['entity_name']),
      createdAt: String(row['created_at']),
      deletedStatus: row['deleted_status'] as IncidentCreatedEntityRecord['deletedStatus'],
      errorMessage: row['error_message'] ? String(row['error_message']) : null,
    }));
  }

  public updateIncidentCreatedEntityStatus(
    id: number,
    deletedStatus: IncidentCreatedEntityRecord['deletedStatus'],
    errorMessage: string | null = null,
  ): void {
    this.db
      .prepare('UPDATE incident_created_entities SET deleted_status = ?, error_message = ? WHERE id = ?')
      .run(deletedStatus, errorMessage, id);
  }

  // -------------------- Action Events & Audit Cursors --------------------

  public recordActionEvent(params: {
    guildId: string;
    actorId: string;
    actorUsername: string;
    actorIsBot: boolean;
    actionType: string;
    targetId: string;
    targetName: string;
    auditLogId?: string | null;
    occurredAt?: number;
  }): number {
    const timestamp = params.occurredAt ?? Date.now();
    if (params.auditLogId) {
      const existing = this.db
        .prepare('SELECT 1 FROM action_events WHERE guild_id = ? AND audit_log_id = ? LIMIT 1')
        .get(params.guildId, params.auditLogId);
      if (existing) {
        return this.countRecentActions(params.guildId, params.actorId, 60_000, timestamp);
      }
    }

    this.db
      .prepare(
        `INSERT INTO action_events (
          guild_id, actor_id, actor_username, actor_is_bot,
          action_type, target_id, target_name, audit_log_id, occurred_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      )
      .run(
        params.guildId,
        params.actorId,
        params.actorUsername,
        params.actorIsBot ? 1 : 0,
        params.actionType,
        params.targetId,
        params.targetName,
        params.auditLogId ?? null,
        timestamp,
      );

    return this.countRecentActions(params.guildId, params.actorId, 60_000, timestamp);
  }

  public countRecentActions(
    guildId: string,
    actorId: string,
    windowMs: number,
    nowMs = Date.now(),
    actionTypes?: string[],
  ): number {
    const cutoff = nowMs - windowMs;
    if (actionTypes && actionTypes.length > 0) {
      const placeholders = actionTypes.map(() => '?').join(', ');
      const row = this.db
        .prepare(
          `SELECT COUNT(*) AS cnt FROM action_events
           WHERE guild_id = ? AND actor_id = ? AND occurred_at >= ?
             AND action_type IN (${placeholders})`,
        )
        .get(guildId, actorId, cutoff, ...actionTypes) as { cnt: number };
      return row.cnt;
    }
    const row = this.db
      .prepare(
        'SELECT COUNT(*) AS cnt FROM action_events WHERE guild_id = ? AND actor_id = ? AND occurred_at >= ?',
      )
      .get(guildId, actorId, cutoff) as { cnt: number };
    return row.cnt;
  }

  public getRecentActionsForActor(
    guildId: string,
    actorId: string,
    windowMs: number,
    nowMs = Date.now(),
    actionTypes?: string[],
  ): Array<{ actionType: string; targetId: string; targetName: string; occurredAt: number }> {
    const cutoff = nowMs - windowMs;
    const rows =
      actionTypes && actionTypes.length > 0
        ? (this.db
            .prepare(
              `SELECT action_type, target_id, target_name, occurred_at
               FROM action_events
               WHERE guild_id = ? AND actor_id = ? AND occurred_at >= ?
                 AND action_type IN (${actionTypes.map(() => '?').join(', ')})
               ORDER BY occurred_at DESC`,
            )
            .all(guildId, actorId, cutoff, ...actionTypes) as Record<string, unknown>[])
        : (this.db
            .prepare(
              `SELECT action_type, target_id, target_name, occurred_at
               FROM action_events
               WHERE guild_id = ? AND actor_id = ? AND occurred_at >= ?
               ORDER BY occurred_at DESC`,
            )
            .all(guildId, actorId, cutoff) as Record<string, unknown>[]);

    return rows.map((r) => ({
      actionType: String(r['action_type']),
      targetId: String(r['target_id']),
      targetName: String(r['target_name']),
      occurredAt: Number(r['occurred_at']),
    }));
  }

  public getEarliestRecentActionTimestamp(
    guildId: string,
    actorId: string,
    windowMs: number,
    nowMs = Date.now(),
    actionTypes?: string[],
  ): number | null {
    const cutoff = nowMs - windowMs;
    if (actionTypes && actionTypes.length > 0) {
      const row = this.db
        .prepare(
          `SELECT MIN(occurred_at) AS min_ts
           FROM action_events
           WHERE guild_id = ? AND actor_id = ? AND occurred_at >= ?
             AND action_type IN (${actionTypes.map(() => '?').join(', ')})`,
        )
        .get(guildId, actorId, cutoff, ...actionTypes) as { min_ts: number | null } | undefined;
      return row?.min_ts ?? null;
    }
    const row = this.db
      .prepare(
        `SELECT MIN(occurred_at) AS min_ts
         FROM action_events
         WHERE guild_id = ? AND actor_id = ? AND occurred_at >= ?`,
      )
      .get(guildId, actorId, cutoff) as { min_ts: number | null } | undefined;
    return row?.min_ts ?? null;
  }

  public getAuditCursor(guildId: string): string | null {
    const row = this.db
      .prepare('SELECT last_audit_id FROM audit_cursors WHERE guild_id = ?')
      .get(guildId) as { last_audit_id: string } | undefined;
    return row?.last_audit_id ?? null;
  }

  public setAuditCursor(guildId: string, lastAuditId: string): void {
    this.db
      .prepare(
        `INSERT INTO audit_cursors (guild_id, last_audit_id, updated_at)
         VALUES (?, ?, ?)
         ON CONFLICT (guild_id) DO UPDATE SET
           last_audit_id = excluded.last_audit_id,
           updated_at = excluded.updated_at`,
      )
      .run(guildId, lastAuditId, new Date().toISOString());
  }

  // -------------------- Monitored Bots & Kicked Raiders --------------------

  public upsertMonitoredBot(record: Omit<MonitoredBotRecord, 'createdAt'>): MonitoredBotRecord {
    const createdAt = new Date().toISOString();
    this.db
      .prepare(
        `INSERT INTO monitored_bots (
          guild_id, bot_id, bot_username, adder_id, adder_username,
          is_verified, is_trusted, monitor_until, created_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
        ON CONFLICT (guild_id, bot_id) DO UPDATE SET
          bot_username = excluded.bot_username,
          adder_id = excluded.adder_id,
          adder_username = excluded.adder_username,
          is_verified = excluded.is_verified,
          is_trusted = excluded.is_trusted,
          monitor_until = excluded.monitor_until`,
      )
      .run(
        record.guildId,
        record.botId,
        record.botUsername,
        record.adderId,
        record.adderUsername,
        record.isVerified ? 1 : 0,
        record.isTrusted ? 1 : 0,
        record.monitorUntil,
        createdAt,
      );
    return { ...record, createdAt };
  }

  public getActiveMonitoredBotByActor(guildId: string, actorId: string): MonitoredBotRecord | null {
    const now = new Date().toISOString();
    const row = this.db
      .prepare(
        `SELECT * FROM monitored_bots
         WHERE guild_id = ? AND (bot_id = ? OR adder_id = ?) AND monitor_until >= ?
         LIMIT 1`,
      )
      .get(guildId, actorId, actorId, now) as Record<string, unknown> | undefined;

    if (!row) {
      return null;
    }

    return {
      guildId: String(row['guild_id']),
      botId: String(row['bot_id']),
      botUsername: String(row['bot_username']),
      adderId: String(row['adder_id']),
      adderUsername: String(row['adder_username']),
      isVerified: Number(row['is_verified']) === 1,
      isTrusted: Number(row['is_trusted']) === 1,
      monitorUntil: String(row['monitor_until']),
      createdAt: String(row['created_at']),
    };
  }

  public recordKickedRaider(params: {
    guildId: string;
    userId: string;
    username: string;
    reason: string;
  }): KickedRaiderRecord {
    const kickedAt = new Date().toISOString();
    this.db
      .prepare(
        `INSERT INTO kicked_raiders (guild_id, user_id, username, reason, kicked_at, banned_on_rejoin_at)
         VALUES (?, ?, ?, ?, ?, NULL)
         ON CONFLICT (guild_id, user_id) DO UPDATE SET
           username = excluded.username,
           reason = excluded.reason,
           kicked_at = excluded.kicked_at,
           banned_on_rejoin_at = NULL`,
      )
      .run(params.guildId, params.userId, params.username, params.reason, kickedAt);
    return {
      ...params,
      kickedAt,
      bannedOnRejoinAt: null,
    };
  }

  public getPendingKickedRaider(guildId: string, userId: string): KickedRaiderRecord | null {
    const row = this.db
      .prepare(
        'SELECT * FROM kicked_raiders WHERE guild_id = ? AND user_id = ? AND banned_on_rejoin_at IS NULL',
      )
      .get(guildId, userId) as Record<string, unknown> | undefined;

    if (!row) {
      return null;
    }
    return {
      guildId: String(row['guild_id']),
      userId: String(row['user_id']),
      username: String(row['username']),
      reason: String(row['reason']),
      kickedAt: String(row['kicked_at']),
      bannedOnRejoinAt: row['banned_on_rejoin_at'] ? String(row['banned_on_rejoin_at']) : null,
    };
  }

  public markKickedRaiderBannedOnRejoin(guildId: string, userId: string): void {
    this.db
      .prepare('UPDATE kicked_raiders SET banned_on_rejoin_at = ? WHERE guild_id = ? AND user_id = ?')
      .run(new Date().toISOString(), guildId, userId);
  }

  // -------------------- Incidents --------------------

  public saveIncident(incident: IncidentRecord): void {
    this.db
      .prepare(
        `INSERT INTO incidents (
          id, guild_id, type, severity, summary, details_json, actions_taken_json, failures_json, created_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      )
      .run(
        incident.id,
        incident.guildId,
        incident.type,
        incident.severity,
        incident.summary,
        JSON.stringify(incident.details),
        JSON.stringify(incident.actionsTaken),
        JSON.stringify(incident.failures),
        incident.createdAt,
      );
  }

  public getIncidentById(guildId: string, incidentId: string): IncidentRecord | null {
    const row = this.db
      .prepare('SELECT * FROM incidents WHERE guild_id = ? AND id = ?')
      .get(guildId, incidentId) as Record<string, unknown> | undefined;
    if (!row) {
      return null;
    }
    return this.mapIncidentRow(row);
  }

  public listIncidents(guildId: string, limit = 10): IncidentRecord[] {
    const safeLimit = Math.max(1, Math.min(limit, 50));
    const rows = this.db
      .prepare('SELECT * FROM incidents WHERE guild_id = ? ORDER BY created_at DESC LIMIT ?')
      .all(guildId, safeLimit) as Record<string, unknown>[];
    return rows.map((r) => this.mapIncidentRow(r));
  }

  private mapIncidentRow(row: Record<string, unknown>): IncidentRecord {
    return {
      id: String(row['id']),
      guildId: String(row['guild_id']),
      type: row['type'] as IncidentRecord['type'],
      severity: row['severity'] as IncidentRecord['severity'],
      summary: String(row['summary']),
      details: JSON.parse(String(row['details_json'])) as Record<string, unknown>,
      actionsTaken: JSON.parse(String(row['actions_taken_json'])) as string[],
      failures: JSON.parse(String(row['failures_json'])) as ActionFailure[],
      createdAt: String(row['created_at']),
    };
  }

  // -------------------- Guild Integrations --------------------

  public recordGuildIntegration(
    record: Omit<GuildIntegrationRecord, 'createdAt'>,
  ): { inserted: boolean; record: GuildIntegrationRecord } {
    const createdAt = new Date().toISOString();
    const res = this.db
      .prepare(
        `INSERT OR IGNORE INTO guild_integrations (
          guild_id, integration_id, app_id, integration_name,
          installer_id, installer_username, audit_log_id, created_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
      )
      .run(
        record.guildId,
        record.integrationId,
        record.appId,
        record.integrationName,
        record.installerId,
        record.installerUsername,
        record.auditLogId,
        createdAt,
      );
    return {
      inserted: res.changes > 0,
      record: { ...record, createdAt },
    };
  }

  public findGuildIntegrationInstaller(
    guildId: string,
    appId: string,
    appName?: string,
  ): GuildIntegrationRecord | null {
    const byId = this.db
      .prepare(
        `SELECT * FROM guild_integrations
         WHERE guild_id = ? AND (app_id = ? OR integration_id = ?)
         ORDER BY created_at DESC LIMIT 1`,
      )
      .get(guildId, appId, appId) as Record<string, unknown> | undefined;

    const row =
      byId ??
      (appName
        ? (this.db
            .prepare(
              `SELECT * FROM guild_integrations
               WHERE guild_id = ? AND LOWER(integration_name) = LOWER(?)
               ORDER BY created_at DESC LIMIT 1`,
            )
            .get(guildId, appName) as Record<string, unknown> | undefined)
        : undefined);

    if (!row) {
      return null;
    }

    return {
      guildId: String(row['guild_id']),
      integrationId: String(row['integration_id']),
      appId: row['app_id'] ? String(row['app_id']) : null,
      integrationName: String(row['integration_name']),
      installerId: row['installer_id'] ? String(row['installer_id']) : null,
      installerUsername: row['installer_username'] ? String(row['installer_username']) : null,
      auditLogId: String(row['audit_log_id']),
      createdAt: String(row['created_at']),
    };
  }

  // -------------------- Entity Tombstones (24h+ Retention) --------------------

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
    const occurredAt = params.occurredAt ?? Date.now();
    const createdAt = new Date(occurredAt).toISOString();
    const res = this.db
      .prepare(
        `INSERT INTO entity_tombstones (
          guild_id, entity_type, event_type, entity_id, entity_name,
          state_json, actor_id, actor_username, occurred_at, created_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      )
      .run(
        params.guildId,
        params.entityType,
        params.eventType,
        params.entityId,
        params.entityName,
        JSON.stringify(params.state),
        params.actorId ?? null,
        params.actorUsername ?? null,
        occurredAt,
        createdAt,
      );
    return Number(res.lastInsertRowid);
  }

  public updateTombstoneActor(
    tombstoneId: number,
    actorId: string,
    actorUsername: string,
  ): void {
    this.db
      .prepare('UPDATE entity_tombstones SET actor_id = ?, actor_username = ? WHERE id = ?')
      .run(actorId, actorUsername, tombstoneId);
  }

  public getTombstonesSince(
    guildId: string,
    sinceMs: number,
  ): EntityTombstoneRecord[] {
    const rows = this.db
      .prepare(
        `SELECT * FROM entity_tombstones
         WHERE guild_id = ? AND occurred_at >= ?
         ORDER BY occurred_at ASC, id ASC`,
      )
      .all(guildId, sinceMs) as Record<string, unknown>[];

    return rows.map((row) => ({
      id: Number(row['id']),
      guildId: String(row['guild_id']),
      entityType: row['entity_type'] as TombstoneEntityType,
      eventType: row['event_type'] as TombstoneEventType,
      entityId: String(row['entity_id']),
      entityName: String(row['entity_name']),
      state: JSON.parse(String(row['state_json'])) as
        | SnapshotChannel
        | SnapshotRole
        | SnapshotGuildSettings,
      actorId: row['actor_id'] ? String(row['actor_id']) : null,
      actorUsername: row['actor_username'] ? String(row['actor_username']) : null,
      occurredAt: Number(row['occurred_at']),
      createdAt: String(row['created_at']),
    }));
  }

  public pruneExpiredTombstones(minAgeMs = 24 * 60 * 60 * 1000, nowMs = Date.now()): number {
    // Enforce minimum 24h retention regardless of caller argument
    const safeMinAgeMs = Math.max(minAgeMs, 24 * 60 * 60 * 1000);
    const cutoff = nowMs - safeMinAgeMs;
    const res = this.db
      .prepare('DELETE FROM entity_tombstones WHERE occurred_at < ?')
      .run(cutoff);
    return res.changes;
  }

  // -------------------- Recreated Entity ID Map --------------------

  public saveEntityIdMapping(params: {
    guildId: string;
    incidentId: string;
    entityType: 'channel' | 'role';
    oldId: string;
    newId: string;
  }): void {
    this.db
      .prepare(
        `INSERT INTO entity_id_map (
          guild_id, incident_id, entity_type, old_id, new_id, created_at
        ) VALUES (?, ?, ?, ?, ?, ?)
        ON CONFLICT (guild_id, incident_id, entity_type, old_id) DO UPDATE SET
          new_id = excluded.new_id,
          created_at = excluded.created_at`,
      )
      .run(
        params.guildId,
        params.incidentId,
        params.entityType,
        params.oldId,
        params.newId,
        new Date().toISOString(),
      );
  }

  public getEntityIdMappings(
    guildId: string,
    incidentId: string,
    entityType?: 'channel' | 'role',
  ): EntityIdMapRecord[] {
    const rows = entityType
      ? (this.db
          .prepare(
            'SELECT * FROM entity_id_map WHERE guild_id = ? AND incident_id = ? AND entity_type = ?',
          )
          .all(guildId, incidentId, entityType) as Record<string, unknown>[])
      : (this.db
          .prepare('SELECT * FROM entity_id_map WHERE guild_id = ? AND incident_id = ?')
          .all(guildId, incidentId) as Record<string, unknown>[]);

    return rows.map((row) => ({
      guildId: String(row['guild_id']),
      incidentId: String(row['incident_id']),
      entityType: row['entity_type'] as 'channel' | 'role',
      oldId: String(row['old_id']),
      newId: String(row['new_id']),
      createdAt: String(row['created_at']),
    }));
  }

  // -------------------- Member Role Snapshots (Admin Timeout Fallback) --------------------

  public saveMemberRoleSnapshot(params: {
    guildId: string;
    userId: string;
    username: string;
    incidentId: string;
    originalRoleIds: string[];
    removedRoleIds: string[];
    skippedRoles: SkippedRoleRecord[];
    timeoutMinutes: number;
    reason: string;
  }): MemberRoleSnapshotRecord {
    const createdAt = new Date().toISOString();
    const res = this.db
      .prepare(
        `INSERT INTO member_role_snapshots (
          guild_id, user_id, username, incident_id,
          original_role_ids_json, removed_role_ids_json, skipped_roles_json,
          timeout_minutes, reason, created_at, restored_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, NULL)`,
      )
      .run(
        params.guildId,
        params.userId,
        params.username,
        params.incidentId,
        JSON.stringify(params.originalRoleIds),
        JSON.stringify(params.removedRoleIds),
        JSON.stringify(params.skippedRoles),
        params.timeoutMinutes,
        params.reason,
        createdAt,
      );
    return {
      id: Number(res.lastInsertRowid),
      ...params,
      createdAt,
      restoredAt: null,
    };
  }

  public getLatestMemberRoleSnapshot(
    guildId: string,
    userId: string,
    onlyUnrestored = true,
  ): MemberRoleSnapshotRecord | null {
    const row = onlyUnrestored
      ? (this.db
          .prepare(
            `SELECT * FROM member_role_snapshots
             WHERE guild_id = ? AND user_id = ? AND restored_at IS NULL
             ORDER BY id DESC LIMIT 1`,
          )
          .get(guildId, userId) as Record<string, unknown> | undefined)
      : (this.db
          .prepare(
            `SELECT * FROM member_role_snapshots
             WHERE guild_id = ? AND user_id = ?
             ORDER BY id DESC LIMIT 1`,
          )
          .get(guildId, userId) as Record<string, unknown> | undefined);

    if (!row) {
      return null;
    }

    return {
      id: Number(row['id']),
      guildId: String(row['guild_id']),
      userId: String(row['user_id']),
      username: String(row['username']),
      incidentId: String(row['incident_id']),
      originalRoleIds: JSON.parse(String(row['original_role_ids_json'])) as string[],
      removedRoleIds: JSON.parse(String(row['removed_role_ids_json'])) as string[],
      skippedRoles: JSON.parse(String(row['skipped_roles_json'])) as SkippedRoleRecord[],
      timeoutMinutes: Number(row['timeout_minutes']),
      reason: String(row['reason']),
      createdAt: String(row['created_at']),
      restoredAt: row['restored_at'] ? String(row['restored_at']) : null,
    };
  }

  public markMemberRoleSnapshotRestored(id: number): void {
    this.db
      .prepare('UPDATE member_role_snapshots SET restored_at = ? WHERE id = ?')
      .run(new Date().toISOString(), id);
  }
}
