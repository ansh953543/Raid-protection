import type Database from 'better-sqlite3';

export function applySchema(db: Database.Database): void {
  db.pragma('journal_mode = WAL');
  db.pragma('foreign_keys = ON');
  db.pragma('synchronous = NORMAL');

  db.exec(`
    CREATE TABLE IF NOT EXISTS guild_configs (
      guild_id TEXT PRIMARY KEY,
      member_action_threshold INTEGER NOT NULL DEFAULT 2,
      member_action_window_sec INTEGER NOT NULL DEFAULT 60,
      member_moderation_threshold INTEGER NOT NULL DEFAULT 2,
      member_moderation_window_sec INTEGER NOT NULL DEFAULT 60,
      bot_destructive_threshold INTEGER NOT NULL DEFAULT 2,
      bot_destructive_window_sec INTEGER NOT NULL DEFAULT 60,
      external_app_burst_threshold INTEGER NOT NULL DEFAULT 4,
      external_app_burst_window_sec INTEGER NOT NULL DEFAULT 15,
      external_app_repeat_threshold INTEGER NOT NULL DEFAULT 3,
      installer_timeout_minutes INTEGER NOT NULL DEFAULT 60,
      unverified_bot_monitor_hours INTEGER NOT NULL DEFAULT 24,
      auto_lockdown_on_damage INTEGER NOT NULL DEFAULT 1,
      updated_at TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS trusted_entities (
      guild_id TEXT NOT NULL,
      entity_id TEXT NOT NULL,
      entity_type TEXT NOT NULL CHECK (entity_type IN ('user', 'bot')),
      label TEXT NOT NULL,
      added_by_id TEXT NOT NULL,
      added_by_username TEXT NOT NULL,
      created_at TEXT NOT NULL,
      PRIMARY KEY (guild_id, entity_id, entity_type)
    );

    CREATE TABLE IF NOT EXISTS snapshots (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      guild_id TEXT NOT NULL,
      kind TEXT NOT NULL CHECK (kind IN ('LIVE', 'FROZEN_INCIDENT', 'MANUAL')),
      incident_id TEXT,
      captured_at TEXT NOT NULL,
      guild_name TEXT NOT NULL,
      guild_icon TEXT,
      verification_level INTEGER NOT NULL,
      explicit_content_filter INTEGER NOT NULL,
      afk_channel_id TEXT,
      afk_timeout INTEGER NOT NULL,
      system_channel_id TEXT,
      rules_channel_id TEXT,
      public_updates_channel_id TEXT
    );

    CREATE INDEX IF NOT EXISTS idx_snapshots_guild_kind ON snapshots (guild_id, kind, id DESC);

    CREATE TABLE IF NOT EXISTS snapshot_roles (
      snapshot_id INTEGER NOT NULL,
      role_id TEXT NOT NULL,
      name TEXT NOT NULL,
      color INTEGER NOT NULL,
      hoist INTEGER NOT NULL,
      position INTEGER NOT NULL,
      permissions TEXT NOT NULL,
      mentionable INTEGER NOT NULL,
      managed INTEGER NOT NULL,
      tags_json TEXT,
      PRIMARY KEY (snapshot_id, role_id),
      FOREIGN KEY (snapshot_id) REFERENCES snapshots(id) ON DELETE CASCADE
    );

    CREATE TABLE IF NOT EXISTS snapshot_channels (
      snapshot_id INTEGER NOT NULL,
      channel_id TEXT NOT NULL,
      name TEXT NOT NULL,
      type INTEGER NOT NULL,
      parent_id TEXT,
      position INTEGER NOT NULL,
      topic TEXT,
      nsfw INTEGER NOT NULL,
      rate_limit_per_user INTEGER NOT NULL,
      bitrate INTEGER,
      user_limit INTEGER,
      PRIMARY KEY (snapshot_id, channel_id),
      FOREIGN KEY (snapshot_id) REFERENCES snapshots(id) ON DELETE CASCADE
    );

    CREATE TABLE IF NOT EXISTS snapshot_overwrites (
      snapshot_id INTEGER NOT NULL,
      channel_id TEXT NOT NULL,
      target_id TEXT NOT NULL,
      target_type INTEGER NOT NULL,
      allow TEXT NOT NULL,
      deny TEXT NOT NULL,
      PRIMARY KEY (snapshot_id, channel_id, target_id),
      FOREIGN KEY (snapshot_id) REFERENCES snapshots(id) ON DELETE CASCADE
    );

    CREATE TABLE IF NOT EXISTS snapshot_member_roles (
      snapshot_id INTEGER NOT NULL,
      user_id TEXT NOT NULL,
      username TEXT NOT NULL,
      is_bot INTEGER NOT NULL,
      role_ids_json TEXT NOT NULL,
      PRIMARY KEY (snapshot_id, user_id),
      FOREIGN KEY (snapshot_id) REFERENCES snapshots(id) ON DELETE CASCADE
    );

    CREATE TABLE IF NOT EXISTS lockdown_state (
      guild_id TEXT PRIMARY KEY,
      phase TEXT NOT NULL CHECK (phase IN ('IDLE', 'LOCKING_CHANNELS', 'STRIPPING_ROLES', 'LOCKED', 'DELETING_ARTIFACTS', 'RESTORING')),
      incident_id TEXT NOT NULL,
      frozen_snapshot_id INTEGER,
      incident_window_start_ms INTEGER,
      reason TEXT NOT NULL,
      triggered_by_id TEXT NOT NULL,
      triggered_by_username TEXT NOT NULL,
      started_at TEXT NOT NULL,
      updated_at TEXT NOT NULL,
      completed_at TEXT
    );

    CREATE TABLE IF NOT EXISTS lockdown_channel_state (
      guild_id TEXT NOT NULL,
      incident_id TEXT NOT NULL,
      channel_id TEXT NOT NULL,
      channel_name TEXT NOT NULL,
      original_overwrites_json TEXT NOT NULL,
      status TEXT NOT NULL CHECK (status IN ('PENDING', 'LOCKED', 'RESTORED', 'FAILED')),
      error_message TEXT,
      PRIMARY KEY (guild_id, incident_id, channel_id)
    );

    CREATE TABLE IF NOT EXISTS lockdown_member_state (
      guild_id TEXT NOT NULL,
      incident_id TEXT NOT NULL,
      user_id TEXT NOT NULL,
      username TEXT NOT NULL,
      is_bot INTEGER NOT NULL,
      original_role_ids_json TEXT NOT NULL,
      unremovable_role_ids_json TEXT NOT NULL,
      status TEXT NOT NULL CHECK (status IN ('PENDING', 'STRIPPED', 'RESTORED', 'FAILED')),
      error_message TEXT,
      PRIMARY KEY (guild_id, incident_id, user_id)
    );

    CREATE TABLE IF NOT EXISTS incident_created_entities (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      guild_id TEXT NOT NULL,
      incident_id TEXT NOT NULL,
      entity_type TEXT NOT NULL CHECK (entity_type IN ('channel', 'role')),
      entity_id TEXT NOT NULL,
      entity_name TEXT NOT NULL,
      created_at TEXT NOT NULL,
      deleted_status TEXT NOT NULL CHECK (deleted_status IN ('PENDING', 'DELETED', 'FAILED')),
      error_message TEXT,
      UNIQUE (guild_id, incident_id, entity_type, entity_id)
    );

    CREATE TABLE IF NOT EXISTS action_events (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      guild_id TEXT NOT NULL,
      actor_id TEXT NOT NULL,
      actor_username TEXT NOT NULL,
      actor_is_bot INTEGER NOT NULL,
      action_type TEXT NOT NULL,
      target_id TEXT NOT NULL,
      target_name TEXT NOT NULL,
      audit_log_id TEXT,
      occurred_at INTEGER NOT NULL
    );

    CREATE INDEX IF NOT EXISTS idx_action_events_lookup ON action_events (guild_id, actor_id, occurred_at);
    CREATE INDEX IF NOT EXISTS idx_action_events_audit ON action_events (guild_id, audit_log_id);

    CREATE TABLE IF NOT EXISTS monitored_bots (
      guild_id TEXT NOT NULL,
      bot_id TEXT NOT NULL,
      bot_username TEXT NOT NULL,
      adder_id TEXT NOT NULL,
      adder_username TEXT NOT NULL,
      is_verified INTEGER NOT NULL,
      is_trusted INTEGER NOT NULL,
      monitor_until TEXT NOT NULL,
      created_at TEXT NOT NULL,
      PRIMARY KEY (guild_id, bot_id)
    );

    CREATE TABLE IF NOT EXISTS kicked_raiders (
      guild_id TEXT NOT NULL,
      user_id TEXT NOT NULL,
      username TEXT NOT NULL,
      reason TEXT NOT NULL,
      kicked_at TEXT NOT NULL,
      banned_on_rejoin_at TEXT,
      PRIMARY KEY (guild_id, user_id)
    );

    CREATE TABLE IF NOT EXISTS audit_cursors (
      guild_id TEXT PRIMARY KEY,
      last_audit_id TEXT NOT NULL,
      updated_at TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS incidents (
      id TEXT PRIMARY KEY,
      guild_id TEXT NOT NULL,
      type TEXT NOT NULL,
      severity TEXT NOT NULL,
      summary TEXT NOT NULL,
      details_json TEXT NOT NULL,
      actions_taken_json TEXT NOT NULL,
      failures_json TEXT NOT NULL,
      created_at TEXT NOT NULL
    );

    CREATE INDEX IF NOT EXISTS idx_incidents_guild ON incidents (guild_id, created_at DESC);

    CREATE TABLE IF NOT EXISTS guild_integrations (
      guild_id TEXT NOT NULL,
      integration_id TEXT NOT NULL,
      app_id TEXT,
      integration_name TEXT NOT NULL,
      installer_id TEXT,
      installer_username TEXT,
      audit_log_id TEXT NOT NULL,
      created_at TEXT NOT NULL,
      PRIMARY KEY (guild_id, audit_log_id)
    );

    CREATE INDEX IF NOT EXISTS idx_guild_integrations_lookup ON guild_integrations (guild_id, app_id, created_at DESC);

    CREATE TABLE IF NOT EXISTS entity_tombstones (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      guild_id TEXT NOT NULL,
      entity_type TEXT NOT NULL CHECK (entity_type IN ('channel', 'role', 'guild')),
      event_type TEXT NOT NULL CHECK (event_type IN ('delete', 'update')),
      entity_id TEXT NOT NULL,
      entity_name TEXT NOT NULL,
      state_json TEXT NOT NULL,
      actor_id TEXT,
      actor_username TEXT,
      occurred_at INTEGER NOT NULL,
      created_at TEXT NOT NULL
    );

    CREATE INDEX IF NOT EXISTS idx_entity_tombstones_window
      ON entity_tombstones (guild_id, occurred_at ASC);

    CREATE TABLE IF NOT EXISTS entity_id_map (
      guild_id TEXT NOT NULL,
      incident_id TEXT NOT NULL,
      entity_type TEXT NOT NULL CHECK (entity_type IN ('channel', 'role')),
      old_id TEXT NOT NULL,
      new_id TEXT NOT NULL,
      created_at TEXT NOT NULL,
      PRIMARY KEY (guild_id, incident_id, entity_type, old_id)
    );

    CREATE TABLE IF NOT EXISTS member_role_snapshots (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      guild_id TEXT NOT NULL,
      user_id TEXT NOT NULL,
      username TEXT NOT NULL,
      incident_id TEXT NOT NULL,
      original_role_ids_json TEXT NOT NULL,
      removed_role_ids_json TEXT NOT NULL,
      skipped_roles_json TEXT NOT NULL,
      timeout_minutes INTEGER NOT NULL,
      reason TEXT NOT NULL,
      created_at TEXT NOT NULL,
      restored_at TEXT
    );

    CREATE INDEX IF NOT EXISTS idx_member_role_snapshots_user
      ON member_role_snapshots (guild_id, user_id, id DESC);
  `);

  // Safe migrations for pre-existing databases
  db.exec(`
    CREATE TABLE IF NOT EXISTS schema_migrations (
      id TEXT PRIMARY KEY,
      applied_at TEXT NOT NULL
    );
  `);

  const lockdownCols = db.pragma('table_info(lockdown_state)') as Array<{ name: string }>;
  if (!lockdownCols.some((c) => c.name === 'incident_window_start_ms')) {
    db.exec('ALTER TABLE lockdown_state ADD COLUMN incident_window_start_ms INTEGER');
  }

  const configCols = db.pragma('table_info(guild_configs)') as Array<{ name: string }>;
  if (!configCols.some((c) => c.name === 'member_moderation_threshold')) {
    db.exec('ALTER TABLE guild_configs ADD COLUMN member_moderation_threshold INTEGER NOT NULL DEFAULT 2');
  }
  if (!configCols.some((c) => c.name === 'member_moderation_window_sec')) {
    db.exec('ALTER TABLE guild_configs ADD COLUMN member_moderation_window_sec INTEGER NOT NULL DEFAULT 60');
  }

  // One-time migration: lower legacy default member_action_threshold from 3 to 2
  const migId = '20261219_member_action_threshold_2';
  const applied = db
    .prepare('SELECT 1 FROM schema_migrations WHERE id = ?')
    .get(migId);
  if (!applied) {
    db.prepare(
      'UPDATE guild_configs SET member_action_threshold = 2, updated_at = ? WHERE member_action_threshold = 3',
    ).run(new Date().toISOString());
    db.prepare('INSERT INTO schema_migrations (id, applied_at) VALUES (?, ?)').run(
      migId,
      new Date().toISOString(),
    );
  }

  // One-time migration: lower legacy default bot_destructive_threshold from 3 to 2
  const botMigId = '20261231_bot_destructive_threshold_2';
  const botApplied = db
    .prepare('SELECT 1 FROM schema_migrations WHERE id = ?')
    .get(botMigId);
  if (!botApplied) {
    db.prepare(
      'UPDATE guild_configs SET bot_destructive_threshold = 2, updated_at = ? WHERE bot_destructive_threshold = 3',
    ).run(new Date().toISOString());
    db.prepare('INSERT INTO schema_migrations (id, applied_at) VALUES (?, ?)').run(
      botMigId,
      new Date().toISOString(),
    );
  }
}
