import type { ChannelType, OverwriteType } from 'discord.js';

export type SnapshotKind = 'LIVE' | 'FROZEN_INCIDENT' | 'MANUAL';

export type LockdownPhase =
  | 'IDLE'
  | 'LOCKING_CHANNELS'
  | 'STRIPPING_ROLES'
  | 'LOCKED'
  | 'DELETING_ARTIFACTS'
  | 'RESTORING';

export type IncidentType =
  | 'EXTERNAL_APP'
  | 'GUILD_APP_INSTALL'
  | 'MALICIOUS_BOT'
  | 'BOT_JOIN'
  | 'BOT_MONITOR'
  | 'MEMBER_RAID'
  | 'MANUAL_LOCKDOWN'
  | 'UNLOCK_RESTORE'
  | 'TIMEOUT_FALLBACK'
  | 'RESTORE_MEMBER_ROLES';

export type TrustedEntityType = 'user' | 'bot';

export interface GuildConfigRecord {
  guildId: string;
  memberActionThreshold: number;
  memberActionWindowSec: number;
  memberModerationThreshold: number;
  memberModerationWindowSec: number;
  botDestructiveThreshold: number;
  botDestructiveWindowSec: number;
  externalAppBurstThreshold: number;
  externalAppBurstWindowSec: number;
  externalAppRepeatThreshold: number;
  installerTimeoutMinutes: number;
  unverifiedBotMonitorHours: number;
  autoLockdownOnDamage: boolean;
  updatedAt: string;
}

export interface TrustedEntityRecord {
  guildId: string;
  entityId: string;
  entityType: TrustedEntityType;
  label: string;
  addedById: string;
  addedByUsername: string;
  createdAt: string;
}

export interface SnapshotOverwrite {
  channelId: string;
  targetId: string;
  targetType: OverwriteType;
  allow: string;
  deny: string;
}

export interface SnapshotChannel {
  channelId: string;
  name: string;
  type: ChannelType;
  parentId: string | null;
  position: number;
  topic: string | null;
  nsfw: boolean;
  rateLimitPerUser: number;
  bitrate: number | null;
  userLimit: number | null;
  overwrites: SnapshotOverwrite[];
}

export interface SnapshotRole {
  roleId: string;
  name: string;
  color: number;
  hoist: boolean;
  position: number;
  permissions: string;
  mentionable: boolean;
  managed: boolean;
  tagsJson: string | null;
}

export interface SnapshotMemberRole {
  userId: string;
  username: string;
  isBot: boolean;
  roleIds: string[];
}

export interface SnapshotGuildSettings {
  guildId: string;
  guildName: string;
  guildIcon: string | null;
  verificationLevel: number;
  explicitContentFilter: number;
  afkChannelId: string | null;
  afkTimeout: number;
  systemChannelId: string | null;
  rulesChannelId: string | null;
  publicUpdatesChannelId: string | null;
}

export interface GuildSnapshot {
  id: number;
  guildId: string;
  kind: SnapshotKind;
  incidentId: string | null;
  capturedAt: string;
  settings: SnapshotGuildSettings;
  roles: SnapshotRole[];
  channels: SnapshotChannel[];
  members: SnapshotMemberRole[];
}

export interface LockdownStateRecord {
  guildId: string;
  phase: LockdownPhase;
  incidentId: string;
  frozenSnapshotId: number | null;
  incidentWindowStartMs: number | null;
  reason: string;
  triggeredById: string;
  triggeredByUsername: string;
  startedAt: string;
  updatedAt: string;
  completedAt: string | null;
}

export interface LockdownChannelRecord {
  guildId: string;
  incidentId: string;
  channelId: string;
  channelName: string;
  originalOverwrites: SnapshotOverwrite[];
  status: 'PENDING' | 'LOCKED' | 'RESTORED' | 'FAILED';
  errorMessage: string | null;
}

export interface LockdownMemberRecord {
  guildId: string;
  incidentId: string;
  userId: string;
  username: string;
  isBot: boolean;
  originalRoleIds: string[];
  unremovableRoleIds: string[];
  status: 'PENDING' | 'STRIPPED' | 'RESTORED' | 'FAILED';
  errorMessage: string | null;
}

export interface IncidentCreatedEntityRecord {
  id: number;
  guildId: string;
  incidentId: string;
  entityType: 'channel' | 'role';
  entityId: string;
  entityName: string;
  createdAt: string;
  deletedStatus: 'PENDING' | 'DELETED' | 'FAILED';
  errorMessage: string | null;
}

export type TombstoneEntityType = 'channel' | 'role' | 'guild';
export type TombstoneEventType = 'delete' | 'update';

export interface EntityTombstoneRecord {
  id: number;
  guildId: string;
  entityType: TombstoneEntityType;
  eventType: TombstoneEventType;
  entityId: string;
  entityName: string;
  state: SnapshotChannel | SnapshotRole | SnapshotGuildSettings;
  actorId: string | null;
  actorUsername: string | null;
  occurredAt: number;
  createdAt: string;
}

export interface EntityIdMapRecord {
  guildId: string;
  incidentId: string;
  entityType: 'channel' | 'role';
  oldId: string;
  newId: string;
  createdAt: string;
}

export interface SkippedRoleRecord {
  roleId: string;
  roleName: string;
  reason: string;
}

export interface MemberRoleSnapshotRecord {
  id: number;
  guildId: string;
  userId: string;
  username: string;
  incidentId: string;
  originalRoleIds: string[];
  removedRoleIds: string[];
  skippedRoles: SkippedRoleRecord[];
  timeoutMinutes: number;
  reason: string;
  createdAt: string;
  restoredAt: string | null;
}

export interface ActionFailure {
  targetType: 'user' | 'bot' | 'channel' | 'role' | 'guild' | 'dm';
  targetId: string;
  targetName: string;
  action: string;
  reason: string;
}

export interface IncidentRecord {
  id: string;
  guildId: string;
  type: IncidentType;
  severity: 'INFO' | 'HIGH' | 'CRITICAL';
  summary: string;
  details: Record<string, unknown>;
  actionsTaken: string[];
  failures: ActionFailure[];
  createdAt: string;
}

export interface MonitoredBotRecord {
  guildId: string;
  botId: string;
  botUsername: string;
  adderId: string;
  adderUsername: string;
  isVerified: boolean;
  isTrusted: boolean;
  monitorUntil: string;
  createdAt: string;
}

export interface KickedRaiderRecord {
  guildId: string;
  userId: string;
  username: string;
  reason: string;
  kickedAt: string;
  bannedOnRejoinAt: string | null;
}

export interface GuildIntegrationRecord {
  guildId: string;
  integrationId: string;
  appId: string | null;
  integrationName: string;
  installerId: string | null;
  installerUsername: string | null;
  auditLogId: string;
  createdAt: string;
}

export interface SearchResultItem {
  title: string;
  url: string;
  snippet: string;
  provider: string;
}

export interface AdvisorySignals {
  directoryMatches: string[];
  mentionSourcesCount: number;
  riskKeywordsNearTarget: string[];
  pagesFetched: number;
  pagesBlockedOrFailed: number;
}

export interface AdvisoryLookupSourceResult {
  source: string;
  ok: boolean;
  summary: string;
  found: boolean;
  metadata?: Record<string, string | number | boolean | null>;
  error?: string;
}

export interface AdvisoryLookupReport {
  botId: string;
  botUsername: string;
  accountCreatedAt: string;
  accountAgeDays: number;
  isNewBot: boolean;
  discordVerifiedFlag: boolean;
  inTrustedBotsList: boolean;
  advisoryOnlyNotice: string;
  signals: AdvisorySignals;
  sources: AdvisoryLookupSourceResult[];
}
