import {
  AuditLogEvent,
  type Guild,
  type GuildAuditLogsEntry,
  type User,
} from 'discord.js';
import type { RaidDatabase } from '../db/database.js';
import { logger } from '../utils/logger.js';
import { runWithRetry } from './rateLimiter.js';

export interface AuditActorResolution {
  auditLogId: string;
  executorId: string;
  executorUsername: string;
  executorIsBot: boolean;
  reason: string | null;
}

export interface IntegrationAuditRecord {
  auditLogId: string;
  integrationId: string;
  appId: string | null;
  integrationName: string;
  installerId: string | null;
  installerUsername: string | null;
  createdTimestamp: number;
}

function sleep(ms: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

export class AuditLogService {
  private readonly processedEntryIds = new Set<string>();

  constructor(private readonly db: RaidDatabase) {}

  public markEntryProcessed(guildId: string, entryId: string): boolean {
    const key = `${guildId}:${entryId}`;
    if (this.processedEntryIds.has(key)) {
      return false;
    }
    this.processedEntryIds.add(key);
    if (this.processedEntryIds.size > 5000) {
      const oldest = this.processedEntryIds.values().next().value;
      if (oldest) {
        this.processedEntryIds.delete(oldest);
      }
    }

    const cursor = this.db.getAuditCursor(guildId);
    if (!cursor || BigInt(entryId) > BigInt(cursor)) {
      this.db.setAuditCursor(guildId, entryId);
    }
    return true;
  }

  public isEntryNewerThanCursor(guildId: string, entryId: string): boolean {
    const key = `${guildId}:${entryId}`;
    if (this.processedEntryIds.has(key)) {
      return false;
    }
    const cursor = this.db.getAuditCursor(guildId);
    if (!cursor) {
      return true;
    }
    return BigInt(entryId) > BigInt(cursor);
  }

  public async findActorForEvent(params: {
    guild: Guild;
    action: AuditLogEvent;
    targetId: string;
    maxAgeMs?: number;
    retryAttempts?: number;
    retryDelayMs?: number;
  }): Promise<AuditActorResolution | null> {
    const maxAgeMs = params.maxAgeMs ?? 20_000;
    const retryAttempts = params.retryAttempts ?? 3;
    const retryDelayMs = params.retryDelayMs ?? 250;

    for (let attempt = 1; attempt <= retryAttempts; attempt += 1) {
      try {
        const logs = await runWithRetry(
          () =>
            params.guild.fetchAuditLogs({
              type: params.action,
              limit: 10,
            }),
          { context: `fetch_audit_log_${params.action}` },
        );

        const now = Date.now();
        for (const entry of logs.entries.values()) {
          if (now - entry.createdTimestamp > maxAgeMs) {
            continue;
          }
          const entryTargetId = this.extractTargetId(entry);
          if (entryTargetId !== params.targetId) {
            continue;
          }
          const executor = await this.resolveExecutorUser(params.guild, entry);
          if (!executor) {
            continue;
          }
          this.markEntryProcessed(params.guild.id, entry.id);
          return {
            auditLogId: entry.id,
            executorId: executor.id,
            executorUsername: executor.username,
            executorIsBot: executor.bot,
            reason: entry.reason ?? null,
          };
        }
      } catch (error) {
        logger.warn(
          {
            guildId: params.guild.id,
            action: params.action,
            targetId: params.targetId,
            attempt,
            err: error instanceof Error ? error.message : String(error),
          },
          'Could not read Discord audit log for event',
        );
        return null;
      }

      if (attempt < retryAttempts && retryDelayMs > 0) {
        await sleep(retryDelayMs);
      }
    }
    return null;
  }

  public async findActorForAnyEvent(params: {
    guild: Guild;
    actions: AuditLogEvent[];
    targetId: string;
    maxAgeMs?: number;
    retryAttempts?: number;
    retryDelayMs?: number;
  }): Promise<AuditActorResolution | null> {
    const maxAgeMs = params.maxAgeMs ?? 25_000;
    const retryAttempts = params.retryAttempts ?? 4;
    const retryDelayMs = params.retryDelayMs ?? 300;

    for (let attempt = 1; attempt <= retryAttempts; attempt += 1) {
      for (const action of params.actions) {
        const result = await this.findActorForEvent({
          guild: params.guild,
          action,
          targetId: params.targetId,
          maxAgeMs,
          retryAttempts: 1,
          retryDelayMs: 0,
        });
        if (result) {
          return result;
        }
      }
      if (attempt < retryAttempts && retryDelayMs > 0) {
        await sleep(retryDelayMs);
      }
    }
    return null;
  }

  public async fetchRecentIntegrationCreates(
    guild: Guild,
    limit = 15,
  ): Promise<IntegrationAuditRecord[]> {
    const results: IntegrationAuditRecord[] = [];
    try {
      const logs = await runWithRetry(
        () =>
          guild.fetchAuditLogs({
            type: AuditLogEvent.IntegrationCreate,
            limit,
          }),
        { context: 'fetch_audit_log_integration_create' },
      );

      for (const entry of logs.entries.values()) {
        const parsed = await this.parseIntegrationCreateEntry(guild, entry);
        results.push(parsed);
      }
    } catch (error) {
      logger.warn(
        {
          guildId: guild.id,
          err: error instanceof Error ? error.message : String(error),
        },
        'Could not fetch IntegrationCreate audit logs',
      );
    }
    return results;
  }

  public async findIntegrationInstallerWithRetries(params: {
    guild: Guild;
    appId: string;
    appName?: string;
    maxAttempts?: number;
    delayMs?: number;
  }): Promise<{
    installerId: string;
    installerUsername: string;
    source: 'database' | 'audit_log';
    auditLogId: string;
  } | null> {
    // 1. Check persisted integration history first (survives audit log aging / restarts)
    const cached = this.db.findGuildIntegrationInstaller(
      params.guild.id,
      params.appId,
      params.appName,
    );
    if (cached && cached.installerId) {
      return {
        installerId: cached.installerId,
        installerUsername: cached.installerUsername ?? 'unknown',
        source: 'database',
        auditLogId: cached.auditLogId,
      };
    }

    // 2. Retry IntegrationCreate audit log lookup with short delays
    const maxAttempts = params.maxAttempts ?? 3;
    const delayMs = params.delayMs ?? 450;
    const normalizedAppName = params.appName?.trim().toLowerCase() ?? '';

    for (let attempt = 1; attempt <= maxAttempts; attempt += 1) {
      const entries = await this.fetchRecentIntegrationCreates(params.guild, 25);
      for (const record of entries) {
        const matchesId =
          record.appId === params.appId || record.integrationId === params.appId;
        const matchesName =
          normalizedAppName.length > 0 &&
          record.integrationName.trim().toLowerCase() === normalizedAppName;

        if ((matchesId || matchesName) && record.installerId) {
          this.db.recordGuildIntegration({
            guildId: params.guild.id,
            integrationId: record.integrationId,
            appId: record.appId ?? params.appId,
            integrationName: record.integrationName || params.appName || params.appId,
            installerId: record.installerId,
            installerUsername: record.installerUsername,
            auditLogId: record.auditLogId,
          });
          return {
            installerId: record.installerId,
            installerUsername: record.installerUsername ?? 'unknown',
            source: 'audit_log',
            auditLogId: record.auditLogId,
          };
        }
      }

      if (attempt < maxAttempts && delayMs > 0) {
        await sleep(delayMs);
      }
    }

    return null;
  }

  private async parseIntegrationCreateEntry(
    guild: Guild,
    entry: GuildAuditLogsEntry,
  ): Promise<IntegrationAuditRecord> {
    const targetObj =
      entry.target && typeof entry.target === 'object'
        ? (entry.target as unknown as Record<string, unknown>)
        : null;

    const integrationId =
      (targetObj && typeof targetObj['id'] === 'string' ? targetObj['id'] : null) ??
      entry.targetId ??
      entry.id;

    let appId: string | null = null;
    if (targetObj) {
      if (typeof targetObj['applicationId'] === 'string') {
        appId = targetObj['applicationId'];
      } else if (typeof targetObj['application_id'] === 'string') {
        appId = targetObj['application_id'];
      } else if (
        targetObj['application'] &&
        typeof targetObj['application'] === 'object' &&
        typeof (targetObj['application'] as Record<string, unknown>)['id'] === 'string'
      ) {
        appId = String((targetObj['application'] as Record<string, unknown>)['id']);
      }
    }

    let integrationName =
      targetObj && typeof targetObj['name'] === 'string' ? targetObj['name'] : '';
    if (!integrationName && Array.isArray(entry.changes)) {
      const nameChange = entry.changes.find((c) => c.key === 'name');
      if (nameChange && typeof nameChange.new === 'string') {
        integrationName = nameChange.new;
      }
    }

    const executor = await this.resolveExecutorUser(guild, entry);
    return {
      auditLogId: entry.id,
      integrationId,
      appId,
      integrationName: integrationName || 'Unknown Integration',
      installerId: executor?.id ?? null,
      installerUsername: executor?.username ?? null,
      createdTimestamp: entry.createdTimestamp ?? Date.now(),
    };
  }

  private extractTargetId(entry: GuildAuditLogsEntry): string | null {
    if (entry.target && typeof entry.target === 'object' && 'id' in entry.target) {
      return String(entry.target.id);
    }
    if (entry.targetId) {
      return entry.targetId;
    }
    return null;
  }

  private async resolveExecutorUser(
    guild: Guild,
    entry: GuildAuditLogsEntry,
  ): Promise<User | null> {
    if (entry.executor) {
      if (!entry.executor.partial) {
        return entry.executor;
      }
      try {
        return await guild.client.users.fetch(entry.executor.id);
      } catch {
        return null;
      }
    }
    if (entry.executorId) {
      try {
        return await guild.client.users.fetch(entry.executorId);
      } catch {
        return null;
      }
    }
    return null;
  }
}
