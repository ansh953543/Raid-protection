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

interface CachedAuditEntry {
  action: AuditLogEvent | null;
  entryId: string;
  targetId: string | null;
  executorId: string;
  executorUsername: string;
  executorIsBot: boolean;
  reason: string | null;
  createdTimestamp: number;
  cachedAt: number;
}

const AUDIT_CACHE_TTL_MS = 15_000;
const AUDIT_CACHE_MAX_PER_GUILD = 300;
const UNFILTERED_FETCH_LIMIT = 50;
const TYPED_FETCH_LIMIT = 25;

export class AuditLogService {
  private readonly processedEntryIds = new Set<string>();
  private readonly cachedEntries = new Map<string, CachedAuditEntry[]>();
  private readonly inflightUnfiltered = new Map<string, Promise<boolean>>();
  private readonly inflightTyped = new Map<string, Promise<boolean>>();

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

  public hasProcessedEntry(guildId: string, entryId: string): boolean {
    return this.processedEntryIds.has(`${guildId}:${entryId}`);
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

  /**
   * Synchronously records a live GuildAuditLogEntryCreate gateway event into cache
   * with zero REST round-trips so raid handlers identify the actor in <1ms.
   */
  public recordGatewayAuditEntry(
    guild: Guild,
    entry: GuildAuditLogsEntry,
  ): AuditActorResolution | null {
    const executorId = entry.executor?.id ?? entry.executorId ?? null;
    if (!executorId) {
      return null;
    }

    const cachedMember = guild.members.cache.get(executorId);
    const cachedUser = guild.client.users.cache.get(executorId);
    const executorObj =
      entry.executor && !entry.executor.partial
        ? entry.executor
        : cachedMember?.user ?? (cachedUser && !cachedUser.partial ? cachedUser : null);

    // Do not guess executorIsBot when the user object isn't cached yet
    if (!executorObj) {
      return null;
    }

    const now = Date.now();
    const entryAction = typeof entry.action === 'number' ? entry.action : null;
    const cachedItem: CachedAuditEntry = {
      action: entryAction,
      entryId: entry.id,
      targetId: this.extractTargetId(entry),
      executorId: executorObj.id,
      executorUsername: executorObj.username,
      executorIsBot: Boolean(executorObj.bot),
      reason: entry.reason ?? null,
      createdTimestamp: entry.createdTimestamp ?? now,
      cachedAt: now,
    };

    const existing = (this.cachedEntries.get(guild.id) ?? []).filter(
      (item) => now - item.cachedAt <= AUDIT_CACHE_TTL_MS && item.entryId !== entry.id,
    );
    existing.push(cachedItem);
    const trimmed =
      existing.length > AUDIT_CACHE_MAX_PER_GUILD
        ? existing.slice(existing.length - AUDIT_CACHE_MAX_PER_GUILD)
        : existing;
    this.cachedEntries.set(guild.id, trimmed);

    return {
      auditLogId: cachedItem.entryId,
      executorId: cachedItem.executorId,
      executorUsername: cachedItem.executorUsername,
      executorIsBot: cachedItem.executorIsBot,
      reason: cachedItem.reason,
    };
  }

  private lookupCachedActor(params: {
    guildId: string;
    actions: AuditLogEvent[];
    targetId: string;
    maxAgeMs: number;
  }): AuditActorResolution | null {
    const list = this.cachedEntries.get(params.guildId);
    if (!list || list.length === 0) {
      return null;
    }
    const now = Date.now();
    const actionSet = new Set(params.actions);

    let best: CachedAuditEntry | null = null;
    for (let i = list.length - 1; i >= 0; i -= 1) {
      const item = list[i]!;
      if (now - item.cachedAt > AUDIT_CACHE_TTL_MS) {
        continue;
      }
      if (now - item.createdTimestamp > params.maxAgeMs) {
        continue;
      }
      if (item.targetId !== params.targetId) {
        continue;
      }
      if (item.action !== null && !actionSet.has(item.action)) {
        continue;
      }
      if (!best || item.createdTimestamp > best.createdTimestamp) {
        best = item;
      }
    }

    if (!best) {
      return null;
    }
    this.markEntryProcessed(params.guildId, best.entryId);
    return {
      auditLogId: best.entryId,
      executorId: best.executorId,
      executorUsername: best.executorUsername,
      executorIsBot: best.executorIsBot,
      reason: best.reason,
    };
  }

  private storeEntriesInCache(
    guild: Guild,
    fallbackAction: AuditLogEvent | null,
    entries: Iterable<GuildAuditLogsEntry>,
  ): Promise<void> {
    const guildId = guild.id;
    return (async () => {
      const now = Date.now();
      const existing = (this.cachedEntries.get(guildId) ?? []).filter(
        (item) => now - item.cachedAt <= AUDIT_CACHE_TTL_MS,
      );
      const seenIds = new Set(existing.map((item) => item.entryId));

      for (const entry of entries) {
        if (seenIds.has(entry.id)) {
          continue;
        }
        const executor = await this.resolveExecutorUser(guild, entry);
        if (!executor) {
          continue;
        }
        const entryAction =
          typeof entry.action === 'number' ? entry.action : fallbackAction;
        existing.push({
          action: entryAction,
          entryId: entry.id,
          targetId: this.extractTargetId(entry),
          executorId: executor.id,
          executorUsername: executor.username,
          executorIsBot: executor.bot,
          reason: entry.reason ?? null,
          createdTimestamp: entry.createdTimestamp ?? now,
          cachedAt: now,
        });
        seenIds.add(entry.id);
      }

      existing.sort((a, b) => a.createdTimestamp - b.createdTimestamp);
      const trimmed =
        existing.length > AUDIT_CACHE_MAX_PER_GUILD
          ? existing.slice(existing.length - AUDIT_CACHE_MAX_PER_GUILD)
          : existing;
      this.cachedEntries.set(guildId, trimmed);
    })();
  }

  private async fetchAndCacheAuditLogs(params: {
    guild: Guild;
    action?: AuditLogEvent;
  }): Promise<boolean> {
    const guildId = params.guild.id;
    const isUnfiltered = params.action === undefined;
    const inflightMap = isUnfiltered ? this.inflightUnfiltered : this.inflightTyped;
    const key = isUnfiltered ? guildId : `${guildId}:${params.action}`;

    const existingPromise = inflightMap.get(key);
    if (existingPromise) {
      return existingPromise;
    }

    const promise = (async (): Promise<boolean> => {
      try {
        const logs = await runWithRetry(
          () =>
            isUnfiltered
              ? params.guild.fetchAuditLogs({ limit: UNFILTERED_FETCH_LIMIT })
              : params.guild.fetchAuditLogs({
                  type: params.action,
                  limit: TYPED_FETCH_LIMIT,
                }),
          {
            context: isUnfiltered
              ? 'fetch_audit_log_unfiltered'
              : `fetch_audit_log_${params.action}`,
            maxAttempts: 2,
            baseDelayMs: 200,
          },
        );
        await this.storeEntriesInCache(
          params.guild,
          params.action ?? null,
          logs.entries.values(),
        );
        return true;
      } catch (error) {
        logger.warn(
          {
            guildId,
            action: params.action ?? 'unfiltered',
            err: error instanceof Error ? error.message : String(error),
          },
          'Could not read Discord audit log for event',
        );
        return false;
      } finally {
        inflightMap.delete(key);
      }
    })();

    inflightMap.set(key, promise);
    return promise;
  }

  public async findActorForEvent(params: {
    guild: Guild;
    action: AuditLogEvent;
    targetId: string;
    maxAgeMs?: number;
    retryAttempts?: number;
    retryDelayMs?: number;
    preferUnfiltered?: boolean;
  }): Promise<AuditActorResolution | null> {
    const maxAgeMs = params.maxAgeMs ?? 20_000;
    const retryAttempts = params.retryAttempts ?? 3;
    const retryDelayMs = params.retryDelayMs ?? 60;

    // 0ms fast path: check entries already fetched for concurrent raid events
    const immediateHit = this.lookupCachedActor({
      guildId: params.guild.id,
      actions: [params.action],
      targetId: params.targetId,
      maxAgeMs,
    });
    if (immediateHit) {
      return immediateHit;
    }

    for (let attempt = 1; attempt <= retryAttempts; attempt += 1) {
      const ok = await this.fetchAndCacheAuditLogs({
        guild: params.guild,
        action: params.preferUnfiltered && attempt === 1 ? undefined : params.action,
      });

      const hit = this.lookupCachedActor({
        guildId: params.guild.id,
        actions: [params.action],
        targetId: params.targetId,
        maxAgeMs,
      });
      if (hit) {
        return hit;
      }

      if (!ok) {
        return null;
      }

      if (attempt < retryAttempts && retryDelayMs > 0) {
        await sleep(retryDelayMs);
        // Re-check cache in case a sibling event refreshed it while we waited
        const delayedHit = this.lookupCachedActor({
          guildId: params.guild.id,
          actions: [params.action],
          targetId: params.targetId,
          maxAgeMs,
        });
        if (delayedHit) {
          return delayedHit;
        }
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
    const retryDelayMs = params.retryDelayMs ?? 60;

    // 0ms fast path: check shared guild cache across all candidate action types
    const immediateHit = this.lookupCachedActor({
      guildId: params.guild.id,
      actions: params.actions,
      targetId: params.targetId,
      maxAgeMs,
    });
    if (immediateHit) {
      return immediateHit;
    }

    for (let attempt = 1; attempt <= retryAttempts; attempt += 1) {
      // Single coalesced unfiltered fetch resolves all candidate action types in 1 REST call
      const ok = await this.fetchAndCacheAuditLogs({
        guild: params.guild,
      });

      const hit = this.lookupCachedActor({
        guildId: params.guild.id,
        actions: params.actions,
        targetId: params.targetId,
        maxAgeMs,
      });
      if (hit) {
        return hit;
      }

      if (!ok) {
        return null;
      }

      if (attempt < retryAttempts && retryDelayMs > 0) {
        await sleep(retryDelayMs);
        const delayedHit = this.lookupCachedActor({
          guildId: params.guild.id,
          actions: params.actions,
          targetId: params.targetId,
          maxAgeMs,
        });
        if (delayedHit) {
          return delayedHit;
        }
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
      const cached = guild.client.users.cache.get(entry.executor.id);
      if (cached && !cached.partial) {
        return cached;
      }
      try {
        return await guild.client.users.fetch(entry.executor.id);
      } catch {
        return null;
      }
    }
    if (entry.executorId) {
      const cached = guild.client.users.cache.get(entry.executorId);
      if (cached && !cached.partial) {
        return cached;
      }
      try {
        return await guild.client.users.fetch(entry.executorId);
      } catch {
        return null;
      }
    }
    return null;
  }
}
