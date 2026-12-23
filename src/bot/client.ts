import { Client, Events, GatewayIntentBits, Partials } from 'discord.js';
import type { RaidDatabase } from '../db/database.js';
import { AuditLogService } from '../services/auditLogService.js';
import { LockdownService } from '../services/lockdownService.js';
import { SnapshotService } from '../services/snapshotService.js';
import type { UptimeConnector } from '../services/uptimeConnector.js';
import { logger } from '../utils/logger.js';
import { registerDiscordEventHandlers } from './eventHandler.js';

export interface BotRuntime {
  client: Client;
  snapshotService: SnapshotService;
  lockdownService: LockdownService;
}

export function createBotRuntime(
  db: RaidDatabase,
  uptimeConnector?: UptimeConnector,
): BotRuntime {
  const client = new Client({
    intents: [
      GatewayIntentBits.Guilds,
      GatewayIntentBits.GuildMembers,
      GatewayIntentBits.GuildMessages,
      GatewayIntentBits.MessageContent,
      GatewayIntentBits.GuildModeration,
      GatewayIntentBits.GuildIntegrations,
    ],
    partials: [Partials.GuildMember, Partials.Channel, Partials.Message],
  });

  client.on('error', (error) => {
    logger.error({ err: error.message }, 'Discord client error');
  });

  client.on('warn', (message) => {
    logger.warn({ message }, 'Discord client warning');
  });

  if (uptimeConnector) {
    uptimeConnector.setGatewayStatus('connecting');
    client.once(Events.ClientReady, (readyClient) => {
      uptimeConnector.recordReady(readyClient.guilds.cache.size);
    });
    client.on(Events.ShardReady, (shardId) => {
      logger.info({ shardId }, 'Discord shard ready');
      uptimeConnector.recordReady(client.guilds.cache.size);
    });
    client.on(Events.ShardReconnecting, (shardId) => {
      logger.warn({ shardId }, 'Discord shard reconnecting');
      uptimeConnector.recordReconnecting();
    });
    client.on(Events.ShardResume, (shardId, replayedEvents) => {
      logger.info({ shardId, replayedEvents }, 'Discord shard resumed');
      uptimeConnector.recordReady(client.guilds.cache.size);
    });
    client.on(Events.ShardDisconnect, (closeEvent, shardId) => {
      const reason = `Shard ${shardId} closed (code ${closeEvent.code})`;
      logger.warn({ shardId, code: closeEvent.code }, 'Discord shard disconnected');
      uptimeConnector.recordDisconnect(reason);
    });
    client.on(Events.ShardError, (error, shardId) => {
      logger.error({ shardId, err: error.message }, 'Discord shard error');
    });
    client.on(Events.Invalidated, () => {
      logger.fatal('Discord session invalidated');
      uptimeConnector.recordDisconnect('Session invalidated');
    });
  }

  const snapshotService = new SnapshotService(db);
  const auditLogService = new AuditLogService(db);
  const lockdownService = new LockdownService(db, snapshotService);

  registerDiscordEventHandlers({
    client,
    db,
    snapshotService,
    auditLogService,
    lockdownService,
  });

  return { client, snapshotService, lockdownService };
}
