import type { Client } from 'discord.js';
import { createBotRuntime } from './bot/client.js';
import { env, hasDiscordCredentials } from './config/env.js';
import { RaidDatabase } from './db/database.js';
import { startHealthServer } from './server/healthServer.js';
import { UptimeConnector } from './services/uptimeConnector.js';
import { logger } from './utils/logger.js';

async function main(): Promise<void> {
  const db = new RaidDatabase(env.SQLITE_DB_PATH);
  let activeClient: Client | null = null;
  let shuttingDown = false;

  const uptimeConnector = new UptimeConnector({
    webhookUrl: env.UPTIME_WEBHOOK_URL,
    keepAliveUrl: env.KEEP_ALIVE_URL,
    keepAliveIntervalSec: env.KEEP_ALIVE_INTERVAL_SEC,
  });

  const credentialsPresent = hasDiscordCredentials(env);
  const httpServer = await startHealthServer({
    port: env.PORT,
    db,
    discordConfigured: credentialsPresent,
    getClient: () => activeClient,
    uptimeConnector,
  });

  uptimeConnector.startKeepAlive();

  const connectDiscord = async (): Promise<void> => {
    const previousClient = activeClient;
    if (previousClient) {
      previousClient.removeAllListeners();
      await previousClient.destroy().catch(() => undefined);
    }
    const runtime = createBotRuntime(db, uptimeConnector);
    activeClient = runtime.client;
    await runtime.client.login(env.DISCORD_TOKEN);
  };

  if (credentialsPresent) {
    try {
      await connectDiscord();
      uptimeConnector.startWatchdog({
        getClient: () => activeClient,
        onRecover: async () => {
          if (!shuttingDown) {
            await connectDiscord();
          }
        },
        checkIntervalMs: 60_000,
        staleThresholdMs: 180_000,
        recoveryCooldownMs: 180_000,
      });
    } catch (error) {
      const msg = error instanceof Error ? error.message : String(error);
      uptimeConnector.recordDisconnect(`Discord login failed: ${msg.slice(0, 160)}`);
      throw error;
    }
  } else {
    uptimeConnector.setGatewayStatus('standby');
    logger.warn(
      'DISCORD_TOKEN or DISCORD_CLIENT_ID is not set. Running in health-standby mode; configure .env before connecting to a TEST Discord server.',
    );
  }

  const shutdown = async (signal: string) => {
    if (shuttingDown) {
      return;
    }
    shuttingDown = true;
    logger.info({ signal }, 'Shutting down BRAF-RP cleanly');

    const forceTimer = setTimeout(() => {
      logger.warn('Graceful shutdown timed out; exiting process');
      process.exit(1);
    }, env.SHUTDOWN_TIMEOUT_MS);
    forceTimer.unref?.();

    uptimeConnector.stop();
    await uptimeConnector.notifyEvent('shutdown', `BRAF-RP shutting down (${signal}).`);

    if (activeClient) {
      await activeClient.destroy().catch(() => undefined);
    }
    httpServer.close(() => {
      clearTimeout(forceTimer);
      try {
        db.close();
      } catch {
        // Ignore close error during shutdown
      }
      process.exit(0);
    });
  };

  process.on('SIGINT', () => void shutdown('SIGINT'));
  process.on('SIGTERM', () => void shutdown('SIGTERM'));
  process.on('unhandledRejection', (reason) => {
    logger.error(
      { err: reason instanceof Error ? reason.message : String(reason) },
      'Unhandled promise rejection',
    );
  });
  process.on('uncaughtException', (error) => {
    logger.fatal({ err: error.message, stack: error.stack }, 'Uncaught exception');
    void uptimeConnector.notifyEvent('error', `Uncaught exception: ${error.message.slice(0, 160)}`);
  });
}

main().catch((error) => {
  logger.fatal(
    { err: error instanceof Error ? error.message : String(error) },
    'Fatal startup failure',
  );
  process.exitCode = 1;
});
