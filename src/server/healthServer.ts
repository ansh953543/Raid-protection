import express, { type Express } from 'express';
import type { Server } from 'node:http';
import type { Client } from 'discord.js';
import { env } from '../config/env.js';
import type { RaidDatabase } from '../db/database.js';
import type { UptimeConnector } from '../services/uptimeConnector.js';
import { logger } from '../utils/logger.js';

export interface HealthServerOptions {
  port: number;
  db: RaidDatabase;
  discordConfigured: boolean;
  getClient: () => Client | null;
  uptimeConnector?: UptimeConnector;
}

export function createHealthApp(options: Omit<HealthServerOptions, 'port'>): Express {
  const app = express();
  app.disable('x-powered-by');

  const buildStatusPayload = () => {
    let dbOk = false;
    let activeLockdowns = 0;
    try {
      dbOk = options.db.ping();
      activeLockdowns = options.db.listActiveLockdowns().length;
    } catch {
      dbOk = false;
    }

    const client = options.getClient();
    const discordReady = Boolean(client?.isReady());
    const uptime = options.uptimeConnector?.getSnapshot();

    return {
      status: dbOk ? 'ok' : 'degraded',
      service: 'braf-rp',
      mode: 'headless-bot',
      dryRun: env.DRY_RUN,
      uptimeSec: Math.floor(process.uptime()),
      database: dbOk ? 'connected' : 'error',
      discord: {
        configured: options.discordConfigured,
        ready: discordReady,
        guildCount: discordReady ? client?.guilds.cache.size ?? 0 : 0,
        gatewayStatus: uptime?.gatewayStatus ?? (discordReady ? 'ready' : options.discordConfigured ? 'connecting' : 'standby'),
        wsPingMs: uptime?.wsPingMs ?? (typeof client?.ws?.ping === 'number' && client.ws.ping >= 0 ? Math.round(client.ws.ping) : null),
        reconnectCount: uptime?.reconnectCount ?? 0,
        lastReadyAt: uptime?.lastReadyAt ?? null,
        lastHeartbeatAt: uptime?.lastHeartbeatAt ?? null,
        lastDisconnectAt: uptime?.lastDisconnectAt ?? null,
      },
      watchdog: uptime?.watchdog ?? {
        enabled: false,
        lastCheckAt: null,
        restarts: 0,
        unhealthySince: null,
      },
      connectors: uptime?.connectors ?? {
        webhookEnabled: false,
        keepAliveEnabled: false,
        keepAliveIntervalSec: null,
        lastPingAt: null,
        lastPingOk: null,
        lastPingStatus: null,
        lastWebhookAt: null,
        lastWebhookOk: null,
      },
      activeLockdowns,
      timestamp: new Date().toISOString(),
    };
  };

  app.get('/ping', (_req, res) => {
    res.status(200).type('text/plain').send('pong');
  });

  app.get('/metrics', (_req, res) => {
    const p = buildStatusPayload();
    const lines = [
      '# HELP braf_up Process is running.',
      '# TYPE braf_up gauge',
      'braf_up 1',
      '# HELP braf_db_connected SQLite connection status (1=ok, 0=error).',
      '# TYPE braf_db_connected gauge',
      `braf_db_connected ${p.database === 'connected' ? 1 : 0}`,
      '# HELP braf_discord_ready Discord gateway ready status (1=ready, 0=not ready).',
      '# TYPE braf_discord_ready gauge',
      `braf_discord_ready ${p.discord.ready ? 1 : 0}`,
      '# HELP braf_discord_guilds Connected Discord guild count.',
      '# TYPE braf_discord_guilds gauge',
      `braf_discord_guilds ${p.discord.guildCount}`,
      '# HELP braf_discord_ws_ping_ms Discord WebSocket ping in milliseconds.',
      '# TYPE braf_discord_ws_ping_ms gauge',
      `braf_discord_ws_ping_ms ${p.discord.wsPingMs ?? -1}`,
      '# HELP braf_discord_reconnects_total Total Discord gateway reconnects.',
      '# TYPE braf_discord_reconnects_total counter',
      `braf_discord_reconnects_total ${p.discord.reconnectCount}`,
      '# HELP braf_watchdog_restarts_total Total sleep-dog watchdog recovery attempts.',
      '# TYPE braf_watchdog_restarts_total counter',
      `braf_watchdog_restarts_total ${p.watchdog.restarts}`,
      '# HELP braf_active_lockdowns Number of active server lockdowns.',
      '# TYPE braf_active_lockdowns gauge',
      `braf_active_lockdowns ${p.activeLockdowns}`,
      '# HELP braf_uptime_seconds Process uptime in seconds.',
      '# TYPE braf_uptime_seconds gauge',
      `braf_uptime_seconds ${p.uptimeSec}`,
    ];
    res.status(200).type('text/plain; version=0.0.4').send(`${lines.join('\n')}\n`);
  });

  app.get('/ready', (_req, res) => {
    const payload = buildStatusPayload();
    const ready =
      payload.database === 'connected' &&
      (!options.discordConfigured || payload.discord.ready);
    res.status(ready ? 200 : 503).json({
      ready,
      ...payload,
    });
  });

  app.get('/status', (_req, res) => {
    const payload = buildStatusPayload();
    const mem = process.memoryUsage();
    res.status(payload.status === 'ok' ? 200 : 503).json({
      ...payload,
      runtime: {
        nodeVersion: process.version,
        rssMb: Math.round((mem.rss / 1024 / 1024) * 10) / 10,
        heapUsedMb: Math.round((mem.heapUsed / 1024 / 1024) * 10) / 10,
      },
    });
  });

  app.get('/health', (_req, res) => {
    const payload = buildStatusPayload();
    res.status(payload.status === 'ok' ? 200 : 503).json(payload);
  });

  app.get('/', (_req, res) => {
    res.status(200).json(buildStatusPayload());
  });

  return app;
}

export function startHealthServer(options: HealthServerOptions): Promise<Server> {
  const app = createHealthApp(options);
  return new Promise((resolve) => {
    const server = app.listen(options.port, '0.0.0.0', () => {
      logger.info({ port: options.port }, 'BRAF-RP HTTP health endpoint listening');
      resolve(server);
    });
  });
}
