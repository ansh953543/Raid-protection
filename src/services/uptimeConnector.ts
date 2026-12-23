import https from 'node:https';
import { validateSafeHttpsUrl } from './advisoryLookup.js';
import { logger } from '../utils/logger.js';

export type GatewayHealthState =
  | 'standby'
  | 'connecting'
  | 'ready'
  | 'reconnecting'
  | 'disconnected';

export interface UptimeSnapshot {
  gatewayStatus: GatewayHealthState;
  startedAt: string;
  lastReadyAt: string | null;
  lastHeartbeatAt: string | null;
  lastDisconnectAt: string | null;
  lastDisconnectReason: string | null;
  reconnectCount: number;
  wsPingMs: number | null;
  watchdog: {
    enabled: boolean;
    lastCheckAt: string | null;
    restarts: number;
    unhealthySince: string | null;
  };
  connectors: {
    webhookEnabled: boolean;
    keepAliveEnabled: boolean;
    keepAliveIntervalSec: number | null;
    lastPingAt: string | null;
    lastPingOk: boolean | null;
    lastPingStatus: number | null;
    lastWebhookAt: string | null;
    lastWebhookOk: boolean | null;
  };
}

export interface UptimeConnectorOptions {
  webhookUrl?: string;
  keepAliveUrl?: string;
  keepAliveIntervalSec?: number;
  requestTimeoutMs?: number;
}

export interface WatchdogOptions {
  getClient: () => { isReady: () => boolean; ws?: { ping?: number } } | null;
  onRecover: (reason: string) => Promise<void>;
  checkIntervalMs?: number;
  staleThresholdMs?: number;
  recoveryCooldownMs?: number;
}

export class UptimeConnector {
  private readonly startedAt = new Date().toISOString();
  private readonly startedAtMs = Date.now();
  private readonly webhookUrl: string;
  private readonly keepAliveUrl: string;
  private readonly keepAliveIntervalSec: number;
  private readonly requestTimeoutMs: number;

  private gatewayStatus: GatewayHealthState = 'standby';
  private lastReadyAt: string | null = null;
  private lastHeartbeatAt: string | null = null;
  private lastDisconnectAt: string | null = null;
  private lastDisconnectReason: string | null = null;
  private reconnectCount = 0;
  private wsPingMs: number | null = null;

  private keepAliveTimer: NodeJS.Timeout | null = null;
  private watchdogTimer: NodeJS.Timeout | null = null;
  private watchdogEnabled = false;
  private watchdogLastCheckAt: string | null = null;
  private watchdogRestarts = 0;
  private watchdogUnhealthySinceMs: number | null = null;
  private watchdogLastRecoveryMs = 0;
  private watchdogRecovering = false;

  private lastPingAt: string | null = null;
  private lastPingOk: boolean | null = null;
  private lastPingStatus: number | null = null;
  private lastWebhookAt: string | null = null;
  private lastWebhookOk: boolean | null = null;

  constructor(options: UptimeConnectorOptions = {}) {
    this.webhookUrl = (options.webhookUrl ?? '').trim();
    this.keepAliveUrl = (options.keepAliveUrl ?? '').trim();
    this.keepAliveIntervalSec = Math.max(60, Math.min(options.keepAliveIntervalSec ?? 240, 3600));
    this.requestTimeoutMs = Math.max(1000, Math.min(options.requestTimeoutMs ?? 5000, 10_000));
  }

  public isWebhookEnabled(): boolean {
    return this.webhookUrl.length > 0;
  }

  public isKeepAliveEnabled(): boolean {
    return this.keepAliveUrl.length > 0;
  }

  public setGatewayStatus(status: GatewayHealthState): void {
    this.gatewayStatus = status;
  }

  public recordReady(guildCount: number): void {
    const wasReconnecting = this.gatewayStatus === 'reconnecting' || this.gatewayStatus === 'disconnected';
    const now = new Date().toISOString();
    this.gatewayStatus = 'ready';
    this.lastReadyAt = now;
    this.lastHeartbeatAt = now;
    this.watchdogUnhealthySinceMs = null;
    if (wasReconnecting) {
      this.reconnectCount += 1;
      void this.notifyEvent('reconnect', `BRAF-RP reconnected to Discord gateway (${guildCount} guild(s)).`);
    } else {
      void this.notifyEvent('startup', `BRAF-RP is online and ready (${guildCount} guild(s)).`);
    }
  }

  public recordReconnecting(): void {
    this.gatewayStatus = 'reconnecting';
  }

  public recordDisconnect(reason: string): void {
    this.gatewayStatus = 'disconnected';
    this.lastDisconnectAt = new Date().toISOString();
    this.lastDisconnectReason = reason.slice(0, 200);
    if (this.watchdogUnhealthySinceMs === null) {
      this.watchdogUnhealthySinceMs = Date.now();
    }
    void this.notifyEvent('disconnect', `BRAF-RP disconnected from Discord gateway: ${this.lastDisconnectReason}`);
  }

  public startWatchdog(options: WatchdogOptions): void {
    if (this.watchdogTimer) {
      return;
    }
    const checkIntervalMs = Math.max(15_000, options.checkIntervalMs ?? 60_000);
    const staleThresholdMs = Math.max(60_000, options.staleThresholdMs ?? 180_000);
    const recoveryCooldownMs = Math.max(60_000, options.recoveryCooldownMs ?? 180_000);

    this.watchdogEnabled = true;
    logger.info(
      {
        checkIntervalSec: Math.round(checkIntervalMs / 1000),
        staleThresholdSec: Math.round(staleThresholdMs / 1000),
      },
      'Discord gateway watchdog (sleep dog) started',
    );

    this.watchdogTimer = setInterval(() => {
      void this.runWatchdogCheck(options, staleThresholdMs, recoveryCooldownMs);
    }, checkIntervalMs);
    this.watchdogTimer.unref?.();
  }

  public async runWatchdogCheck(
    options: WatchdogOptions,
    staleThresholdMs = 180_000,
    recoveryCooldownMs = 180_000,
  ): Promise<boolean> {
    const nowMs = Date.now();
    this.watchdogLastCheckAt = new Date(nowMs).toISOString();

    const client = options.getClient();
    const isReady = Boolean(client?.isReady());
    const ping = client?.ws?.ping;
    this.wsPingMs = typeof ping === 'number' && Number.isFinite(ping) && ping >= 0 ? Math.round(ping) : null;

    if (isReady) {
      this.lastHeartbeatAt = this.watchdogLastCheckAt;
      this.watchdogUnhealthySinceMs = null;
      if (this.gatewayStatus !== 'ready') {
        this.gatewayStatus = 'ready';
      }
      return true;
    }

    // Give initial startup time to finish logging in before declaring stale
    if (nowMs - this.startedAtMs < 60_000 && this.watchdogUnhealthySinceMs === null) {
      return false;
    }

    if (this.watchdogUnhealthySinceMs === null) {
      this.watchdogUnhealthySinceMs = nowMs;
      return false;
    }

    const unhealthyForMs = nowMs - this.watchdogUnhealthySinceMs;
    if (
      unhealthyForMs < staleThresholdMs ||
      this.watchdogRecovering ||
      nowMs - this.watchdogLastRecoveryMs < recoveryCooldownMs
    ) {
      return false;
    }

    this.watchdogRecovering = true;
    this.watchdogLastRecoveryMs = nowMs;
    this.watchdogRestarts += 1;
    const reason = `Discord gateway unready for ${Math.round(unhealthyForMs / 1000)}s`;
    logger.warn({ reason, restartCount: this.watchdogRestarts }, 'Watchdog triggering gateway recovery');

    try {
      await options.onRecover(reason);
      void this.notifyEvent('reconnect', `Watchdog triggered recovery: ${reason}`);
    } catch (error) {
      logger.error(
        { err: error instanceof Error ? error.message : String(error) },
        'Watchdog recovery attempt failed',
      );
      void this.notifyEvent(
        'error',
        `Watchdog recovery failed: ${(error instanceof Error ? error.message : String(error)).slice(0, 140)}`,
      );
    } finally {
      this.watchdogRecovering = false;
      this.watchdogUnhealthySinceMs = Date.now();
    }
    return false;
  }

  public startKeepAlive(): void {
    if (!this.isKeepAliveEnabled() || this.keepAliveTimer) {
      return;
    }
    const intervalMs = this.keepAliveIntervalSec * 1000;
    logger.info(
      { intervalSec: this.keepAliveIntervalSec },
      'Keep-alive ping connector enabled',
    );
    this.keepAliveTimer = setInterval(() => {
      void this.sendKeepAlivePing();
    }, intervalMs);
    this.keepAliveTimer.unref?.();
    void this.sendKeepAlivePing();
  }

  public stop(): void {
    if (this.keepAliveTimer) {
      clearInterval(this.keepAliveTimer);
      this.keepAliveTimer = null;
    }
    if (this.watchdogTimer) {
      clearInterval(this.watchdogTimer);
      this.watchdogTimer = null;
    }
    this.watchdogEnabled = false;
  }

  public getSnapshot(): UptimeSnapshot {
    return {
      gatewayStatus: this.gatewayStatus,
      startedAt: this.startedAt,
      lastReadyAt: this.lastReadyAt,
      lastHeartbeatAt: this.lastHeartbeatAt,
      lastDisconnectAt: this.lastDisconnectAt,
      lastDisconnectReason: this.lastDisconnectReason,
      reconnectCount: this.reconnectCount,
      wsPingMs: this.wsPingMs,
      watchdog: {
        enabled: this.watchdogEnabled,
        lastCheckAt: this.watchdogLastCheckAt,
        restarts: this.watchdogRestarts,
        unhealthySince:
          this.watchdogUnhealthySinceMs !== null
            ? new Date(this.watchdogUnhealthySinceMs).toISOString()
            : null,
      },
      connectors: {
        webhookEnabled: this.isWebhookEnabled(),
        keepAliveEnabled: this.isKeepAliveEnabled(),
        keepAliveIntervalSec: this.isKeepAliveEnabled() ? this.keepAliveIntervalSec : null,
        lastPingAt: this.lastPingAt,
        lastPingOk: this.lastPingOk,
        lastPingStatus: this.lastPingStatus,
        lastWebhookAt: this.lastWebhookAt,
        lastWebhookOk: this.lastWebhookOk,
      },
    };
  }

  public async sendKeepAlivePing(): Promise<boolean> {
    if (!this.isKeepAliveEnabled()) {
      return false;
    }
    this.lastPingAt = new Date().toISOString();
    try {
      const safeUrl = await validateSafeHttpsUrl(this.keepAliveUrl);
      const status = await this.performHttpsRequest({
        url: safeUrl,
        method: 'GET',
      });
      const ok = status >= 200 && status < 400;
      this.lastPingOk = ok;
      this.lastPingStatus = status;
      if (!ok) {
        logger.warn({ status }, 'Keep-alive ping returned non-2xx/3xx status');
      }
      return ok;
    } catch (error) {
      this.lastPingOk = false;
      this.lastPingStatus = null;
      logger.warn(
        { err: error instanceof Error ? error.message : String(error) },
        'Keep-alive ping failed',
      );
      return false;
    }
  }

  public async notifyEvent(
    event: 'startup' | 'reconnect' | 'disconnect' | 'shutdown' | 'error',
    message: string,
  ): Promise<boolean> {
    if (!this.isWebhookEnabled()) {
      return false;
    }
    this.lastWebhookAt = new Date().toISOString();
    try {
      const safeUrl = await validateSafeHttpsUrl(this.webhookUrl);
      const text = `[BRAF-RP:${event.toUpperCase()}] ${message}`;
      // Payload includes `content` (Discord webhooks) and `text` (Slack/generic monitors)
      const body = JSON.stringify({
        content: text,
        text,
        event,
        service: 'braf-rp',
        timestamp: this.lastWebhookAt,
      });
      const status = await this.performHttpsRequest({
        url: safeUrl,
        method: 'POST',
        body,
        headers: {
          'Content-Type': 'application/json',
          'Content-Length': String(Buffer.byteLength(body)),
        },
      });
      const ok = status >= 200 && status < 300;
      this.lastWebhookOk = ok;
      if (!ok) {
        logger.warn({ event, status }, 'Uptime webhook returned non-2xx status');
      }
      return ok;
    } catch (error) {
      this.lastWebhookOk = false;
      logger.warn(
        { event, err: error instanceof Error ? error.message : String(error) },
        'Uptime webhook delivery failed',
      );
      return false;
    }
  }

  private performHttpsRequest(params: {
    url: URL;
    method: 'GET' | 'POST';
    body?: string;
    headers?: Record<string, string>;
  }): Promise<number> {
    return new Promise((resolve, reject) => {
      const req = https.request(
        {
          protocol: params.url.protocol,
          hostname: params.url.hostname,
          port: params.url.port || 443,
          path: `${params.url.pathname}${params.url.search}`,
          method: params.method,
          headers: {
            'User-Agent': 'BRAF-RP-UptimeConnector/1.0',
            ...(params.headers ?? {}),
          },
          timeout: this.requestTimeoutMs,
        },
        (res) => {
          // Consume and discard body cleanly without buffering unbounded data
          res.resume();
          resolve(res.statusCode ?? 0);
        },
      );
      req.on('timeout', () => {
        req.destroy(new Error(`HTTPS request timed out after ${this.requestTimeoutMs}ms`));
      });
      req.on('error', reject);
      if (params.body) {
        req.write(params.body);
      }
      req.end();
    });
  }
}
