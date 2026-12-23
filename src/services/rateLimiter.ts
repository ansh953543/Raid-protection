import { DiscordAPIError, RateLimitError } from 'discord.js';
import { logger } from '../utils/logger.js';

export interface RetryOptions {
  maxAttempts?: number;
  baseDelayMs?: number;
  context?: string;
}

function sleep(ms: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

function extractRetryAfterMs(error: unknown): number | null {
  if (error instanceof RateLimitError) {
    return Math.max(error.retryAfter * 1000, 500);
  }
  if (error instanceof DiscordAPIError && error.status === 429) {
    const raw = error.rawError as { retry_after?: number } | undefined;
    if (raw && typeof raw.retry_after === 'number') {
      return Math.max(Math.ceil(raw.retry_after * 1000), 500);
    }
    return 2000;
  }
  return null;
}

function isNonRetryableDiscordError(error: unknown): boolean {
  if (!(error instanceof DiscordAPIError)) {
    return false;
  }
  // 400 Bad Request, 401 Unauthorized, 403 Missing Permissions / Hierarchy, 404 Unknown Entity
  return error.status === 400 || error.status === 401 || error.status === 403 || error.status === 404;
}

export async function runWithRetry<T>(
  operation: () => Promise<T>,
  options: RetryOptions = {},
): Promise<T> {
  const maxAttempts = options.maxAttempts ?? 4;
  const baseDelayMs = options.baseDelayMs ?? 350;

  let lastError: unknown;
  for (let attempt = 1; attempt <= maxAttempts; attempt += 1) {
    try {
      return await operation();
    } catch (error) {
      lastError = error;

      if (isNonRetryableDiscordError(error) || attempt === maxAttempts) {
        throw error;
      }

      const retryAfterMs = extractRetryAfterMs(error);
      const backoffMs =
        retryAfterMs !== null
          ? retryAfterMs + 150
          : Math.min(baseDelayMs * Math.pow(2, attempt - 1), 10_000);

      logger.warn(
        {
          attempt,
          maxAttempts,
          backoffMs,
          context: options.context ?? 'discord_operation',
          err: error instanceof Error ? error.message : String(error),
        },
        'Retrying Discord API call after transient or rate-limit failure',
      );
      await sleep(backoffMs);
    }
  }

  throw lastError;
}

export class SerialActionQueue {
  private tail: Promise<void> = Promise.resolve();

  public enqueue<T>(task: () => Promise<T>): Promise<T> {
    const result = this.tail.then(() => task());
    this.tail = result.then(
      () => undefined,
      () => undefined,
    );
    return result;
  }
}
