import pino from 'pino';
import { env } from '../config/env.js';

export const logger = pino({
  name: 'braf-rp',
  level: env.LOG_LEVEL,
  redact: {
    paths: [
      'token',
      'discordToken',
      'DISCORD_TOKEN',
      'TOPGG_API_TOKEN',
      'BRAVE_SEARCH_API_KEY',
      'GOOGLE_CSE_API_KEY',
      'headers.authorization',
      'headers.Authorization',
      'headers["X-Subscription-Token"]',
      '*.token',
      '*.secret',
      '*.apiKey',
    ],
    censor: '[REDACTED]',
  },
  timestamp: pino.stdTimeFunctions.isoTime,
});
