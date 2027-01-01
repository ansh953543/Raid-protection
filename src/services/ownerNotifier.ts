import { EmbedBuilder, type ColorResolvable, type Guild } from 'discord.js';
import type { ActionFailure } from '../types/raid.js';
import { logger } from '../utils/logger.js';
import { runWithRetry } from './rateLimiter.js';
import { formatUserIdentity, sanitizeDiscordText } from './safetyChecks.js';

export interface OwnerDmPayload {
  title: string;
  severity: 'INFO' | 'HIGH' | 'CRITICAL';
  description: string;
  fields?: Array<{ name: string; value: string; inline?: boolean }>;
  failures?: ActionFailure[];
  footer?: string;
  /** Optional key to suppress duplicate non-critical DMs within cooldownMs. */
  dedupeKey?: string;
  cooldownMs?: number;
}

const SEVERITY_COLORS: Record<OwnerDmPayload['severity'], ColorResolvable> = {
  INFO: 0x1e3a5f,
  HIGH: 0xd97706,
  CRITICAL: 0xb91c1c,
};

const SEVERITY_LABELS: Record<OwnerDmPayload['severity'], string> = {
  INFO: 'Informational',
  HIGH: 'High Priority',
  CRITICAL: 'Critical',
};

const lastSentByDedupeKey = new Map<string, number>();
const recentNonCriticalDmTimestamps = new Map<string, number[]>();
const NON_CRITICAL_DM_WINDOW_MS = 60_000;
const MAX_NON_CRITICAL_DMS_PER_WINDOW = 4;

export function resetOwnerDmThrottleForTests(): void {
  lastSentByDedupeKey.clear();
  recentNonCriticalDmTimestamps.clear();
}

export interface OwnerDmDeliveryResult {
  delivered: boolean;
  suppressed?: boolean;
  ownerId: string;
  ownerUsername: string;
  error?: string;
}

export async function sendOwnerDmReport(
  guild: Guild,
  payload: OwnerDmPayload,
): Promise<OwnerDmDeliveryResult> {
  let ownerId = guild.ownerId;
  let ownerUsername = 'unknown';

  const now = Date.now();
  if (payload.dedupeKey && payload.cooldownMs && payload.cooldownMs > 0) {
    const key = `${guild.id}:${payload.dedupeKey}`;
    const lastSent = lastSentByDedupeKey.get(key) ?? 0;
    if (now - lastSent < payload.cooldownMs) {
      logger.debug(
        { guildId: guild.id, title: payload.title, dedupeKey: payload.dedupeKey },
        'Suppressed duplicate owner DM within cooldown window',
      );
      return { delivered: false, suppressed: true, ownerId, ownerUsername };
    }
    lastSentByDedupeKey.set(key, now);
    if (lastSentByDedupeKey.size > 2000) {
      const oldest = lastSentByDedupeKey.keys().next().value;
      if (oldest) {
        lastSentByDedupeKey.delete(oldest);
      }
    }
  }

  // Hard anti-flood cap for non-critical notices (never blocks critical incident reports)
  if (payload.severity !== 'CRITICAL') {
    const history = (recentNonCriticalDmTimestamps.get(guild.id) ?? []).filter(
      (ts) => now - ts < NON_CRITICAL_DM_WINDOW_MS,
    );
    if (history.length >= MAX_NON_CRITICAL_DMS_PER_WINDOW) {
      logger.debug(
        { guildId: guild.id, title: payload.title, recentCount: history.length },
        'Suppressed non-critical owner DM due to per-guild burst cap',
      );
      return { delivered: false, suppressed: true, ownerId, ownerUsername };
    }
    history.push(now);
    recentNonCriticalDmTimestamps.set(guild.id, history);
  }

  try {
    const owner = await runWithRetry(() => guild.fetchOwner(), {
      context: 'fetch_guild_owner',
      maxAttempts: 2,
      baseDelayMs: 120,
    });
    ownerId = owner.id;
    ownerUsername = owner.user.username;

    const embed = new EmbedBuilder()
      .setAuthor({ name: `BRAF-RP Security Operations • ${SEVERITY_LABELS[payload.severity]}` })
      .setTitle(sanitizeDiscordText(payload.title, 240))
      .setColor(SEVERITY_COLORS[payload.severity])
      .setDescription(sanitizeDiscordText(payload.description, 3800))
      .setTimestamp(new Date());

    const fields = [...(payload.fields ?? [])];
    if (payload.failures && payload.failures.length > 0) {
      const failureLines = payload.failures
        .slice(0, 10)
        .map(
          (f) =>
            `• [${f.targetType}] ${sanitizeDiscordText(f.targetName, 40)} (${f.targetId}) — ${sanitizeDiscordText(f.action, 40)}: ${sanitizeDiscordText(f.reason, 140)}`,
        );
      if (payload.failures.length > 10) {
        failureLines.push(`…and ${payload.failures.length - 10} additional item(s). Run /raidprotection report for full details.`);
      }
      fields.push({
        name: `Platform Limits & Failures (${payload.failures.length})`,
        value: failureLines.join('\n').slice(0, 1020),
        inline: false,
      });
    }

    for (const field of fields.slice(0, 24)) {
      embed.addFields({
        name: sanitizeDiscordText(field.name, 250) || 'Details',
        value: sanitizeDiscordText(field.value, 1000) || 'N/A',
        inline: Boolean(field.inline),
      });
    }

    embed.setFooter({
      text: sanitizeDiscordText(
        payload.footer ?? `BRAF-RP • Server: ${guild.name} (${guild.id})`,
        200,
      ),
    });

    await runWithRetry(() => owner.send({ embeds: [embed] }), {
      context: 'send_owner_dm',
      maxAttempts: 2,
      baseDelayMs: 120,
    });

    logger.info(
      { guildId: guild.id, owner: formatUserIdentity(ownerId, ownerUsername), title: payload.title },
      'Owner DM report delivered',
    );
    return { delivered: true, ownerId, ownerUsername };
  } catch (error) {
    const message = error instanceof Error ? error.message : String(error);
    logger.error(
      {
        guildId: guild.id,
        owner: formatUserIdentity(ownerId, ownerUsername),
        title: payload.title,
        err: message,
      },
      'Failed to deliver owner DM report (owner DMs may be disabled)',
    );
    return {
      delivered: false,
      ownerId,
      ownerUsername,
      error: message,
    };
  }
}
