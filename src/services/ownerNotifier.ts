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
}

const SEVERITY_COLORS: Record<OwnerDmPayload['severity'], ColorResolvable> = {
  INFO: 0x2563eb,
  HIGH: 0xf59e0b,
  CRITICAL: 0xdc2626,
};

export interface OwnerDmDeliveryResult {
  delivered: boolean;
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

  try {
    const owner = await runWithRetry(() => guild.fetchOwner(), {
      context: 'fetch_guild_owner',
    });
    ownerId = owner.id;
    ownerUsername = owner.user.username;

    const embed = new EmbedBuilder()
      .setTitle(sanitizeDiscordText(payload.title, 240))
      .setColor(SEVERITY_COLORS[payload.severity])
      .setDescription(sanitizeDiscordText(payload.description, 3800))
      .setTimestamp(new Date());

    const fields = [...(payload.fields ?? [])];
    if (payload.failures && payload.failures.length > 0) {
      const failureLines = payload.failures
        .slice(0, 12)
        .map(
          (f) =>
            `• [${f.targetType}] ${sanitizeDiscordText(f.targetName, 40)} (${f.targetId}) — ${sanitizeDiscordText(f.action, 40)}: ${sanitizeDiscordText(f.reason, 140)}`,
        );
      if (payload.failures.length > 12) {
        failureLines.push(`... and ${payload.failures.length - 12} more failure(s). Check /raidprotection report.`);
      }
      fields.push({
        name: `Action Limits / Failures (${payload.failures.length})`,
        value: failureLines.join('\n').slice(0, 1020),
        inline: false,
      });
    }

    for (const field of fields.slice(0, 24)) {
      embed.addFields({
        name: sanitizeDiscordText(field.name, 250) || 'Detail',
        value: sanitizeDiscordText(field.value, 1000) || 'N/A',
        inline: Boolean(field.inline),
      });
    }

    embed.setFooter({
      text: sanitizeDiscordText(
        payload.footer ?? `BRAF-RP • Guild: ${guild.name} (${guild.id})`,
        200,
      ),
    });

    await runWithRetry(() => owner.send({ embeds: [embed] }), {
      context: 'send_owner_dm',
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
