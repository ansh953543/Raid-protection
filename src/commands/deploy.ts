import { REST, Routes } from 'discord.js';
import { env, hasDiscordCredentials } from '../config/env.js';
import { logger } from '../utils/logger.js';
import { buildRaidProtectionCommand } from './raidprotection.js';

export async function registerCommandsForGuild(guildId: string): Promise<void> {
  if (!hasDiscordCredentials(env)) {
    throw new Error('DISCORD_TOKEN and DISCORD_CLIENT_ID must be set before deploying commands.');
  }
  const commandBody = [buildRaidProtectionCommand().toJSON()];
  const rest = new REST({ version: '10' }).setToken(env.DISCORD_TOKEN);
  await rest.put(Routes.applicationGuildCommands(env.DISCORD_CLIENT_ID, guildId), {
    body: commandBody,
  });
  logger.info({ guildId }, 'Guild slash commands registered successfully.');
}

export async function deployCommands(): Promise<void> {
  if (!hasDiscordCredentials(env)) {
    throw new Error('DISCORD_TOKEN and DISCORD_CLIENT_ID must be set before deploying commands.');
  }

  if (env.TEST_GUILD_ID.length > 0 && !env.REGISTER_GLOBAL_COMMANDS) {
    logger.info({ guildId: env.TEST_GUILD_ID }, 'Registering slash commands to TEST_GUILD_ID');
    await registerCommandsForGuild(env.TEST_GUILD_ID);
    return;
  }

  const commandBody = [buildRaidProtectionCommand().toJSON()];
  const rest = new REST({ version: '10' }).setToken(env.DISCORD_TOKEN);

  if (env.REGISTER_GLOBAL_COMMANDS) {
    logger.warn('REGISTER_GLOBAL_COMMANDS=true: registering global slash commands');
    await rest.put(Routes.applicationCommands(env.DISCORD_CLIENT_ID), {
      body: commandBody,
    });
    logger.info('Global slash commands registered successfully.');
    return;
  }

  throw new Error(
    'Set TEST_GUILD_ID in .env to deploy slash commands to your test server (recommended), or explicitly set REGISTER_GLOBAL_COMMANDS=true.',
  );
}

const isDirectRun =
  typeof process.argv[1] === 'string' && process.argv[1].endsWith('deploy.ts');

if (isDirectRun) {
  deployCommands().catch((err) => {
    logger.error({ err: err instanceof Error ? err.message : String(err) }, 'Command deploy failed');
    process.exitCode = 1;
  });
}
