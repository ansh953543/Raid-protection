import {
  AuditLogEvent,
  Events,
  MessageFlags,
  type Client,
  type Guild,
} from 'discord.js';
import { env } from '../config/env.js';
import type { RaidDatabase } from '../db/database.js';
import { BotMonitorModule } from '../modules/botMonitorModule.js';
import { ExternalAppModule } from '../modules/externalAppModule.js';
import { MemberRaidModule } from '../modules/memberRaidModule.js';
import type { AuditLogService } from '../services/auditLogService.js';
import type { LockdownService } from '../services/lockdownService.js';
import { sendOwnerDmReport } from '../services/ownerNotifier.js';
import { formatUserIdentity, isAbusiveName, sanitizeDiscordText } from '../services/safetyChecks.js';
import type { SnapshotService } from '../services/snapshotService.js';
import { RaidProtectionCommandHandler } from '../commands/raidprotection.js';
import { registerCommandsForGuild } from '../commands/deploy.js';
import { logger } from '../utils/logger.js';

export function registerDiscordEventHandlers(params: {
  client: Client;
  db: RaidDatabase;
  snapshotService: SnapshotService;
  auditLogService: AuditLogService;
  lockdownService: LockdownService;
}): void {
  const { client, db, snapshotService, auditLogService, lockdownService } = params;

  const externalAppModule = new ExternalAppModule(db, { auditLogService });
  const botMonitorModule = new BotMonitorModule(db, auditLogService, lockdownService);
  const memberRaidModule = new MemberRaidModule(db, lockdownService);
  const commandHandler = new RaidProtectionCommandHandler(db, snapshotService, lockdownService);

  const isAllowedGuild = (guildId: string): boolean => {
    if (env.ALLOWED_GUILD_IDS.length === 0) {
      return true;
    }
    return env.ALLOWED_GUILD_IDS.includes(guildId);
  };

  client.once(Events.ClientReady, async (readyClient) => {
    logger.info(
      {
        botUser: formatUserIdentity(readyClient.user.id, readyClient.user.username),
        guilds: readyClient.guilds.cache.size,
      },
      'BRAF-RP Discord bot is ready',
    );

    for (const guild of readyClient.guilds.cache.values()) {
      if (!isAllowedGuild(guild.id)) {
        logger.warn({ guildId: guild.id, guildName: guild.name }, 'Leaving non-allowlisted guild');
        await guild.leave().catch(() => undefined);
        continue;
      }

      try {
        await registerCommandsForGuild(guild.id);
        await snapshotService.captureSnapshot(guild, 'LIVE');

        // Verify top-of-hierarchy role placement and warn owner by DM if not at top
        const botMember = await guild.members.fetchMe();
        const roles = await guild.roles.fetch();
        const highestOther = [...roles.values()]
          .filter((r) => r.id !== guild.id && r.id !== botMember.roles.highest.id)
          .sort((a, b) => b.position - a.position)[0];

        if (highestOther && botMember.roles.highest.position <= highestOther.position) {
          await sendOwnerDmReport(guild, {
            title: 'Configuration Warning: Role Hierarchy Position',
            severity: 'HIGH',
            description:
              `BRAF-RP's highest role (**${botMember.roles.highest.name}**, position ${botMember.roles.highest.position}) is currently below **${highestOther.name}** (position ${highestOther.position}).\n` +
              `Please move the BRAF-RP role to the top of Server Settings → Roles so automated enforcement can act without hierarchy restrictions.`,
          });
        }
      } catch (error) {
        logger.error(
          { guildId: guild.id, err: error instanceof Error ? error.message : String(error) },
          'Startup snapshot/hierarchy check failed for guild',
        );
      }
    }

    await lockdownService.resumeInterruptedWork(readyClient);
  });

  client.on(Events.GuildCreate, async (guild) => {
    if (!isAllowedGuild(guild.id)) {
      logger.warn({ guildId: guild.id }, 'Joined non-allowlisted guild; leaving');
      await guild.leave().catch(() => undefined);
      return;
    }
    await registerCommandsForGuild(guild.id).catch((error) => {
      logger.error(
        { guildId: guild.id, err: error instanceof Error ? error.message : String(error) },
        'Failed to register slash commands on GuildCreate',
      );
    });
    await snapshotService.captureSnapshot(guild, 'LIVE').catch(() => undefined);
  });

  // Real-time zero-REST raid detection via Gateway Audit Log stream (GuildModeration intent)
  const dispatchedAuditIds = new Set<string>();
  const claimAuditId = (guildId: string, auditLogId: string): boolean => {
    const key = `${guildId}:${auditLogId}`;
    if (dispatchedAuditIds.has(key)) {
      return false;
    }
    dispatchedAuditIds.add(key);
    if (dispatchedAuditIds.size > 5000) {
      const oldest = dispatchedAuditIds.values().next().value;
      if (oldest) {
        dispatchedAuditIds.delete(oldest);
      }
    }
    return true;
  };

  client.on(Events.GuildAuditLogEntryCreate, async (entry, guild) => {
    if (!isAllowedGuild(guild.id)) {
      return;
    }
    try {
      const actor = auditLogService.recordGatewayAuditEntry(guild, entry);
      if (!actor || actor.executorId === guild.client.user?.id) {
        return;
      }

      const targetId =
        entry.target && typeof entry.target === 'object' && 'id' in entry.target
          ? String(entry.target.id)
          : entry.targetId ?? guild.id;

      // Immediately record BotAdd adder in SQLite so adder bans never wait on REST /audit-logs
      if (entry.action === AuditLogEvent.BotAdd && targetId) {
        const botMember = guild.members.cache.get(targetId);
        const botUsername = botMember?.user?.username ?? targetId;
        const isTrusted = db.isTrustedEntity(guild.id, targetId, 'bot');
        const config = db.getGuildConfig(guild.id);
        const monitorUntil = new Date(
          Date.now() + config.unverifiedBotMonitorHours * 3600_000,
        ).toISOString();
        if (!isTrusted) {
          botMonitorModule.registerFastMonitoredBot({
            guildId: guild.id,
            botId: targetId,
            botUsername,
            adderId: actor.executorId,
            adderUsername: actor.executorUsername,
            isVerified: false,
            isTrusted: false,
            monitorHours: config.unverifiedBotMonitorHours,
          });
          db.upsertMonitoredBot({
            guildId: guild.id,
            botId: targetId,
            botUsername,
            adderId: actor.executorId,
            adderUsername: actor.executorUsername,
            isVerified: false,
            isTrusted: false,
            monitorUntil,
          });
        }
        return;
      }

      const actionMap: Partial<
        Record<
          AuditLogEvent,
          | 'channel_create'
          | 'channel_delete'
          | 'channel_update'
          | 'role_create'
          | 'role_delete'
          | 'role_update'
          | 'guild_update'
          | 'member_kick'
          | 'member_ban'
        >
      > = {
        [AuditLogEvent.ChannelCreate]: 'channel_create',
        [AuditLogEvent.ChannelDelete]: 'channel_delete',
        [AuditLogEvent.ChannelUpdate]: 'channel_update',
        [AuditLogEvent.ChannelOverwriteCreate]: 'channel_update',
        [AuditLogEvent.ChannelOverwriteUpdate]: 'channel_update',
        [AuditLogEvent.ChannelOverwriteDelete]: 'channel_update',
        [AuditLogEvent.RoleCreate]: 'role_create',
        [AuditLogEvent.RoleDelete]: 'role_delete',
        [AuditLogEvent.RoleUpdate]: 'role_update',
        [AuditLogEvent.GuildUpdate]: 'guild_update',
        [AuditLogEvent.MemberKick]: 'member_kick',
        [AuditLogEvent.MemberBanAdd]: 'member_ban',
      };

      const actionType = actionMap[entry.action];
      if (!actionType) {
        return;
      }

      if (!claimAuditId(guild.id, entry.id)) {
        return;
      }

      const nameChange = entry.changes?.find((c) => c.key === 'name');
      const changedName =
        nameChange && typeof nameChange.new === 'string'
          ? nameChange.new
          : guild.channels.cache.get(targetId)?.name ??
            snapshotService.getLastKnownChannel(guild.id, targetId)?.name ??
            guild.roles.cache.get(targetId)?.name ??
            snapshotService.getLastKnownRole(guild.id, targetId)?.name ??
            (actionType === 'guild_update' ? guild.name : targetId);

      const abusiveReason =
        (actionType === 'channel_create' ||
          actionType === 'channel_update' ||
          actionType === 'role_create' ||
          actionType === 'role_update' ||
          actionType === 'guild_update') &&
        isAbusiveName(changedName)
          ? `Abusive ${actionType.replace('_', ' ')} detected: "${sanitizeDiscordText(changedName, 60)}"`
          : null;

      // MICROSECOND ZERO-AWAIT FAST PATH: For bots, evaluate RAM cache and push PUT /bans
      // onto the TCP socket BEFORE any SQLite write, Pino log, or snapshot work runs!
      const fastBan = actor.executorIsBot
        ? botMonitorModule.tryInstantBanFromGateway({
            guild,
            actorId: actor.executorId,
            actorUsername: actor.executorUsername,
            actionType,
            abusiveReason,
          })
        : null;

      auditLogService.markEntryProcessed(guild.id, entry.id);
      db.recordActionEvent({
        guildId: guild.id,
        actorId: actor.executorId,
        actorUsername: actor.executorUsername,
        actorIsBot: actor.executorIsBot,
        actionType,
        targetId,
        targetName: changedName,
        auditLogId: entry.id,
      });

      if (fastBan) {
        await botMonitorModule.finalizeFastBanDispatch(
          guild,
          actor.executorId,
          actor.executorUsername,
          fastBan,
        );
      } else if (actor.executorIsBot) {
        await botMonitorModule.recordAndEvaluateBotOrAdderAction({
          guild,
          actorId: actor.executorId,
          actorUsername: actor.executorUsername,
          actorIsBot: true,
          actionType,
          targetId,
          targetName: changedName,
          auditLogId: entry.id,
          isDestructive: true,
          abusiveReason,
        });
      } else if (actionType === 'member_kick' || actionType === 'member_ban') {
        await memberRaidModule.evaluateHumanMassModerationAction({
          guild,
          actorId: actor.executorId,
          actorUsername: actor.executorUsername,
          actionType,
          targetId,
          targetName: changedName,
        });
      } else {
        await memberRaidModule.evaluateHumanDestructiveAction({
          guild,
          actorId: actor.executorId,
          actorUsername: actor.executorUsername,
          actionType,
          targetId,
          targetName: changedName,
          structuralDamageOccurred: true,
        });
      }
    } catch (error) {
      logger.error(
        {
          guildId: guild.id,
          auditLogId: entry.id,
          err: error instanceof Error ? error.message : String(error),
        },
        'GuildAuditLogEntryCreate fast-path handler error',
      );
    }
  });

  client.on(Events.InteractionCreate, async (interaction) => {
    if (!interaction.isChatInputCommand()) {
      return;
    }
    if (interaction.commandName !== 'raidprotection') {
      return;
    }
    try {
      await commandHandler.handle(interaction);
    } catch (error) {
      logger.error(
        { err: error instanceof Error ? error.message : String(error) },
        'Unhandled slash command error',
      );
      const replyText = 'An unexpected internal error occurred while running `/raidprotection`.';
      if (interaction.deferred || interaction.replied) {
        await interaction.editReply({ content: replyText }).catch(() => undefined);
      } else {
        await interaction
          .reply({ content: replyText, flags: MessageFlags.Ephemeral })
          .catch(() => undefined);
      }
    }
  });

  // Module 1: External App Raid detection
  client.on(Events.MessageCreate, async (message) => {
    if (message.guildId && !isAllowedGuild(message.guildId)) {
      return;
    }
    try {
      await externalAppModule.handleMessageCreate(message);
    } catch (error) {
      logger.error(
        { err: error instanceof Error ? error.message : String(error) },
        'ExternalAppModule error',
      );
    }
  });

  // Module 2: New server app / integration installed (including commands-only guild apps)
  client.on(Events.GuildIntegrationsUpdate, async (guild) => {
    if (!isAllowedGuild(guild.id)) {
      return;
    }
    try {
      await botMonitorModule.handleGuildIntegrationsUpdate(guild);
    } catch (error) {
      logger.error(
        { guildId: guild.id, err: error instanceof Error ? error.message : String(error) },
        'GuildIntegrationsUpdate handler error',
      );
    }
  });

  // Module 2 (Bot Join) & Module 3 (Kicked Raider Rejoin)
  client.on(Events.GuildMemberAdd, async (member) => {
    if (!isAllowedGuild(member.guild.id)) {
      return;
    }
    try {
      if (member.user.bot) {
        await botMonitorModule.handleBotJoin(member);
      } else {
        await memberRaidModule.handleHumanMemberRejoin(
          member.guild,
          member.id,
          member.user.username,
        );
      }
    } catch (error) {
      logger.error(
        {
          guildId: member.guild.id,
          userId: member.id,
          err: error instanceof Error ? error.message : String(error),
        },
        'GuildMemberAdd handler error',
      );
    } finally {
      snapshotService.scheduleLiveSnapshotRefresh(member.guild);
    }
  });

  client.on(Events.GuildMemberRemove, async (member) => {
    if (!isAllowedGuild(member.guild.id)) {
      return;
    }
    const guild = member.guild;
    try {
      const actor = await auditLogService.findActorForEvent({
        guild,
        action: AuditLogEvent.MemberKick,
        targetId: member.id,
        maxAgeMs: 25_000,
        retryAttempts: 4,
        retryDelayMs: 60,
        preferUnfiltered: true,
      });
      if (actor && actor.executorId !== guild.client.user?.id && claimAuditId(guild.id, actor.auditLogId)) {
        const targetUsername = member.user?.username ?? 'unknown';
        db.recordActionEvent({
          guildId: guild.id,
          actorId: actor.executorId,
          actorUsername: actor.executorUsername,
          actorIsBot: actor.executorIsBot,
          actionType: 'member_kick',
          targetId: member.id,
          targetName: targetUsername,
          auditLogId: actor.auditLogId,
        });
        if (actor.executorIsBot) {
          await botMonitorModule.recordAndEvaluateBotOrAdderAction({
            guild,
            actorId: actor.executorId,
            actorUsername: actor.executorUsername,
            actorIsBot: true,
            actionType: 'member_kick',
            targetId: member.id,
            targetName: targetUsername,
            auditLogId: actor.auditLogId,
            isDestructive: true,
          });
          return;
        }
        await memberRaidModule.evaluateHumanMassModerationAction({
          guild,
          actorId: actor.executorId,
          actorUsername: actor.executorUsername,
          actionType: 'member_kick',
          targetId: member.id,
          targetName: targetUsername,
        });
      }
    } catch (error) {
      logger.error(
        {
          guildId: guild.id,
          userId: member.id,
          err: error instanceof Error ? error.message : String(error),
        },
        'GuildMemberRemove kick-detection error',
      );
    } finally {
      snapshotService.scheduleLiveSnapshotRefresh(guild);
    }
  });

  client.on(Events.GuildBanAdd, async (ban) => {
    if (!isAllowedGuild(ban.guild.id)) {
      return;
    }
    const guild = ban.guild;
    try {
      const actor = await auditLogService.findActorForEvent({
        guild,
        action: AuditLogEvent.MemberBanAdd,
        targetId: ban.user.id,
        maxAgeMs: 25_000,
        retryAttempts: 4,
        retryDelayMs: 60,
        preferUnfiltered: true,
      });
      if (actor && actor.executorId !== guild.client.user?.id && claimAuditId(guild.id, actor.auditLogId)) {
        const targetUsername = ban.user.username ?? 'unknown';
        db.recordActionEvent({
          guildId: guild.id,
          actorId: actor.executorId,
          actorUsername: actor.executorUsername,
          actorIsBot: actor.executorIsBot,
          actionType: 'member_ban',
          targetId: ban.user.id,
          targetName: targetUsername,
          auditLogId: actor.auditLogId,
        });
        if (actor.executorIsBot) {
          await botMonitorModule.recordAndEvaluateBotOrAdderAction({
            guild,
            actorId: actor.executorId,
            actorUsername: actor.executorUsername,
            actorIsBot: true,
            actionType: 'member_ban',
            targetId: ban.user.id,
            targetName: targetUsername,
            auditLogId: actor.auditLogId,
            isDestructive: true,
          });
          return;
        }
        await memberRaidModule.evaluateHumanMassModerationAction({
          guild,
          actorId: actor.executorId,
          actorUsername: actor.executorUsername,
          actionType: 'member_ban',
          targetId: ban.user.id,
          targetName: targetUsername,
        });
      }
    } catch (error) {
      logger.error(
        {
          guildId: guild.id,
          userId: ban.user.id,
          err: error instanceof Error ? error.message : String(error),
        },
        'GuildBanAdd ban-detection error',
      );
    } finally {
      snapshotService.scheduleLiveSnapshotRefresh(guild);
    }
  });

  client.on(Events.GuildMemberUpdate, (_oldMember, newMember) => {
    if (isAllowedGuild(newMember.guild.id)) {
      snapshotService.scheduleLiveSnapshotRefresh(newMember.guild);
    }
  });

  // Channel Create
  client.on(Events.ChannelCreate, async (channel) => {
    if (!('guild' in channel) || !channel.guild || !isAllowedGuild(channel.guild.id)) {
      return;
    }
    const guild: Guild = channel.guild;

    const lockState = db.getLockdownState(guild.id);
    if (lockState && lockState.phase !== 'IDLE') {
      db.recordIncidentCreatedEntity({
        guildId: guild.id,
        incidentId: lockState.incidentId,
        entityType: 'channel',
        entityId: channel.id,
        entityName: channel.name,
      });
    } else {
      snapshotService.scheduleLiveSnapshotRefresh(guild);
    }

    const actor = await auditLogService.findActorForEvent({
      guild,
      action: AuditLogEvent.ChannelCreate,
      targetId: channel.id,
      retryAttempts: 4,
      retryDelayMs: 60,
      preferUnfiltered: true,
    });
    if (!actor || actor.executorId === guild.client.user?.id || !claimAuditId(guild.id, actor.auditLogId)) {
      return;
    }

    db.recordActionEvent({
      guildId: guild.id,
      actorId: actor.executorId,
      actorUsername: actor.executorUsername,
      actorIsBot: actor.executorIsBot,
      actionType: 'channel_create',
      targetId: channel.id,
      targetName: channel.name,
      auditLogId: actor.auditLogId,
    });

    const abusiveReason = isAbusiveName(channel.name)
      ? `Abusive channel created: "${sanitizeDiscordText(channel.name, 60)}"`
      : null;

    if (actor.executorIsBot) {
      await botMonitorModule.recordAndEvaluateBotOrAdderAction({
        guild,
        actorId: actor.executorId,
        actorUsername: actor.executorUsername,
        actorIsBot: true,
        actionType: 'channel_create',
        targetId: channel.id,
        targetName: channel.name,
        auditLogId: actor.auditLogId,
        isDestructive: true,
        abusiveReason,
      });
    } else {
      await botMonitorModule.recordAndEvaluateBotOrAdderAction({
        guild,
        actorId: actor.executorId,
        actorUsername: actor.executorUsername,
        actorIsBot: false,
        actionType: 'channel_create',
        targetId: channel.id,
        targetName: channel.name,
        auditLogId: actor.auditLogId,
        isDestructive: Boolean(abusiveReason),
        abusiveReason,
      });
      await memberRaidModule.evaluateHumanDestructiveAction({
        guild,
        actorId: actor.executorId,
        actorUsername: actor.executorUsername,
        actionType: 'channel_create',
        targetId: channel.id,
        targetName: channel.name,
        structuralDamageOccurred: true,
      });
    }
  });

  // Channel Delete
  client.on(Events.ChannelDelete, async (channel) => {
    if (!('guild' in channel) || !channel.guild || !isAllowedGuild(channel.guild.id)) {
      return;
    }
    const guild = channel.guild;
    const preState =
      snapshotService.getLastKnownChannel(guild.id, channel.id) ??
      snapshotService.serializeChannel(channel);
    const tombstoneId = snapshotService.recordTombstone({
      guildId: guild.id,
      entityType: 'channel',
      eventType: 'delete',
      entityId: channel.id,
      entityName: preState.name,
      state: preState,
    });
    snapshotService.scheduleLiveSnapshotRefresh(guild);

    const actor = await auditLogService.findActorForEvent({
      guild,
      action: AuditLogEvent.ChannelDelete,
      targetId: channel.id,
      retryAttempts: 4,
      retryDelayMs: 60,
      preferUnfiltered: true,
    });
    if (!actor) {
      return;
    }
    db.updateTombstoneActor(tombstoneId, actor.executorId, actor.executorUsername);
    if (actor.executorId === guild.client.user?.id || !claimAuditId(guild.id, actor.auditLogId)) {
      return;
    }

    db.recordActionEvent({
      guildId: guild.id,
      actorId: actor.executorId,
      actorUsername: actor.executorUsername,
      actorIsBot: actor.executorIsBot,
      actionType: 'channel_delete',
      targetId: channel.id,
      targetName: channel.name,
      auditLogId: actor.auditLogId,
    });

    if (actor.executorIsBot) {
      await botMonitorModule.recordAndEvaluateBotOrAdderAction({
        guild,
        actorId: actor.executorId,
        actorUsername: actor.executorUsername,
        actorIsBot: true,
        actionType: 'channel_delete',
        targetId: channel.id,
        targetName: channel.name,
        auditLogId: actor.auditLogId,
        isDestructive: true,
      });
    } else {
      await memberRaidModule.evaluateHumanDestructiveAction({
        guild,
        actorId: actor.executorId,
        actorUsername: actor.executorUsername,
        actionType: 'channel_delete',
        targetId: channel.id,
        targetName: channel.name,
        structuralDamageOccurred: true,
      });
      await botMonitorModule.recordAndEvaluateBotOrAdderAction({
        guild,
        actorId: actor.executorId,
        actorUsername: actor.executorUsername,
        actorIsBot: false,
        actionType: 'channel_delete',
        targetId: channel.id,
        targetName: channel.name,
        auditLogId: actor.auditLogId,
        isDestructive: true,
      });
    }
  });

  // Channel Update
  client.on(Events.ChannelUpdate, async (oldChannel, newChannel) => {
    if (!('guild' in newChannel) || !newChannel.guild || !isAllowedGuild(newChannel.guild.id)) {
      return;
    }
    const guild = newChannel.guild;
    const preState =
      'guild' in oldChannel && oldChannel.guild
        ? snapshotService.serializeChannel(oldChannel)
        : snapshotService.getLastKnownChannel(guild.id, newChannel.id);
    const tombstoneId = preState
      ? snapshotService.recordTombstone({
          guildId: guild.id,
          entityType: 'channel',
          eventType: 'update',
          entityId: newChannel.id,
          entityName: preState.name,
          state: preState,
        })
      : null;
    snapshotService.scheduleLiveSnapshotRefresh(guild);

    const newState = snapshotService.serializeChannel(newChannel);
    const overwritesChanged =
      preState !== null &&
      JSON.stringify(
        [...preState.overwrites].sort((a, b) => a.targetId.localeCompare(b.targetId)),
      ) !==
        JSON.stringify(
          [...newState.overwrites].sort((a, b) => a.targetId.localeCompare(b.targetId)),
        );
    const meaningfulChange =
      preState !== null &&
      (preState.name !== newState.name ||
        preState.topic !== newState.topic ||
        preState.parentId !== newState.parentId ||
        preState.nsfw !== newState.nsfw ||
        preState.rateLimitPerUser !== newState.rateLimitPerUser ||
        preState.bitrate !== newState.bitrate ||
        preState.userLimit !== newState.userLimit ||
        overwritesChanged);

    const abusiveReason = isAbusiveName(newChannel.name)
      ? `Abusive channel rename: "${sanitizeDiscordText(newChannel.name, 60)}"`
      : null;

    if (!meaningfulChange && !abusiveReason) {
      return;
    }

    const actor = overwritesChanged
      ? await auditLogService.findActorForAnyEvent({
          guild,
          actions: [
            AuditLogEvent.ChannelOverwriteUpdate,
            AuditLogEvent.ChannelOverwriteCreate,
            AuditLogEvent.ChannelOverwriteDelete,
            AuditLogEvent.ChannelUpdate,
          ],
          targetId: newChannel.id,
          maxAgeMs: 25_000,
          retryAttempts: 4,
          retryDelayMs: 60,
        })
      : await auditLogService.findActorForEvent({
          guild,
          action: AuditLogEvent.ChannelUpdate,
          targetId: newChannel.id,
          maxAgeMs: 25_000,
          retryAttempts: 4,
          retryDelayMs: 60,
          preferUnfiltered: true,
        });
    if (!actor) {
      return;
    }
    if (tombstoneId !== null) {
      db.updateTombstoneActor(tombstoneId, actor.executorId, actor.executorUsername);
    }

    if (actor.executorId === guild.client.user?.id || !claimAuditId(guild.id, actor.auditLogId)) {
      return;
    }

    db.recordActionEvent({
      guildId: guild.id,
      actorId: actor.executorId,
      actorUsername: actor.executorUsername,
      actorIsBot: actor.executorIsBot,
      actionType: 'channel_update',
      targetId: newChannel.id,
      targetName: newChannel.name,
      auditLogId: actor.auditLogId,
    });

    if (actor.executorIsBot) {
      await botMonitorModule.recordAndEvaluateBotOrAdderAction({
        guild,
        actorId: actor.executorId,
        actorUsername: actor.executorUsername,
        actorIsBot: true,
        actionType: 'channel_update',
        targetId: newChannel.id,
        targetName: newChannel.name,
        auditLogId: actor.auditLogId,
        isDestructive: Boolean(abusiveReason || overwritesChanged || preState?.name !== newState.name),
        abusiveReason,
      });
    } else {
      await botMonitorModule.recordAndEvaluateBotOrAdderAction({
        guild,
        actorId: actor.executorId,
        actorUsername: actor.executorUsername,
        actorIsBot: false,
        actionType: 'channel_update',
        targetId: newChannel.id,
        targetName: newChannel.name,
        auditLogId: actor.auditLogId,
        isDestructive: Boolean(abusiveReason),
        abusiveReason,
      });
      await memberRaidModule.evaluateHumanDestructiveAction({
        guild,
        actorId: actor.executorId,
        actorUsername: actor.executorUsername,
        actionType: 'channel_update',
        targetId: newChannel.id,
        targetName: newChannel.name,
        structuralDamageOccurred: true,
      });
    }
  });

  // Role Create
  client.on(Events.GuildRoleCreate, async (role) => {
    if (!isAllowedGuild(role.guild.id)) {
      return;
    }
    const guild = role.guild;
    const lockState = db.getLockdownState(guild.id);
    if (lockState && lockState.phase !== 'IDLE') {
      db.recordIncidentCreatedEntity({
        guildId: guild.id,
        incidentId: lockState.incidentId,
        entityType: 'role',
        entityId: role.id,
        entityName: role.name,
      });
    } else {
      snapshotService.scheduleLiveSnapshotRefresh(guild);
    }

    const actor = await auditLogService.findActorForEvent({
      guild,
      action: AuditLogEvent.RoleCreate,
      targetId: role.id,
      retryAttempts: 4,
      retryDelayMs: 60,
      preferUnfiltered: true,
    });
    if (!actor || actor.executorId === guild.client.user?.id || !claimAuditId(guild.id, actor.auditLogId)) {
      return;
    }

    db.recordActionEvent({
      guildId: guild.id,
      actorId: actor.executorId,
      actorUsername: actor.executorUsername,
      actorIsBot: actor.executorIsBot,
      actionType: 'role_create',
      targetId: role.id,
      targetName: role.name,
      auditLogId: actor.auditLogId,
    });

    const abusiveReason = isAbusiveName(role.name)
      ? `Abusive role created: "${sanitizeDiscordText(role.name, 60)}"`
      : null;

    if (actor.executorIsBot) {
      await botMonitorModule.recordAndEvaluateBotOrAdderAction({
        guild,
        actorId: actor.executorId,
        actorUsername: actor.executorUsername,
        actorIsBot: true,
        actionType: 'role_create',
        targetId: role.id,
        targetName: role.name,
        auditLogId: actor.auditLogId,
        isDestructive: true,
        abusiveReason,
      });
    } else {
      await botMonitorModule.recordAndEvaluateBotOrAdderAction({
        guild,
        actorId: actor.executorId,
        actorUsername: actor.executorUsername,
        actorIsBot: false,
        actionType: 'role_create',
        targetId: role.id,
        targetName: role.name,
        auditLogId: actor.auditLogId,
        isDestructive: Boolean(abusiveReason),
        abusiveReason,
      });
      await memberRaidModule.evaluateHumanDestructiveAction({
        guild,
        actorId: actor.executorId,
        actorUsername: actor.executorUsername,
        actionType: 'role_create',
        targetId: role.id,
        targetName: role.name,
        structuralDamageOccurred: true,
      });
    }
  });

  // Role Delete
  client.on(Events.GuildRoleDelete, async (role) => {
    if (!isAllowedGuild(role.guild.id)) {
      return;
    }
    const guild = role.guild;
    const preState =
      snapshotService.getLastKnownRole(guild.id, role.id) ??
      snapshotService.serializeRole(role);
    const tombstoneId = snapshotService.recordTombstone({
      guildId: guild.id,
      entityType: 'role',
      eventType: 'delete',
      entityId: role.id,
      entityName: preState.name,
      state: preState,
    });
    snapshotService.scheduleLiveSnapshotRefresh(guild);

    const actor = await auditLogService.findActorForEvent({
      guild,
      action: AuditLogEvent.RoleDelete,
      targetId: role.id,
      retryAttempts: 4,
      retryDelayMs: 60,
      preferUnfiltered: true,
    });
    if (!actor) {
      return;
    }
    db.updateTombstoneActor(tombstoneId, actor.executorId, actor.executorUsername);
    if (actor.executorId === guild.client.user?.id || !claimAuditId(guild.id, actor.auditLogId)) {
      return;
    }

    db.recordActionEvent({
      guildId: guild.id,
      actorId: actor.executorId,
      actorUsername: actor.executorUsername,
      actorIsBot: actor.executorIsBot,
      actionType: 'role_delete',
      targetId: role.id,
      targetName: role.name,
      auditLogId: actor.auditLogId,
    });

    if (actor.executorIsBot) {
      await botMonitorModule.recordAndEvaluateBotOrAdderAction({
        guild,
        actorId: actor.executorId,
        actorUsername: actor.executorUsername,
        actorIsBot: true,
        actionType: 'role_delete',
        targetId: role.id,
        targetName: role.name,
        auditLogId: actor.auditLogId,
        isDestructive: true,
      });
    } else {
      await memberRaidModule.evaluateHumanDestructiveAction({
        guild,
        actorId: actor.executorId,
        actorUsername: actor.executorUsername,
        actionType: 'role_delete',
        targetId: role.id,
        targetName: role.name,
        structuralDamageOccurred: true,
      });
      await botMonitorModule.recordAndEvaluateBotOrAdderAction({
        guild,
        actorId: actor.executorId,
        actorUsername: actor.executorUsername,
        actorIsBot: false,
        actionType: 'role_delete',
        targetId: role.id,
        targetName: role.name,
        auditLogId: actor.auditLogId,
        isDestructive: true,
      });
    }
  });

  // Role Update
  client.on(Events.GuildRoleUpdate, async (oldRole, newRole) => {
    if (!isAllowedGuild(newRole.guild.id)) {
      return;
    }
    const guild = newRole.guild;
    const preState = snapshotService.serializeRole(oldRole);
    const tombstoneId = snapshotService.recordTombstone({
      guildId: guild.id,
      entityType: 'role',
      eventType: 'update',
      entityId: newRole.id,
      entityName: preState.name,
      state: preState,
    });
    snapshotService.scheduleLiveSnapshotRefresh(guild);

    const mutationReason = BotMonitorModule.isDangerousRoleMutation(oldRole, newRole);
    const permissionsChanged = oldRole.permissions.bitfield !== newRole.permissions.bitfield;
    const nameChanged = oldRole.name !== newRole.name;
    const settingsChanged =
      oldRole.hoist !== newRole.hoist ||
      oldRole.mentionable !== newRole.mentionable ||
      oldRole.color !== newRole.color;
    if (!mutationReason && !permissionsChanged && !nameChanged && !settingsChanged) {
      return;
    }

    const actor = await auditLogService.findActorForEvent({
      guild,
      action: AuditLogEvent.RoleUpdate,
      targetId: newRole.id,
      retryAttempts: 4,
      retryDelayMs: 60,
      preferUnfiltered: true,
    });
    if (!actor || actor.executorId === guild.client.user?.id) {
      return;
    }
    db.updateTombstoneActor(tombstoneId, actor.executorId, actor.executorUsername);
    if (!claimAuditId(guild.id, actor.auditLogId)) {
      return;
    }

    db.recordActionEvent({
      guildId: guild.id,
      actorId: actor.executorId,
      actorUsername: actor.executorUsername,
      actorIsBot: actor.executorIsBot,
      actionType: 'role_update',
      targetId: newRole.id,
      targetName: newRole.name,
      auditLogId: actor.auditLogId,
    });

    const botImmediateReason = BotMonitorModule.isEscalatedDangerousRoleMutation(oldRole, newRole);

    if (actor.executorIsBot) {
      await botMonitorModule.recordAndEvaluateBotOrAdderAction({
        guild,
        actorId: actor.executorId,
        actorUsername: actor.executorUsername,
        actorIsBot: true,
        actionType: 'role_update',
        targetId: newRole.id,
        targetName: newRole.name,
        auditLogId: actor.auditLogId,
        isDestructive: Boolean(mutationReason || nameChanged),
        abusiveReason: botImmediateReason,
      });
    } else {
      await memberRaidModule.evaluateHumanDestructiveAction({
        guild,
        actorId: actor.executorId,
        actorUsername: actor.executorUsername,
        actionType: 'role_update',
        targetId: newRole.id,
        targetName: newRole.name,
        structuralDamageOccurred: Boolean(
          mutationReason || nameChanged || oldRole.permissions.bitfield !== newRole.permissions.bitfield,
        ),
      });
      await botMonitorModule.recordAndEvaluateBotOrAdderAction({
        guild,
        actorId: actor.executorId,
        actorUsername: actor.executorUsername,
        actorIsBot: false,
        actionType: 'role_update',
        targetId: newRole.id,
        targetName: newRole.name,
        auditLogId: actor.auditLogId,
        isDestructive: true,
      });
    }
  });

  // Guild Update (server name, icon, verification settings)
  client.on(Events.GuildUpdate, async (oldGuild, newGuild) => {
    if (!isAllowedGuild(newGuild.id)) {
      return;
    }
    const preSettings = snapshotService.serializeGuildSettings(oldGuild);
    const tombstoneId = snapshotService.recordTombstone({
      guildId: newGuild.id,
      entityType: 'guild',
      eventType: 'update',
      entityId: newGuild.id,
      entityName: preSettings.guildName,
      state: preSettings,
    });
    snapshotService.scheduleLiveSnapshotRefresh(newGuild);

    const changedSettings =
      oldGuild.name !== newGuild.name ||
      oldGuild.icon !== newGuild.icon ||
      oldGuild.banner !== newGuild.banner ||
      oldGuild.description !== newGuild.description ||
      oldGuild.verificationLevel !== newGuild.verificationLevel ||
      oldGuild.explicitContentFilter !== newGuild.explicitContentFilter ||
      oldGuild.afkChannelId !== newGuild.afkChannelId ||
      oldGuild.afkTimeout !== newGuild.afkTimeout ||
      oldGuild.systemChannelId !== newGuild.systemChannelId ||
      oldGuild.rulesChannelId !== newGuild.rulesChannelId ||
      oldGuild.publicUpdatesChannelId !== newGuild.publicUpdatesChannelId ||
      oldGuild.defaultMessageNotifications !== newGuild.defaultMessageNotifications ||
      oldGuild.preferredLocale !== newGuild.preferredLocale ||
      oldGuild.mfaLevel !== newGuild.mfaLevel ||
      oldGuild.nsfwLevel !== newGuild.nsfwLevel;

    if (!changedSettings) {
      return;
    }

    const actor = await auditLogService.findActorForEvent({
      guild: newGuild,
      action: AuditLogEvent.GuildUpdate,
      targetId: newGuild.id,
      retryAttempts: 4,
      retryDelayMs: 60,
      preferUnfiltered: true,
    });
    if (!actor || actor.executorId === newGuild.client.user?.id) {
      return;
    }
    db.updateTombstoneActor(tombstoneId, actor.executorId, actor.executorUsername);
    if (!claimAuditId(newGuild.id, actor.auditLogId)) {
      return;
    }

    db.recordActionEvent({
      guildId: newGuild.id,
      actorId: actor.executorId,
      actorUsername: actor.executorUsername,
      actorIsBot: actor.executorIsBot,
      actionType: 'guild_update',
      targetId: newGuild.id,
      targetName: newGuild.name,
      auditLogId: actor.auditLogId,
    });

    const abusiveReason = isAbusiveName(newGuild.name)
      ? `Abusive server rename: "${sanitizeDiscordText(newGuild.name, 60)}"`
      : null;

    if (actor.executorIsBot) {
      await botMonitorModule.recordAndEvaluateBotOrAdderAction({
        guild: newGuild,
        actorId: actor.executorId,
        actorUsername: actor.executorUsername,
        actorIsBot: true,
        actionType: 'guild_update',
        targetId: newGuild.id,
        targetName: newGuild.name,
        auditLogId: actor.auditLogId,
        isDestructive: true,
        abusiveReason,
      });
    } else {
      await memberRaidModule.evaluateHumanDestructiveAction({
        guild: newGuild,
        actorId: actor.executorId,
        actorUsername: actor.executorUsername,
        actionType: 'guild_update',
        targetId: newGuild.id,
        targetName: newGuild.name,
        structuralDamageOccurred: true,
      });
      await botMonitorModule.recordAndEvaluateBotOrAdderAction({
        guild: newGuild,
        actorId: actor.executorId,
        actorUsername: actor.executorUsername,
        actorIsBot: false,
        actionType: 'guild_update',
        targetId: newGuild.id,
        targetName: newGuild.name,
        auditLogId: actor.auditLogId,
        isDestructive: true,
      });
    }
  });
}
