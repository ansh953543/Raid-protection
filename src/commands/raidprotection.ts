import {
  EmbedBuilder,
  MessageFlags,
  SlashCommandBuilder,
  type ChatInputCommandInteraction,
  type Guild,
} from 'discord.js';
import { env } from '../config/env.js';
import type { RaidDatabase } from '../db/database.js';
import type { LockdownService } from '../services/lockdownService.js';
import { formatUserIdentity, isGuildOwner, sanitizeDiscordText } from '../services/safetyChecks.js';
import type { SnapshotService } from '../services/snapshotService.js';
import { restoreSavedMemberRoles } from '../services/timeoutService.js';
import type { TrustedEntityType } from '../types/raid.js';

export function buildRaidProtectionCommand(): SlashCommandBuilder {
  const builder = new SlashCommandBuilder()
    .setName('raidprotection')
    .setDescription('BRAF-RP server raid protection, snapshots, lockdown, and exact recovery')
    .setDMPermission(false);

  builder.addSubcommand((sub) =>
    sub.setName('status').setDescription('Show BRAF-RP protection status, lockdown state, and role position check'),
  );

  builder.addSubcommand((sub) =>
    sub
      .setName('config')
      .setDescription('Owner-only: view or update raid protection thresholds')
      .addIntegerOption((o) =>
        o.setName('member_threshold').setDescription('Member destructive actions threshold (default 2)').setMinValue(1).setMaxValue(50),
      )
      .addIntegerOption((o) =>
        o.setName('member_window_sec').setDescription('Member threshold window in seconds (default 60)').setMinValue(5).setMaxValue(3600),
      )
      .addIntegerOption((o) =>
        o.setName('member_mod_threshold').setDescription('Member mass kick/ban threshold (default 2)').setMinValue(1).setMaxValue(50),
      )
      .addIntegerOption((o) =>
        o.setName('member_mod_window_sec').setDescription('Member mass kick/ban window in seconds (default 60)').setMinValue(5).setMaxValue(3600),
      )
      .addIntegerOption((o) =>
        o.setName('bot_threshold').setDescription('Bot destructive actions threshold (default 2)').setMinValue(1).setMaxValue(50),
      )
      .addIntegerOption((o) =>
        o.setName('bot_window_sec').setDescription('Bot threshold window in seconds (default 60)').setMinValue(5).setMaxValue(3600),
      )
      .addIntegerOption((o) =>
        o.setName('ext_burst_threshold').setDescription('External app burst messages threshold (default 4)').setMinValue(2).setMaxValue(50),
      )
      .addIntegerOption((o) =>
        o.setName('ext_burst_window_sec').setDescription('External app burst window in seconds (default 15)').setMinValue(3).setMaxValue(300),
      )
      .addIntegerOption((o) =>
        o.setName('ext_repeat_threshold').setDescription('External app repeated identical message threshold (default 3)').setMinValue(2).setMaxValue(20),
      )
      .addIntegerOption((o) =>
        o.setName('installer_timeout_min').setDescription('Timeout duration in minutes for external app installer (default 60)').setMinValue(1).setMaxValue(40320),
      )
      .addBooleanOption((o) =>
        o.setName('auto_lockdown').setDescription('Automatically trigger lockdown on member raid structural damage'),
      ),
  );

  builder.addSubcommandGroup((group) =>
    group
      .setName('trust')
      .setDescription('Owner-only: manage trusted users and trusted bots')
      .addSubcommand((sub) =>
        sub
          .setName('add')
          .setDescription('Add a user or bot ID to the trusted list')
          .addStringOption((o) =>
            o
              .setName('type')
              .setDescription('Entity type')
              .setRequired(true)
              .addChoices({ name: 'User', value: 'user' }, { name: 'Bot', value: 'bot' }),
          )
          .addUserOption((o) =>
            o.setName('target').setDescription('Target user or bot').setRequired(true),
          )
          .addStringOption((o) =>
            o.setName('label').setDescription('Optional note or label (e.g. Dyno, Wick)').setMaxLength(80),
          ),
      )
      .addSubcommand((sub) =>
        sub
          .setName('remove')
          .setDescription('Remove a user or bot from the trusted list')
          .addStringOption((o) =>
            o
              .setName('type')
              .setDescription('Entity type')
              .setRequired(true)
              .addChoices({ name: 'User', value: 'user' }, { name: 'Bot', value: 'bot' }),
          )
          .addUserOption((o) =>
            o.setName('target').setDescription('Target user or bot').setRequired(true),
          ),
      )
      .addSubcommand((sub) =>
        sub.setName('list').setDescription('List all trusted users and trusted bots'),
      ),
  );

  builder.addSubcommand((sub) =>
    sub
      .setName('snapshot')
      .setDescription('Owner-only: capture or inspect server structure snapshots')
      .addStringOption((o) =>
        o
          .setName('action')
          .setDescription('Capture a manual snapshot or inspect latest snapshots')
          .setRequired(true)
          .addChoices({ name: 'Capture Manual Snapshot', value: 'capture' }, { name: 'Inspect Latest', value: 'inspect' }),
      ),
  );

  builder.addSubcommand((sub) =>
    sub
      .setName('external-apps')
      .setDescription('Owner-only: check and list channels that currently allow Use External Apps'),
  );

  builder.addSubcommand((sub) =>
    sub
      .setName('lockdown')
      .setDescription('Owner-only: activate emergency server lockdown immediately')
      .addStringOption((o) =>
        o.setName('reason').setDescription('Reason for lockdown').setMaxLength(200),
      ),
  );

  builder.addSubcommand((sub) =>
    sub
      .setName('unlock')
      .setDescription('Owner-only: end lockdown, delete incident artifacts, and restore exact permissions & roles'),
  );

  builder.addSubcommand((sub) =>
    sub
      .setName('report')
      .setDescription('Owner-only: view recent raid protection incidents or a specific incident report')
      .addStringOption((o) =>
        o.setName('incident_id').setDescription('Optional incident ID (e.g. EXT-1A2B3C4D)').setMaxLength(32),
      ),
  );

  builder.addSubcommand((sub) =>
    sub
      .setName('restore-member-roles')
      .setDescription('Owner-only: restore roles saved before an admin timeout fallback')
      .addUserOption((o) =>
        o.setName('user').setDescription('Member whose recorded roles should be restored').setRequired(true),
      ),
  );

  builder.addSubcommand((sub) =>
    sub
      .setName('restore-snapshot')
      .setDescription('Owner-only: restore deleted channels, roles, settings & member roles from a saved snapshot')
      .addIntegerOption((o) =>
        o
          .setName('snapshot_id')
          .setDescription('Snapshot ID from /raidprotection snapshot inspect (defaults to latest frozen snapshot)')
          .setMinValue(1),
      ),
  );

  return builder;
}

export class RaidProtectionCommandHandler {
  constructor(
    private readonly db: RaidDatabase,
    private readonly snapshotService: SnapshotService,
    private readonly lockdownService: LockdownService,
  ) {}

  public async handle(interaction: ChatInputCommandInteraction): Promise<void> {
    if (!interaction.guild || !interaction.inGuild()) {
      await interaction.reply({
        content: 'BRAF-RP commands can only be run inside a Discord server.',
        flags: MessageFlags.Ephemeral,
      });
      return;
    }

    const guild = interaction.guild;
    const group = interaction.options.getSubcommandGroup(false);
    const sub = interaction.options.getSubcommand(true);

    // Owner-only enforcement on all privileged operations (everything except read-only status)
    if (sub !== 'status' && !isGuildOwner(guild, interaction.user.id)) {
      await interaction.reply({
        content: `Access denied. Only the server owner (${guild.ownerId}) can execute \`/raidprotection ${group ? `${group} ` : ''}${sub}\`.`,
        flags: MessageFlags.Ephemeral,
      });
      return;
    }

    if (group === 'trust') {
      await this.handleTrust(interaction, guild, sub);
      return;
    }

    switch (sub) {
      case 'status':
        await this.handleStatus(interaction, guild);
        return;
      case 'config':
        await this.handleConfig(interaction, guild);
        return;
      case 'snapshot':
        await this.handleSnapshot(interaction, guild);
        return;
      case 'external-apps':
        await this.handleExternalApps(interaction, guild);
        return;
      case 'lockdown':
        await this.handleLockdown(interaction, guild);
        return;
      case 'unlock':
        await this.handleUnlock(interaction, guild);
        return;
      case 'report':
        await this.handleReport(interaction, guild);
        return;
      case 'restore-member-roles':
        await this.handleRestoreMemberRoles(interaction, guild);
        return;
      case 'restore-snapshot':
        await this.handleRestoreSnapshot(interaction, guild);
        return;
      default:
        await interaction.reply({
          content: 'Unknown subcommand.',
          flags: MessageFlags.Ephemeral,
        });
    }
  }

  private async handleStatus(
    interaction: ChatInputCommandInteraction,
    guild: Guild,
  ): Promise<void> {
    await interaction.deferReply({ flags: MessageFlags.Ephemeral });

    const lockdown = this.db.getLockdownState(guild.id);
    const liveSnapshot = this.db.getLatestSnapshot(guild.id, 'LIVE');
    const frozenSnapshot = this.db.getLatestSnapshot(guild.id, 'FROZEN_INCIDENT');
    const trusted = this.db.listTrustedEntities(guild.id);
    const recentIncidents = this.db.listIncidents(guild.id, 3);
    const botMember = await guild.members.fetchMe();
    const roles = await guild.roles.fetch();
    const highestGuildRole = [...roles.values()]
      .filter((r) => r.id !== guild.id)
      .sort((a, b) => b.position - a.position)[0];
    const isAtTop = !highestGuildRole || botMember.roles.highest.position >= highestGuildRole.position;

    const embed = new EmbedBuilder()
      .setTitle(`BRAF-RP Status — ${sanitizeDiscordText(guild.name, 80)}`)
      .setColor(lockdown && lockdown.phase !== 'IDLE' ? 0xdc2626 : isAtTop ? 0x16a34a : 0xf59e0b)
      .addFields(
        {
          name: 'Lockdown Phase',
          value: lockdown ? `${lockdown.phase} (Incident: ${lockdown.incidentId})` : 'IDLE',
          inline: true,
        },
        {
          name: 'Enforcement Mode',
          value: env.DRY_RUN ? 'DRY_RUN=true (detect & DM only)' : 'LIVE enforcement',
          inline: true,
        },
        {
          name: 'Bot Role Hierarchy',
          value: isAtTop
            ? `OK — ${botMember.roles.highest.name} (pos ${botMember.roles.highest.position}) is at top`
            : `WARNING — Top role is ${highestGuildRole?.name} (pos ${highestGuildRole?.position}); BRAF-RP is pos ${botMember.roles.highest.position}. Move BRAF-RP to the top!`,
          inline: false,
        },
        {
          name: 'Snapshots',
          value:
            `Live: ${liveSnapshot ? `${liveSnapshot.capturedAt} (${liveSnapshot.channels.length} ch, ${liveSnapshot.roles.length} roles, ${liveSnapshot.members.length} members)` : 'None yet'}\n` +
            `Frozen Incident: ${frozenSnapshot ? `${frozenSnapshot.capturedAt} (Incident ${frozenSnapshot.incidentId})` : 'None'}`,
          inline: false,
        },
        {
          name: 'Trusted List',
          value: `Users: ${trusted.filter((t) => t.entityType === 'user').length} | Bots: ${trusted.filter((t) => t.entityType === 'bot').length}`,
          inline: true,
        },
        {
          name: 'Recent Incidents',
          value:
            recentIncidents.length > 0
              ? recentIncidents.map((i) => `• \`${i.id}\` [${i.type}] ${sanitizeDiscordText(i.summary, 80)}`).join('\n')
              : 'No incidents recorded.',
          inline: false,
        },
      )
      .setTimestamp(new Date());

    await interaction.editReply({ embeds: [embed] });
  }

  private async handleConfig(
    interaction: ChatInputCommandInteraction,
    guild: Guild,
  ): Promise<void> {
    const patch: Record<string, number | boolean> = {};
    const memberThreshold = interaction.options.getInteger('member_threshold');
    const memberWindow = interaction.options.getInteger('member_window_sec');
    const memberModThreshold = interaction.options.getInteger('member_mod_threshold');
    const memberModWindow = interaction.options.getInteger('member_mod_window_sec');
    const botThreshold = interaction.options.getInteger('bot_threshold');
    const botWindow = interaction.options.getInteger('bot_window_sec');
    const extBurst = interaction.options.getInteger('ext_burst_threshold');
    const extWindow = interaction.options.getInteger('ext_burst_window_sec');
    const extRepeat = interaction.options.getInteger('ext_repeat_threshold');
    const installerTimeout = interaction.options.getInteger('installer_timeout_min');
    const autoLockdown = interaction.options.getBoolean('auto_lockdown');

    if (memberThreshold !== null) patch['memberActionThreshold'] = memberThreshold;
    if (memberWindow !== null) patch['memberActionWindowSec'] = memberWindow;
    if (memberModThreshold !== null) patch['memberModerationThreshold'] = memberModThreshold;
    if (memberModWindow !== null) patch['memberModerationWindowSec'] = memberModWindow;
    if (botThreshold !== null) patch['botDestructiveThreshold'] = botThreshold;
    if (botWindow !== null) patch['botDestructiveWindowSec'] = botWindow;
    if (extBurst !== null) patch['externalAppBurstThreshold'] = extBurst;
    if (extWindow !== null) patch['externalAppBurstWindowSec'] = extWindow;
    if (extRepeat !== null) patch['externalAppRepeatThreshold'] = extRepeat;
    if (installerTimeout !== null) patch['installerTimeoutMinutes'] = installerTimeout;
    if (autoLockdown !== null) patch['autoLockdownOnDamage'] = autoLockdown;

    const updated =
      Object.keys(patch).length > 0
        ? this.db.updateGuildConfig(guild.id, patch)
        : this.db.getGuildConfig(guild.id);

    const embed = new EmbedBuilder()
      .setTitle('BRAF-RP Configuration')
      .setColor(0x2563eb)
      .setDescription(
        Object.keys(patch).length > 0
          ? 'Updated configuration thresholds in SQLite.'
          : 'Current server thresholds (pass options to update):',
      )
      .addFields(
        {
          name: 'Member Raid Threshold',
          value: `${updated.memberActionThreshold} destructive action(s) in ${updated.memberActionWindowSec}s`,
          inline: true,
        },
        {
          name: 'Member Mass Kick/Ban Threshold',
          value: `${updated.memberModerationThreshold} kick/ban(s) in ${updated.memberModerationWindowSec}s`,
          inline: true,
        },
        {
          name: 'Bot Destructive Threshold (All Bots)',
          value: `${updated.botDestructiveThreshold} destructive action(s) in ${updated.botDestructiveWindowSec}s`,
          inline: true,
        },
        {
          name: 'External App Detection',
          value: `Burst: ${updated.externalAppBurstThreshold} in ${updated.externalAppBurstWindowSec}s | Repeat: ${updated.externalAppRepeatThreshold}x | Installer Timeout: ${updated.installerTimeoutMinutes}m`,
          inline: false,
        },
        {
          name: 'Auto-Lockdown on Member Damage',
          value: updated.autoLockdownOnDamage ? 'Enabled' : 'Disabled',
          inline: true,
        },
      );

    await interaction.reply({ embeds: [embed], flags: MessageFlags.Ephemeral });
  }

  private async handleTrust(
    interaction: ChatInputCommandInteraction,
    guild: Guild,
    sub: string,
  ): Promise<void> {
    if (sub === 'list') {
      const items = this.db.listTrustedEntities(guild.id);
      const users = items.filter((i) => i.entityType === 'user');
      const bots = items.filter((i) => i.entityType === 'bot');

      const embed = new EmbedBuilder()
        .setTitle('BRAF-RP Trusted Users & Bots')
        .setColor(0x2563eb)
        .setDescription(
          'Trusted users are exempt from member-raid enforcement. Trusted bots have reduced routine monitoring, but remain STRICTLY subject to destructive-action limits.',
        )
        .addFields(
          {
            name: `Trusted Users (${users.length})`,
            value:
              users.length > 0
                ? users.map((u) => `• ${sanitizeDiscordText(u.label, 40)} (${u.entityId})`).join('\n').slice(0, 1000)
                : 'None',
            inline: false,
          },
          {
            name: `Trusted Bots (${bots.length})`,
            value:
              bots.length > 0
                ? bots.map((b) => `• ${sanitizeDiscordText(b.label, 40)} (${b.entityId})`).join('\n').slice(0, 1000)
                : 'None',
            inline: false,
          },
        );
      await interaction.reply({ embeds: [embed], flags: MessageFlags.Ephemeral });
      return;
    }

    const type = interaction.options.getString('type', true) as TrustedEntityType;
    const target = interaction.options.getUser('target', true);

    if (sub === 'add') {
      if (type === 'bot' && !target.bot) {
        await interaction.reply({
          content: `Target ${formatUserIdentity(target.id, target.username)} is not a bot account. Use type \`user\` instead.`,
          flags: MessageFlags.Ephemeral,
        });
        return;
      }
      if (type === 'user' && target.bot) {
        await interaction.reply({
          content: `Target ${formatUserIdentity(target.id, target.username)} is a bot account. Use type \`bot\` instead.`,
          flags: MessageFlags.Ephemeral,
        });
        return;
      }

      const label = interaction.options.getString('label') ?? target.username;
      this.db.addTrustedEntity({
        guildId: guild.id,
        entityId: target.id,
        entityType: type,
        label,
        addedById: interaction.user.id,
        addedByUsername: interaction.user.username,
      });

      await interaction.reply({
        content:
          `Added **${type}** ${formatUserIdentity(target.id, target.username)} (label: \`${sanitizeDiscordText(label, 50)}\`) to the trusted list.` +
          (type === 'bot'
            ? '\nNote: Trusted bots still remain strictly subject to destructive-action limits.'
            : ''),
        flags: MessageFlags.Ephemeral,
      });
      return;
    }

    if (sub === 'remove') {
      const removed = this.db.removeTrustedEntity(guild.id, target.id, type);
      await interaction.reply({
        content: removed
          ? `Removed **${type}** ${formatUserIdentity(target.id, target.username)} from the trusted list.`
          : `No trusted **${type}** entry found for ${formatUserIdentity(target.id, target.username)}.`,
        flags: MessageFlags.Ephemeral,
      });
    }
  }

  private async handleSnapshot(
    interaction: ChatInputCommandInteraction,
    guild: Guild,
  ): Promise<void> {
    await interaction.deferReply({ flags: MessageFlags.Ephemeral });
    const action = interaction.options.getString('action', true);

    if (action === 'capture') {
      const snap = await this.snapshotService.captureSnapshot(guild, 'MANUAL');
      await interaction.editReply({
        content:
          `Captured manual snapshot **#${snap.id}** at \`${snap.capturedAt}\`.\n` +
          `Roles: ${snap.roles.length} | Channels: ${snap.channels.length} | Members: ${snap.members.length}`,
      });
      return;
    }

    const all = this.db.listSnapshots(guild.id, 10);
    if (all.length === 0) {
      await interaction.editReply({ content: 'No snapshots recorded for this server yet.' });
      return;
    }

    const lines = all.map(
      (s) =>
        `• **#${s.id}** [${s.kind}${s.incidentId ? ` | \`${s.incidentId}\`` : ''}] — ${s.channelsCount} ch, ${s.rolesCount} roles, ${s.membersCount} members — \`${sanitizeDiscordText(s.guildName, 40)}\` at \`${s.capturedAt}\``,
    );

    await interaction.editReply({
      content:
        `**Saved Snapshots (latest ${all.length})**\n${lines.join('\n')}\n\n` +
        `Use \`/raidprotection restore-snapshot snapshot_id:<ID>\` to recreate deleted channels/roles and restore settings & member roles.`,
    });
  }

  private async handleExternalApps(
    interaction: ChatInputCommandInteraction,
    guild: Guild,
  ): Promise<void> {
    await interaction.deferReply({ flags: MessageFlags.Ephemeral });
    const exposures = await this.snapshotService.scanExternalAppsAllowed(guild);

    if (exposures.length === 0) {
      await interaction.editReply({
        content: 'No text channels currently allow `Use External Apps` for `@everyone` or non-managed roles.',
      });
      return;
    }

    const lines = exposures.map((ex) => {
      const targets = ex.exposedTargets
        .map((t) => `${sanitizeDiscordText(t.targetName, 30)} (${t.source})`)
        .join(', ');
      return `• **#${sanitizeDiscordText(ex.channelName, 40)}** (${ex.channelId}) — ${targets}`.slice(0, 1000);
    });

    // Split across messages so every channel is listed.
    const pages: string[] = [''];
    for (const line of lines) {
      if (pages[pages.length - 1]!.length + line.length + 1 > 3900) pages.push('');
      pages[pages.length - 1] += `${line}\n`;
    }

    for (const [index, page] of pages.entries()) {
      const embed = new EmbedBuilder()
        .setTitle(`Channels Allowing External Apps (${exposures.length})`)
        .setColor(0xf59e0b)
        .setDescription(page)
        .setFooter({ text: 'Disable Use External Apps on @everyone and member roles to prevent external app raids.' });
      if (index === 0) {
        await interaction.editReply({ embeds: [embed] });
      } else {
        await interaction.followUp({ embeds: [embed], flags: MessageFlags.Ephemeral });
      }
    }
  }

  private async handleLockdown(
    interaction: ChatInputCommandInteraction,
    guild: Guild,
  ): Promise<void> {
    await interaction.deferReply({ flags: MessageFlags.Ephemeral });
    const reason = interaction.options.getString('reason') ?? 'Manual lockdown triggered by server owner';

    const result = await this.lockdownService.activateLockdown({
      guild,
      reason,
      triggeredBy: { id: interaction.user.id, username: interaction.user.username },
    });

    if (result.alreadyActive) {
      await interaction.editReply({
        content: `Lockdown is already active (Incident: \`${result.incidentId}\`).`,
      });
      return;
    }

    await interaction.editReply({
      content:
        `Lockdown **${result.incidentId}** activated.\n` +
        `• Channels locked: ${result.channelsLocked}\n` +
        `• Members & bots stripped: ${result.membersStripped}\n` +
        `• Unremovable roles skipped & reported: ${result.skippedUnremovableRolesCount}\n` +
        `• Failures: ${result.failures.length} (full report sent to your DMs).`,
    });
  }

  private async handleUnlock(
    interaction: ChatInputCommandInteraction,
    guild: Guild,
  ): Promise<void> {
    await interaction.deferReply({ flags: MessageFlags.Ephemeral });

    try {
      const result = await this.lockdownService.unlockServer(guild, interaction.user);
      await interaction.editReply({
        content:
          `Unlock & exact restore complete for incident **${result.incidentId}**.\n` +
          `• Incident artifacts deleted: ${result.artifactsDeleted}\n` +
          `• Deleted roles recreated: ${result.rolesRecreated} | Deleted channels recreated: ${result.channelsRecreated}\n` +
          `• Edited channels/roles reverted: ${result.entitiesReverted} (server settings reverted: ${result.guildSettingsReverted ? 'YES' : 'NO'})\n` +
          `• Channels restored & verified: ${result.channelsRestored}/${result.channelsVerified}\n` +
          `• Members/bots restored & verified: ${result.membersRestored}/${result.membersVerified}\n` +
          `• Skipped unassignable roles: ${result.skippedUnassignableNotes.length}\n` +
          `• Failures: ${result.failures.length} (detailed verification report sent to your DMs).`,
      });
    } catch (error) {
      await interaction.editReply({
        content: `Unlock could not run: ${error instanceof Error ? error.message : String(error)}`,
      });
    }
  }

  private async handleRestoreMemberRoles(
    interaction: ChatInputCommandInteraction,
    guild: Guild,
  ): Promise<void> {
    await interaction.deferReply({ flags: MessageFlags.Ephemeral });
    const targetUser = interaction.options.getUser('user', true);

    const result = await restoreSavedMemberRoles({
      db: this.db,
      guild,
      userId: targetUser.id,
      requestedBy: interaction.user,
      dryRun: env.DRY_RUN,
    });

    if (!result.found) {
      await interaction.editReply({
        content: `No saved member role snapshot was found for ${formatUserIdentity(targetUser.id, targetUser.username)}.`,
      });
      return;
    }

    await interaction.editReply({
      content:
        `${env.DRY_RUN ? '[DRY RUN] ' : ''}Member role restore from Snapshot **#${result.snapshotId}** (Incident \`${result.incidentId}\`) for ${formatUserIdentity(targetUser.id, targetUser.username)}.\n` +
        `• Roles restored: ${result.restoredRoleIds.length}\n` +
        `• Skipped/unassignable/missing: ${result.skippedRoles.length}\n` +
        `• Failures: ${result.failures.length} (details sent to your DMs).`,
    });
  }

  private async handleRestoreSnapshot(
    interaction: ChatInputCommandInteraction,
    guild: Guild,
  ): Promise<void> {
    await interaction.deferReply({ flags: MessageFlags.Ephemeral });
    const snapshotId = interaction.options.getInteger('snapshot_id');

    try {
      const result = await this.lockdownService.restoreFromSnapshot(
        guild,
        interaction.user,
        snapshotId,
      );
      await interaction.editReply({
        content:
          `Snapshot restore complete (Incident **${result.incidentId}**).\n` +
          `• Deleted roles recreated: ${result.rolesRecreated} | Deleted channels recreated: ${result.channelsRecreated}\n` +
          `• Edited channels/roles reverted: ${result.entitiesReverted} (server settings reverted: ${result.guildSettingsReverted ? 'YES' : 'NO'})\n` +
          `• Channels restored & verified: ${result.channelsRestored}/${result.channelsVerified}\n` +
          `• Members/bots restored & verified: ${result.membersRestored}/${result.membersVerified}\n` +
          `• Skipped unassignable roles: ${result.skippedUnassignableNotes.length}\n` +
          `• Failures: ${result.failures.length} (detailed verification report sent to your DMs).`,
      });
    } catch (error) {
      await interaction.editReply({
        content: `Snapshot restore could not run: ${error instanceof Error ? error.message : String(error)}`,
      });
    }
  }

  private async handleReport(
    interaction: ChatInputCommandInteraction,
    guild: Guild,
  ): Promise<void> {
    const incidentId = interaction.options.getString('incident_id');

    if (incidentId) {
      const incident = this.db.getIncidentById(guild.id, incidentId.trim());
      if (!incident) {
        await interaction.reply({
          content: `No incident found with ID \`${sanitizeDiscordText(incidentId, 32)}\`.`,
          flags: MessageFlags.Ephemeral,
        });
        return;
      }

      const embed = new EmbedBuilder()
        .setTitle(`Incident Report: ${incident.id} [${incident.type}]`)
        .setColor(incident.severity === 'CRITICAL' ? 0xdc2626 : incident.severity === 'HIGH' ? 0xf59e0b : 0x2563eb)
        .setDescription(sanitizeDiscordText(incident.summary, 3500))
        .addFields(
          {
            name: 'Timestamp',
            value: incident.createdAt,
            inline: true,
          },
          {
            name: 'Actions Taken',
            value: incident.actionsTaken.join('\n').slice(0, 1000) || 'None',
            inline: false,
          },
          {
            name: `Failures / Limits (${incident.failures.length})`,
            value:
              incident.failures.length > 0
                ? incident.failures
                    .slice(0, 10)
                    .map((f) => `• [${f.targetType}] ${f.targetName} (${f.targetId}) — ${f.action}: ${f.reason}`)
                    .join('\n')
                    .slice(0, 1000)
                : 'None',
            inline: false,
          },
        );

      await interaction.reply({ embeds: [embed], flags: MessageFlags.Ephemeral });
      return;
    }

    const recent = this.db.listIncidents(guild.id, 10);
    if (recent.length === 0) {
      await interaction.reply({
        content: 'No incidents have been recorded for this server yet.',
        flags: MessageFlags.Ephemeral,
      });
      return;
    }

    const lines = recent.map(
      (i) =>
        `• \`${i.id}\` [${i.type} | ${i.severity}] ${sanitizeDiscordText(i.summary, 90)} (${i.createdAt})`,
    );

    const embed = new EmbedBuilder()
      .setTitle(`Recent BRAF-RP Incidents (${recent.length})`)
      .setColor(0x2563eb)
      .setDescription(lines.join('\n').slice(0, 3900));

    await interaction.reply({ embeds: [embed], flags: MessageFlags.Ephemeral });
  }
}
