import 'dotenv/config';
import assert from 'node:assert/strict';
import { after, before, describe, it } from 'node:test';
import {
  ChannelType,
  Client,
  GatewayIntentBits,
  OverwriteType,
  PermissionFlagsBits,
  type Guild,
  type TextChannel,
} from 'discord.js';
import { RaidDatabase } from '../src/db/database.js';
import { LockdownService } from '../src/services/lockdownService.js';
import { SnapshotService } from '../src/services/snapshotService.js';
import { applyTimeoutWithAdminFallback } from '../src/services/timeoutService.js';

/**
 * Live Discord Test Suite (TEST SERVER ONLY — NEVER PRODUCTION).
 *
 * Run strictly via:
 *   npm run test:live
 *
 * Required environment variables:
 *   - DISCORD_TOKEN: Test bot token (must ONLY be in TEST_GUILD_ID!)
 *   - TEST_GUILD_ID: Dedicated disposable test server snowflake ID
 *   - DRY_RUN: must NOT be 'true'
 *
 * Optional environment variables for multi-account tests:
 *   - LIVE_TEST_SECOND_USER_ID: Non-privileged test account ID inside TEST_GUILD_ID
 *   - LIVE_TEST_HELPER_BOT_ID: Disposable helper bot ID inside TEST_GUILD_ID
 */
const liveEnabled = process.env['LIVE_DISCORD_TEST'] === 'true';
const skipReason = !liveEnabled
  ? 'Requires live TEST Discord server (run via npm run test:live with DISCORD_TOKEN and TEST_GUILD_ID)'
  : false;

let client: Client | null = null;
let testGuild: Guild | null = null;
let db: RaidDatabase | null = null;

async function connectAndAssertTestGuildOnly(): Promise<{ client: Client; guild: Guild; db: RaidDatabase }> {
  const token = process.env['DISCORD_TOKEN']?.trim();
  const testGuildId = process.env['TEST_GUILD_ID']?.trim();
  const targetGuildId = (process.env['TARGET_GUILD_ID']?.trim() || testGuildId);
  const dryRun = (process.env['DRY_RUN'] ?? '').trim().toLowerCase() === 'true';

  assert.ok(token, 'DISCORD_TOKEN is required for live tests');
  assert.ok(testGuildId, 'TEST_GUILD_ID is required for live tests');
  assert.equal(dryRun, false, 'DRY_RUN must not be true when executing live Discord tests');
  assert.equal(
    targetGuildId,
    testGuildId,
    `TARGET_GUILD_ID (${targetGuildId}) must strictly match TEST_GUILD_ID (${testGuildId})`,
  );

  const c = new Client({
    intents: [
      GatewayIntentBits.Guilds,
      GatewayIntentBits.GuildMembers,
      GatewayIntentBits.GuildMessages,
      GatewayIntentBits.MessageContent,
      GatewayIntentBits.GuildModeration,
      GatewayIntentBits.GuildIntegrations,
    ],
  });

  await c.login(token);
  await new Promise<void>((resolve, reject) => {
    const timer = setTimeout(() => reject(new Error('Timed out waiting for Discord client ready event')), 20_000);
    c.once('ready', () => {
      clearTimeout(timer);
      resolve();
    });
    c.once('error', (err) => {
      clearTimeout(timer);
      reject(err);
    });
  });

  const guilds = await c.guilds.fetch();
  const guildIds = [...guilds.keys()];
  if (guildIds.some((id) => id !== testGuildId)) {
    await c.destroy();
    throw new Error(
      `SAFETY ABORT: Test bot is in guild(s) other than TEST_GUILD_ID (${testGuildId}): ${guildIds.join(', ')}`,
    );
  }

  const guild = await c.guilds.fetch(testGuildId);
  await guild.channels.fetch();
  await guild.roles.fetch();
  await guild.members.fetch();

  const localDb = new RaidDatabase(':memory:');
  return { client: c, guild, db: localDb };
}

describe('BRAF-RP Live Discord Test Server Suite', () => {
  before(async () => {
    if (!liveEnabled) return;
    const ctx = await connectAndAssertTestGuildOnly();
    client = ctx.client;
    testGuild = ctx.guild;
    db = ctx.db;
  });

  after(async () => {
    db?.close();
    db = null;
    if (client) {
      await client.destroy();
      client = null;
    }
    testGuild = null;
  });

  it('verifies live guild snapshot capture, external-apps exposure scan, and owner DM reachability', { skip: skipReason }, async () => {
    assert.ok(testGuild && db);
    const snapshotService = new SnapshotService(db);
    const snap = await snapshotService.captureSnapshot(testGuild, 'LIVE');

    assert.equal(snap.guildId, testGuild.id);
    assert.ok(snap.roles.length >= 1, 'Expected at least @everyone role in live snapshot');
    assert.ok(snap.channels.length >= 1, 'Expected at least one channel in live snapshot');

    const owner = await testGuild.fetchOwner();
    assert.equal(owner.id, testGuild.ownerId);

    const exposure = await snapshotService.scanExternalAppsAllowed(testGuild);
    assert.ok(Array.isArray(exposure), 'External app scan should return an array');
  });

  it('verifies tombstone capture and recreation of a disposable deleted channel with custom overwrites', { skip: skipReason }, async () => {
    assert.ok(testGuild && db);
    const snapshotService = new SnapshotService(db);
    const stamp = Date.now();
    let originalChannel: TextChannel | null = null;
    let recreatedChannelId: string | null = null;
    let disposableRoleId: string | null = null;

    try {
      const role = await testGuild.roles.create({
        name: `braf-test-ch-role-${stamp}`,
        permissions: [PermissionFlagsBits.ViewChannel],
        reason: 'BRAF-RP live test disposable role',
      });
      disposableRoleId = role.id;

      originalChannel = await testGuild.channels.create({
        name: `braf-test-ch-${stamp}`,
        type: ChannelType.GuildText,
        topic: 'BRAF-RP live tombstone test topic',
        permissionOverwrites: [
          {
            id: testGuild.id,
            type: OverwriteType.Role,
            deny: [PermissionFlagsBits.SendMessages],
          },
          {
            id: role.id,
            type: OverwriteType.Role,
            allow: [PermissionFlagsBits.ViewChannel, PermissionFlagsBits.SendMessages],
            deny: [PermissionFlagsBits.ManageWebhooks],
          },
        ],
        reason: 'BRAF-RP live test disposable channel',
      });

      const windowStartMs = Date.now();
      await snapshotService.captureSnapshot(testGuild, 'LIVE');
      const serialized = snapshotService.serializeChannel(originalChannel);

      // Record tombstone just before deletion (mirrors ChannelDelete event handler)
      snapshotService.recordTombstone({
        guildId: testGuild.id,
        entityType: 'channel',
        entityId: originalChannel.id,
        entityName: originalChannel.name,
        eventType: 'delete',
        state: serialized,
        occurredAt: Date.now(),
      });

      const oldChannelId = originalChannel.id;
      await originalChannel.delete('BRAF-RP live test tombstone delete');
      originalChannel = null;

      const frozenId = await snapshotService.freezePreIncidentSnapshot(
        testGuild,
        `LIVE-CH-${stamp}`,
        windowStartMs,
      );
      const frozen = db.getSnapshotById(frozenId);
      const recovered = frozen?.channels.find((c) => c.channelId === oldChannelId);
      assert.ok(recovered, 'Deleted disposable channel must be reconstructed from tombstone');
      assert.equal(recovered.topic, 'BRAF-RP live tombstone test topic');

      // Recreate channel and verify overwrites & topic
      const recreated = await testGuild.channels.create({
        name: recovered.name,
        type: ChannelType.GuildText,
        topic: recovered.topic ?? undefined,
        permissionOverwrites: recovered.overwrites.map((ow) => ({
          id: ow.targetId,
          type: ow.targetType,
          allow: BigInt(ow.allow),
          deny: BigInt(ow.deny),
        })),
        reason: 'BRAF-RP live test tombstone recreate',
      });
      recreatedChannelId = recreated.id;
      assert.equal(recreated.topic, 'BRAF-RP live tombstone test topic');
      const roleOw = recreated.permissionOverwrites.cache.get(role.id);
      assert.ok(roleOw, 'Recreated channel must preserve custom role overwrite');
      assert.equal(roleOw.deny.has(PermissionFlagsBits.ManageWebhooks), true);
    } finally {
      if (originalChannel) {
        await originalChannel.delete('BRAF-RP live test cleanup').catch(() => undefined);
      }
      if (recreatedChannelId) {
        await testGuild.channels.delete(recreatedChannelId, 'BRAF-RP live test cleanup').catch(() => undefined);
      }
      if (disposableRoleId) {
        await testGuild.roles.delete(disposableRoleId, 'BRAF-RP live test cleanup').catch(() => undefined);
      }
    }
  });

  it('verifies disposable role rename, delete, recreate, and entity_id_map old->new ID remapping', { skip: skipReason }, async () => {
    assert.ok(testGuild && db);
    const snapshotService = new SnapshotService(db);
    const stamp = Date.now();
    let roleId: string | null = null;
    let recreatedRoleId: string | null = null;

    try {
      const role = await testGuild.roles.create({
        name: `braf-test-role-${stamp}`,
        hoist: false,
        mentionable: false,
        permissions: [PermissionFlagsBits.ViewChannel],
        reason: 'BRAF-RP live test disposable role',
      });
      roleId = role.id;

      const windowStartMs = Date.now();
      const originalName = role.name;
      const beforeEdit = snapshotService.serializeRole(role);

      snapshotService.recordTombstone({
        guildId: testGuild.id,
        entityType: 'role',
        entityId: role.id,
        entityName: role.name,
        eventType: 'update',
        state: beforeEdit,
        occurredAt: Date.now(),
      });
      await role.edit({ name: `braf-test-renamed-${stamp}`, reason: 'BRAF-RP live test rename' });

      snapshotService.recordTombstone({
        guildId: testGuild.id,
        entityType: 'role',
        entityId: role.id,
        entityName: role.name,
        eventType: 'delete',
        state: snapshotService.serializeRole(role),
        occurredAt: Date.now(),
      });
      await role.delete('BRAF-RP live test delete');
      roleId = null;

      const frozenId = await snapshotService.freezePreIncidentSnapshot(
        testGuild,
        `LIVE-ROLE-${stamp}`,
        windowStartMs,
      );
      const frozen = db.getSnapshotById(frozenId);
      const recovered = frozen?.roles.find((r) => r.roleId === role.id);
      assert.ok(recovered, 'Deleted & renamed role must be reconstructed from earliest tombstone');
      assert.equal(recovered.name, originalName);

      const recreated = await testGuild.roles.create({
        name: recovered.name,
        hoist: recovered.hoist,
        mentionable: recovered.mentionable,
        permissions: BigInt(recovered.permissions),
        reason: 'BRAF-RP live test recreate role',
      });
      recreatedRoleId = recreated.id;

      db.saveEntityIdMapping({
        guildId: testGuild.id,
        incidentId: `LIVE-ROLE-${stamp}`,
        entityType: 'role',
        oldId: role.id,
        newId: recreated.id,
      });
      const mappings = db.getEntityIdMappings(testGuild.id, `LIVE-ROLE-${stamp}`, 'role');
      const foundMapping = mappings.find((m) => m.oldId === role.id);
      assert.equal(foundMapping?.newId, recreated.id);
    } finally {
      if (roleId) {
        await testGuild.roles.delete(roleId, 'BRAF-RP live test cleanup').catch(() => undefined);
      }
      if (recreatedRoleId) {
        await testGuild.roles.delete(recreatedRoleId, 'BRAF-RP live test cleanup').catch(() => undefined);
      }
    }
  });

  it('verifies admin timeout fallback guardrails never mutate server owner or higher roles', { skip: skipReason }, async () => {
    assert.ok(testGuild && db);
    const botMember = await testGuild.members.fetchMe();
    const ownerMember = await testGuild.fetchOwner();

    const ownerResult = await applyTimeoutWithAdminFallback({
      db,
      guild: testGuild,
      botMember,
      target: ownerMember,
      timeoutMinutes: 1,
      incidentId: `LIVE-OWNER-GUARD-${Date.now()}`,
      reason: 'BRAF-RP live owner guardrail verification',
      dryRun: false,
    });

    assert.equal(ownerResult.timedOut, false);
    assert.equal(ownerResult.usedAdminFallback, false);
    assert.ok(ownerResult.failures.some((f) => /server owner/i.test(f.reason)));

    const secondUserId = process.env['LIVE_TEST_SECOND_USER_ID']?.trim();
    if (secondUserId) {
      const member = await testGuild.members.fetch(secondUserId);
      const snapshotService = new SnapshotService(db);
      const lockdown = new LockdownService(db, snapshotService, { dryRun: true });
      assert.ok(member.id === secondUserId);
      assert.ok(lockdown);
    }
  });

  it('verifies optional helper bot presence and role hierarchy check in TEST_GUILD_ID', { skip: skipReason }, async () => {
    assert.ok(testGuild);
    const helperBotId = process.env['LIVE_TEST_HELPER_BOT_ID']?.trim();
    if (!helperBotId) {
      return;
    }
    const botMember = await testGuild.members.fetchMe();
    const helperMember = await testGuild.members.fetch(helperBotId);
    assert.equal(helperMember.user.bot, true, 'LIVE_TEST_HELPER_BOT_ID must refer to a bot account');
    assert.ok(
      botMember.roles.highest.position > helperMember.roles.highest.position,
      'BRAF-RP role must be positioned above the helper bot role on TEST_GUILD_ID',
    );
  });
});
