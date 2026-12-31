import assert from 'node:assert/strict';
import http from 'node:http';
import { describe, it } from 'node:test';
import { ApplicationIntegrationType, ChannelType, OverwriteType, type Guild, type GuildMember, type Message, type Role } from 'discord.js';
import { RaidDatabase } from '../src/db/database.js';
import { ExternalAppModule } from '../src/modules/externalAppModule.js';
import { createHealthApp } from '../src/server/healthServer.js';
import { UptimeConnector } from '../src/services/uptimeConnector.js';
import {
  getSnowflakeCreatedAt,
  isPrivateOrInternalIp,
  validateSafeHttpsUrl,
} from '../src/services/advisoryLookup.js';
import {
  checkMemberActionability,
  classifyMemberRolesForStrip,
  isAbusiveName,
  isGuildOwner,
  sanitizeDiscordText,
} from '../src/services/safetyChecks.js';

describe('BRAF-RP SQLite Persistence & Dual-Tier Snapshots', () => {
  it('stores config, trusted entities, and never overwrites frozen incident snapshots', () => {
    const db = new RaidDatabase(':memory:');
    try {
      const cfg = db.getGuildConfig('100000000000000001');
      assert.equal(cfg.memberActionThreshold, 2);
      assert.equal(cfg.memberActionWindowSec, 60);
      assert.equal(cfg.memberModerationThreshold, 2);
      assert.equal(cfg.memberModerationWindowSec, 60);
      assert.equal(cfg.botDestructiveThreshold, 2);
      assert.equal(cfg.botDestructiveWindowSec, 60);

      const updated = db.updateGuildConfig('100000000000000001', {
        memberActionThreshold: 5,
        installerTimeoutMinutes: 120,
      });
      assert.equal(updated.memberActionThreshold, 5);
      assert.equal(updated.installerTimeoutMinutes, 120);

      db.addTrustedEntity({
        guildId: '100000000000000001',
        entityId: '200000000000000001',
        entityType: 'bot',
        label: 'Wick',
        addedById: '900000000000000001',
        addedByUsername: 'owner_user',
      });
      assert.equal(db.isTrustedEntity('100000000000000001', '200000000000000001', 'bot'), true);
      assert.equal(db.isTrustedEntity('100000000000000001', '200000000000000001', 'user'), false);

      // Save LIVE snapshot #1
      db.saveSnapshot({
        guildId: '100000000000000001',
        kind: 'LIVE',
        capturedAt: '2026-12-18T00:00:00.000Z',
        settings: {
          guildId: '100000000000000001',
          guildName: 'BRAF Test HQ',
          guildIcon: null,
          verificationLevel: 2,
          explicitContentFilter: 1,
          afkChannelId: null,
          afkTimeout: 300,
          systemChannelId: null,
          rulesChannelId: null,
          publicUpdatesChannelId: null,
        },
        roles: [
          {
            roleId: '300000000000000001',
            name: 'Regiment Trooper',
            color: 0,
            hoist: true,
            position: 2,
            permissions: '1024',
            mentionable: false,
            managed: false,
            tagsJson: null,
          },
        ],
        channels: [
          {
            channelId: '400000000000000001',
            name: 'briefing-room',
            type: ChannelType.GuildText,
            parentId: null,
            position: 0,
            topic: 'Orders',
            nsfw: false,
            rateLimitPerUser: 0,
            bitrate: null,
            userLimit: null,
            overwrites: [
              {
                channelId: '400000000000000001',
                targetId: '300000000000000001',
                targetType: OverwriteType.Role,
                allow: '2048',
                deny: '0',
              },
            ],
          },
        ],
        members: [
          {
            userId: '500000000000000001',
            username: 'trooper_one',
            isBot: false,
            roleIds: ['300000000000000001'],
          },
        ],
      });

      const frozenId = db.cloneLatestLiveSnapshotAsFrozen('100000000000000001', 'LD-INC001');
      assert.ok(frozenId !== null);

      // Update LIVE snapshot afterwards (e.g. server renamed during raid)
      db.saveSnapshot({
        guildId: '100000000000000001',
        kind: 'LIVE',
        capturedAt: '2026-12-18T00:05:00.000Z',
        settings: {
          guildId: '100000000000000001',
          guildName: 'Nuked Server',
          guildIcon: null,
          verificationLevel: 0,
          explicitContentFilter: 0,
          afkChannelId: null,
          afkTimeout: 300,
          systemChannelId: null,
          rulesChannelId: null,
          publicUpdatesChannelId: null,
        },
        roles: [],
        channels: [],
        members: [],
      });

      const frozenSnap = db.getSnapshotById(frozenId);
      assert.equal(frozenSnap?.settings.guildName, 'BRAF Test HQ');
      assert.equal(frozenSnap?.channels.length, 1);
      assert.equal(frozenSnap?.channels[0]?.overwrites[0]?.allow, '2048');
    } finally {
      db.close();
    }
  });

  it('persists lockdown checkpoints and kicked raider rejoin state', () => {
    const db = new RaidDatabase(':memory:');
    try {
      db.initializeLockdownTransaction({
        state: {
          guildId: '100',
          phase: 'LOCKING_CHANNELS',
          incidentId: 'LD-1',
          frozenSnapshotId: null,
          reason: 'Test raid',
          triggeredById: '999',
          triggeredByUsername: 'bad_bot',
          startedAt: '2026-12-18T00:00:00.000Z',
        },
        channels: [
          {
            guildId: '100',
            incidentId: 'LD-1',
            channelId: 'c1',
            channelName: 'general',
            originalOverwrites: [],
          },
        ],
        members: [
          {
            guildId: '100',
            incidentId: 'LD-1',
            userId: 'u1',
            username: 'member1',
            isBot: false,
            originalRoleIds: ['r1'],
            unremovableRoleIds: [],
          },
        ],
      });

      assert.equal(db.listActiveLockdowns().length, 1);
      db.updateLockdownChannelStatus('100', 'LD-1', 'c1', 'LOCKED');
      db.updateLockdownPhase('100', 'STRIPPING_ROLES');
      assert.equal(db.getLockdownState('100')?.phase, 'STRIPPING_ROLES');

      db.recordKickedRaider({
        guildId: '100',
        userId: 'raider1',
        username: 'raider_name',
        reason: '3 deletes in 60s',
      });
      assert.ok(db.getPendingKickedRaider('100', 'raider1') !== null);
      db.markKickedRaiderBannedOnRejoin('100', 'raider1');
      assert.equal(db.getPendingKickedRaider('100', 'raider1'), null);
    } finally {
      db.close();
    }
  });
});

describe('BRAF-RP Safety, Hierarchy & Sanitization Checks', () => {
  it('detects abusive channel/role names and sanitizes untrusted text', () => {
    assert.equal(isAbusiveName('fucked by sspec'), true);
    assert.equal(isAbusiveName('NUKED BY RAIDERS'), true);
    assert.equal(isAbusiveName('operations-briefing'), false);

    const sanitized = sanitizeDiscordText('Hello @everyone <@123456> `code`\n\u0007', 100);
    assert.equal(sanitized.includes('@everyone'), false);
    assert.equal(sanitized.includes('`'), false);
  });

  it('blocks actions against guild owner and higher-role members, and separates unremovable roles', () => {
    const guild = { id: 'g1', ownerId: 'owner1' } as unknown as Guild;
    const botMember = {
      id: 'bot1',
      permissions: { has: () => true },
      roles: { highest: { position: 10, name: 'BRAF-RP' } },
    } as unknown as GuildMember;

    const ownerTarget = {
      id: 'owner1',
      user: { username: 'king_owner' },
      roles: { highest: { position: 5, name: 'Member' } },
    } as unknown as GuildMember;

    assert.equal(isGuildOwner(guild, 'owner1'), true);
    const ownerCheck = checkMemberActionability(guild, botMember, ownerTarget, 'ban');
    assert.equal(ownerCheck.allowed, false);
    assert.match(ownerCheck.reason ?? '', /owner/i);

    const highRoleTarget = {
      id: 'admin1',
      user: { username: 'high_admin' },
      bannable: false,
      roles: { highest: { position: 15, name: 'General' } },
    } as unknown as GuildMember;

    const highCheck = checkMemberActionability(guild, botMember, highRoleTarget, 'ban');
    assert.equal(highCheck.allowed, false);

    const boosterRole = {
      id: 'r_boost',
      name: 'Server Booster',
      managed: true,
      position: 3,
      tags: { premiumSubscriberRole: true },
    } as unknown as Role;
    const integrationRole = {
      id: 'r_int',
      name: 'Dyno',
      managed: true,
      position: 2,
      tags: { botId: '999' },
    } as unknown as Role;
    const normalRole = {
      id: 'r_norm',
      name: 'Corporal',
      managed: false,
      position: 4,
      tags: {},
    } as unknown as Role;
    const everyoneRole = {
      id: 'g1',
      name: '@everyone',
      managed: false,
      position: 0,
      tags: {},
    } as unknown as Role;

    const memberWithRoles = {
      roles: {
        cache: new Map([
          ['g1', everyoneRole],
          ['r_boost', boosterRole],
          ['r_int', integrationRole],
          ['r_norm', normalRole],
        ]),
      },
    } as unknown as GuildMember;

    const classified = classifyMemberRolesForStrip(guild, botMember, memberWithRoles);
    assert.deepEqual(classified.removableRoleIds, ['r_norm']);
    assert.equal(classified.unremovableRoles.length, 2);
  });
});

describe('BRAF-RP SSRF & Advisory Lookup Hardening', () => {
  it('blocks private, loopback, link-local, metadata IPs, and allows public HTTPS hosts resolving to public IPs', async () => {
    assert.equal(isPrivateOrInternalIp('127.0.0.1'), true);
    assert.equal(isPrivateOrInternalIp('10.0.0.1'), true);
    assert.equal(isPrivateOrInternalIp('172.16.5.4'), true);
    assert.equal(isPrivateOrInternalIp('192.168.1.10'), true);
    assert.equal(isPrivateOrInternalIp('169.254.169.254'), true);
    assert.equal(isPrivateOrInternalIp('::1'), true);
    assert.equal(isPrivateOrInternalIp('fe80::1'), true);
    assert.equal(isPrivateOrInternalIp('::ffff:127.0.0.1'), true);
    assert.equal(isPrivateOrInternalIp('162.159.135.232'), false);

    const publicDns = async () => [{ address: '93.184.216.34', family: 4 }];
    await assert.rejects(() =>
      validateSafeHttpsUrl('http://discord.com/api/v10/applications/1/rpc', publicDns),
    );
    await assert.rejects(() => validateSafeHttpsUrl('https://127.0.0.1/admin', publicDns));
    await assert.rejects(() =>
      validateSafeHttpsUrl('https://169.254.169.254/latest/meta-data', publicDns),
    );
    await assert.rejects(() => validateSafeHttpsUrl('https://localhost/secret', publicDns));
    await assert.rejects(() =>
      validateSafeHttpsUrl('https://user:pass@example.com/path', publicDns),
    );

    const allowed = await validateSafeHttpsUrl('https://arbitrary-public-blog.example/post', publicDns);
    assert.equal(allowed.hostname, 'arbitrary-public-blog.example');

    const created = getSnowflakeCreatedAt('175928847299117063');
    assert.ok(created.getUTCFullYear() >= 2016);
  });
});

describe('BRAF-RP External App Interaction Metadata Extraction', () => {
  it('extracts separate installer and triggerer for user-installed apps', () => {
    const mockMsg = {
      interactionMetadata: {
        user: { id: 'trigger_111', username: 'spam_triggerer' },
        authorizingIntegrationOwners: {
          [ApplicationIntegrationType.UserInstall]: 'installer_222',
        },
        commandName: 'troll',
      },
    } as unknown as Message;

    const extracted = ExternalAppModule.extractUserInstallInfo(mockMsg);
    assert.equal(extracted.isAppInteraction, true);
    assert.equal(extracted.installKind, 'user_install');
    assert.equal(extracted.isUserInstalledApp, true);
    assert.equal(extracted.isGuildInstalledApp, false);
    assert.equal(extracted.installerId, 'installer_222');
    assert.equal(extracted.triggererId, 'trigger_111');
    assert.equal(extracted.triggererUsername, 'spam_triggerer');
    assert.equal(extracted.commandName, 'troll');
  });

  it('identifies guild-installed apps without confusing guild ID with installer ID', () => {
    const mockGuildMsg = {
      interactionMetadata: {
        user: { id: 'user_111', username: 'normal_user' },
        authorizingIntegrationOwners: {
          [ApplicationIntegrationType.GuildInstall]: 'guild_999',
        },
      },
    } as unknown as Message;

    const extracted = ExternalAppModule.extractUserInstallInfo(mockGuildMsg);
    assert.equal(extracted.isAppInteraction, true);
    assert.equal(extracted.installKind, 'guild_install');
    assert.equal(extracted.isUserInstalledApp, false);
    assert.equal(extracted.isGuildInstalledApp, true);
    assert.equal(extracted.installerId, null);
    assert.equal(extracted.triggererId, 'user_111');
  });

  it('walks triggeringInteractionMetadata when outer metadata lacks authorizingIntegrationOwners', () => {
    const nestedMsg = {
      interactionMetadata: {
        user: { id: 'clicker_333', username: 'button_clicker' },
        authorizingIntegrationOwners: {},
        triggeringInteractionMetadata: {
          user: { id: 'invoker_444', username: 'slash_invoker' },
          authorizingIntegrationOwners: {
            [ApplicationIntegrationType.UserInstall]: 'installer_555',
          },
        },
      },
    } as unknown as Message;

    const extracted = ExternalAppModule.extractUserInstallInfo(nestedMsg);
    assert.equal(extracted.isAppInteraction, true);
    assert.equal(extracted.installKind, 'user_install');
    assert.equal(extracted.installerId, 'installer_555');
    assert.equal(extracted.triggererId, 'clicker_333');
    assert.equal(extracted.triggererUsername, 'button_clicker');
  });
});

describe('BRAF-RP HTTP Health Endpoint', () => {
  it('returns sanitized health status JSON without secrets', async () => {
    const db = new RaidDatabase(':memory:');
    const app = createHealthApp({
      db,
      discordConfigured: false,
      getClient: () => null,
    });

    const server = await new Promise<http.Server>((resolve) => {
      const s = app.listen(0, '127.0.0.1', () => resolve(s));
    });

    try {
      const address = server.address();
      if (!address || typeof address === 'string') {
        throw new Error('Unexpected server address');
      }
      const res = await fetch(`http://127.0.0.1:${address.port}/health`);
      assert.equal(res.status, 200);
      const body = (await res.json()) as Record<string, unknown>;
      assert.equal(body['status'], 'ok');
      assert.equal(body['service'], 'braf-rp');
      assert.equal(body['database'], 'connected');
      assert.equal('token' in body, false);

      const pingRes = await fetch(`http://127.0.0.1:${address.port}/ping`);
      assert.equal(pingRes.status, 200);
      assert.equal(await pingRes.text(), 'pong');

      const readyRes = await fetch(`http://127.0.0.1:${address.port}/ready`);
      assert.equal(readyRes.status, 200);
      const readyBody = (await readyRes.json()) as Record<string, unknown>;
      assert.equal(readyBody['ready'], true);

      const statusRes = await fetch(`http://127.0.0.1:${address.port}/status`);
      assert.equal(statusRes.status, 200);
      const statusBody = (await statusRes.json()) as Record<string, unknown>;
      assert.equal(typeof (statusBody['runtime'] as Record<string, unknown>)?.['rssMb'], 'number');

      const metricsRes = await fetch(`http://127.0.0.1:${address.port}/metrics`);
      assert.equal(metricsRes.status, 200);
      const metricsText = await metricsRes.text();
      assert.ok(metricsText.includes('braf_up 1'));
      assert.ok(metricsText.includes('braf_watchdog_restarts_total 0'));
    } finally {
      await new Promise<void>((resolve) => server.close(() => resolve()));
      db.close();
    }
  });

  it('triggers sleep-dog watchdog recovery when Discord stays unready past threshold', async () => {
    const connector = new UptimeConnector();
    let recoveries = 0;
    connector.recordDisconnect('simulated drop');
    // Force unhealthy timer past stale threshold
    (connector as unknown as { watchdogUnhealthySinceMs: number }).watchdogUnhealthySinceMs =
      Date.now() - 200_000;

    await connector.runWatchdogCheck(
      {
        getClient: () => ({ isReady: () => false, ws: { ping: -1 } }),
        onRecover: async () => {
          recoveries += 1;
        },
      },
      180_000,
      180_000,
    );
    assert.equal(recoveries, 1);
    assert.equal(connector.getSnapshot().watchdog.restarts, 1);
    connector.stop();
  });

  it('returns 503 on /ready when Discord is configured but not yet ready', async () => {
    const db = new RaidDatabase(':memory:');
    const app = createHealthApp({
      db,
      discordConfigured: true,
      getClient: () => null,
    });
    const server = await new Promise<http.Server>((resolve) => {
      const s = app.listen(0, '127.0.0.1', () => resolve(s));
    });
    try {
      const address = server.address();
      if (!address || typeof address === 'string') {
        throw new Error('Unexpected server address');
      }
      const readyRes = await fetch(`http://127.0.0.1:${address.port}/ready`);
      assert.equal(readyRes.status, 503);
      const body = (await readyRes.json()) as Record<string, unknown>;
      assert.equal(body['ready'], false);
    } finally {
      await new Promise<void>((resolve) => server.close(() => resolve()));
      db.close();
    }
  });

  it('blocks non-HTTPS and private/internal URLs in UptimeConnector safely', async () => {
    const connector = new UptimeConnector({
      webhookUrl: 'http://127.0.0.1:9999/hook',
      keepAliveUrl: 'https://127.0.0.1/ping',
    });
    assert.equal(await connector.notifyEvent('startup', 'test'), false);
    assert.equal(await connector.sendKeepAlivePing(), false);
    const snap = connector.getSnapshot();
    assert.equal(snap.connectors.lastWebhookOk, false);
    assert.equal(snap.connectors.lastPingOk, false);
    connector.stop();
  });
});
