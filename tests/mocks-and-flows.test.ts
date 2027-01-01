import assert from 'node:assert/strict';
import { EventEmitter } from 'node:events';
import { beforeEach, describe, it } from 'node:test';
import {
  ApplicationIntegrationType,
  AuditLogEvent,
  ChannelType,
  Events,
  OverwriteType,
  PermissionFlagsBits,
  type Client,
  type Guild,
  type GuildMember,
  type Message,
  type Role,
  type User,
} from 'discord.js';
import { registerDiscordEventHandlers } from '../src/bot/eventHandler.js';
import { RaidDatabase } from '../src/db/database.js';
import { BotMonitorModule } from '../src/modules/botMonitorModule.js';
import { ExternalAppModule } from '../src/modules/externalAppModule.js';
import { MemberRaidModule } from '../src/modules/memberRaidModule.js';
import {
  isTextContentType,
  runAdvisoryBotLookup,
  safeHttpsGet,
  type DnsLookupFn,
  type RawHttpsRequestFn,
  type SearchProvider,
} from '../src/services/advisoryLookup.js';
import { isAbusiveName } from '../src/services/safetyChecks.js';
import { AuditLogService } from '../src/services/auditLogService.js';
import { LockdownService } from '../src/services/lockdownService.js';
import {
  resetOwnerDmThrottleForTests,
  sendOwnerDmReport,
} from '../src/services/ownerNotifier.js';
import { SnapshotService } from '../src/services/snapshotService.js';
import {
  applyTimeoutWithAdminFallback,
  restoreSavedMemberRoles,
} from '../src/services/timeoutService.js';

beforeEach(() => {
  resetOwnerDmThrottleForTests();
});

class MockCollection<K, V> extends Map<K, V> {
  public filter(fn: (value: V, key: K) => boolean): MockCollection<K, V> {
    const out = new MockCollection<K, V>();
    for (const [k, v] of this.entries()) {
      if (fn(v, k)) out.set(k, v);
    }
    return out;
  }

  public map<R>(fn: (value: V, key: K) => R): R[] {
    const out: R[] = [];
    for (const [k, v] of this.entries()) {
      out.push(fn(v, k));
    }
    return out;
  }
}

interface MockDmMessage {
  embeds?: Array<{
    data?: {
      title?: string;
      description?: string;
      fields?: Array<{ name: string; value: string }>;
    };
    toJSON?: () => {
      title?: string;
      description?: string;
      fields?: Array<{ name: string; value: string }>;
    };
  }>;
}

function getEmbedText(dm: MockDmMessage): string {
  const e = dm.embeds?.[0];
  if (!e) return '';
  const data = e.data ?? (typeof e.toJSON === 'function' ? e.toJSON() : {});
  const fieldsText = (data.fields ?? []).map((f) => `${f.name}: ${f.value}`).join('\n');
  return `${data.title ?? ''}\n${data.description ?? ''}\n${fieldsText}`;
}

interface MockOverwriteState {
  id: string;
  type: OverwriteType;
  allow: { bitfield: bigint; has: (bit: bigint) => boolean };
  deny: { bitfield: bigint; has: (bit: bigint) => boolean };
}

function makeOverwrite(id: string, type: OverwriteType, allow: bigint, deny: bigint): MockOverwriteState {
  return {
    id,
    type,
    allow: { bitfield: allow, has: (bit) => (allow & bit) === bit },
    deny: { bitfield: deny, has: (bit) => (deny & bit) === bit },
  };
}

interface MockRole {
  id: string;
  name: string;
  color: number;
  hoist: boolean;
  position: number;
  permissions: { bitfield: bigint; has: (bit: bigint) => boolean };
  mentionable: boolean;
  managed: boolean;
  tags: Record<string, unknown>;
  deleted: boolean;
  edit: (patch: {
    name?: string;
    color?: number;
    hoist?: boolean;
    mentionable?: boolean;
    permissions?: bigint | string | number;
  }) => Promise<MockRole>;
  delete: (reason?: string) => Promise<MockRole>;
}

function makeRole(
  id: string,
  name: string,
  position: number,
  opts: {
    managed?: boolean;
    tags?: Record<string, unknown>;
    permissions?: bigint;
    color?: number;
    hoist?: boolean;
    mentionable?: boolean;
    onDelete?: (roleId: string) => void;
  } = {},
): MockRole {
  let bitfield = opts.permissions ?? 0n;
  const role: MockRole = {
    id,
    name,
    color: opts.color ?? 0,
    hoist: opts.hoist ?? false,
    position,
    permissions: {
      get bitfield() {
        return bitfield;
      },
      has: (bit: bigint) => (bitfield & bit) === bit,
    },
    mentionable: opts.mentionable ?? false,
    managed: opts.managed ?? false,
    tags: opts.tags ?? {},
    deleted: false,
    edit: async (patch) => {
      if (patch.name !== undefined) role.name = patch.name;
      if (patch.color !== undefined) role.color = patch.color;
      if (patch.hoist !== undefined) role.hoist = patch.hoist;
      if (patch.mentionable !== undefined) role.mentionable = patch.mentionable;
      if (patch.permissions !== undefined) bitfield = BigInt(patch.permissions);
      return role;
    },
    delete: async () => {
      role.deleted = true;
      opts.onDelete?.(id);
      return role;
    },
  };
  return role;
}

interface MockChannel {
  id: string;
  name: string;
  type: ChannelType;
  parentId: string | null;
  position: number;
  topic: string | null;
  nsfw: boolean;
  rateLimitPerUser: number;
  bitrate: number | null;
  userLimit: number | null;
  isTextBased: () => boolean;
  permissionsFor: () => { has: (bit: bigint) => boolean };
  permissionOverwrites: {
    cache: MockCollection<string, MockOverwriteState>;
    set: (
      next: Array<{ id: string; type?: OverwriteType; allow?: bigint; deny?: bigint }>,
      reason?: string,
    ) => Promise<MockChannel>;
  };
  edit: (patch: {
    name?: string;
    topic?: string | null;
    parent?: string | null;
    position?: number;
    nsfw?: boolean;
    rateLimitPerUser?: number;
  }) => Promise<MockChannel>;
  bulkDelete: (ids: string[], filterOld?: boolean) => Promise<Map<string, unknown>>;
  deletedIds: string[];
  overwriteHistory: Array<Array<{ id: string; type: OverwriteType; allow: bigint; deny: bigint }>>;
}

function makeChannel(
  id: string,
  name: string,
  initialOverwrites: MockOverwriteState[],
  events: string[],
  onOverwriteSet?: (channelId: string) => void,
): MockChannel {
  const cache = new MockCollection<string, MockOverwriteState>();
  for (const ow of initialOverwrites) {
    cache.set(ow.id, ow);
  }
  const ch: MockChannel = {
    id,
    name,
    type: ChannelType.GuildText,
    parentId: null,
    position: 0,
    topic: `${name} topic`,
    nsfw: false,
    rateLimitPerUser: 0,
    bitrate: null,
    userLimit: null,
    deletedIds: [],
    overwriteHistory: [],
    isTextBased: () => true,
    permissionsFor: () => ({ has: () => false }),
    permissionOverwrites: {
      cache,
      set: async (next) => {
        events.push(`channel_set:${id}`);
        onOverwriteSet?.(id);
        const saved: Array<{ id: string; type: OverwriteType; allow: bigint; deny: bigint }> = [];
        cache.clear();
        for (const item of next) {
          const allowBits = BigInt(item.allow ?? 0n);
          const denyBits = BigInt(item.deny ?? 0n);
          const typeVal = item.type ?? OverwriteType.Role;
          cache.set(item.id, makeOverwrite(item.id, typeVal, allowBits, denyBits));
          saved.push({ id: item.id, type: typeVal, allow: allowBits, deny: denyBits });
        }
        ch.overwriteHistory.push(saved);
        return ch;
      },
    },
    edit: async (patch) => {
      events.push(`channel_edit:${id}`);
      if (patch.name !== undefined) ch.name = patch.name;
      if (patch.topic !== undefined) ch.topic = patch.topic;
      if (patch.parent !== undefined) ch.parentId = patch.parent;
      if (patch.position !== undefined) ch.position = patch.position;
      if (patch.nsfw !== undefined) ch.nsfw = patch.nsfw;
      if (patch.rateLimitPerUser !== undefined) ch.rateLimitPerUser = patch.rateLimitPerUser;
      return ch;
    },
    bulkDelete: async (ids) => {
      events.push(`bulk_delete:${id}:${ids.length}`);
      ch.deletedIds.push(...ids);
      const deleted = new Map<string, unknown>();
      for (const msgId of ids) {
        deleted.set(msgId, { id: msgId });
      }
      return deleted;
    },
  };
  return ch;
}

interface MockMember {
  id: string;
  user: {
    id: string;
    username: string;
    bot: boolean;
    flags: { has: (flag: number) => boolean };
    fetch: (force?: boolean) => Promise<MockMember['user']>;
  };
  guild: Guild;
  bannable: boolean;
  kickable: boolean;
  moderatable: boolean;
  permissions: { has: (bit: bigint) => boolean };
  roles: {
    cache: MockCollection<string, MockRole>;
    highest: MockRole;
    remove: (roleIds: string[], reason?: string) => Promise<MockMember>;
    add: (roleIds: string[], reason?: string) => Promise<MockMember>;
  };
  ban: (opts?: { reason?: string }) => Promise<MockMember>;
  kick: (reason?: string) => Promise<MockMember>;
  timeout: (ms: number | null, reason?: string) => Promise<MockMember>;
}

interface FakeGuildHarness {
  guild: Guild;
  client: Client;
  events: string[];
  dms: MockDmMessage[];
  bans: Array<{ userId: string; reason?: string }>;
  kicks: Array<{ userId: string; reason?: string }>;
  timeouts: Array<{ userId: string; ms: number | null; reason?: string }>;
  removedRoles: Array<{ userId: string; roleIds: string[] }>;
  addedRoles: Array<{ userId: string; roleIds: string[] }>;
  deletedChannels: string[];
  deletedRoles: string[];
  roles: MockCollection<string, MockRole>;
  channels: MockCollection<string, MockChannel>;
  members: MockCollection<string, MockMember>;
  users: Map<string, { id: string; username: string; bot: boolean }>;
  auditLogQueue: Array<{
    type: AuditLogEvent;
    entries: Array<Record<string, unknown>>;
  }>;
  setAuditLogHandler: (
    fn: (opts: { type?: AuditLogEvent; limit?: number }) => Array<Record<string, unknown>>,
  ) => void;
}

function createFakeGuildHarness(opts?: {
  guildId?: string;
  ownerId?: string;
  botId?: string;
  botTopPosition?: number;
}): FakeGuildHarness {
  const guildId = opts?.guildId ?? '100000000000000001';
  const ownerId = opts?.ownerId ?? '900000000000000001';
  const botId = opts?.botId ?? '800000000000000001';
  const botTopPosition = opts?.botTopPosition ?? 100;

  const events: string[] = [];
  const dms: MockDmMessage[] = [];
  const bans: Array<{ userId: string; reason?: string }> = [];
  const kicks: Array<{ userId: string; reason?: string }> = [];
  const timeouts: Array<{ userId: string; ms: number | null; reason?: string }> = [];
  const removedRoles: Array<{ userId: string; roleIds: string[] }> = [];
  const addedRoles: Array<{ userId: string; roleIds: string[] }> = [];
  const deletedChannels: string[] = [];
  const deletedRoles: string[] = [];

  const roles = new MockCollection<string, MockRole>();
  const channels = new MockCollection<string, MockChannel>();
  const members = new MockCollection<string, MockMember>();
  const users = new Map<string, { id: string; username: string; bot: boolean }>();
  const auditLogQueue: FakeGuildHarness['auditLogQueue'] = [];
  let auditLogHandler:
    | ((opts: { type?: AuditLogEvent; limit?: number }) => Array<Record<string, unknown>>)
    | null = null;

  const guildObj = {
    id: guildId,
    name: 'BRAF Test HQ',
    ownerId,
    icon: null,
    verificationLevel: 2,
    explicitContentFilter: 1,
    afkChannelId: null,
    afkTimeout: 300,
    systemChannelId: null,
    rulesChannelId: null,
    publicUpdatesChannelId: null,
    fetchOwner: async () => ({
      id: ownerId,
      user: { id: ownerId, username: 'king_owner' },
      send: async (payload: MockDmMessage) => {
        const title = payload.embeds?.[0]?.data?.title ?? payload.embeds?.[0]?.toJSON?.().title ?? '';
        events.push(`owner_dm:${title}`);
        dms.push(payload);
        return payload;
      },
    }),
    fetchAuditLogs: async (query: { type?: AuditLogEvent; limit?: number }) => {
      if (auditLogHandler) {
        const items = auditLogHandler(query);
        return { entries: new Map(items.map((item, idx) => [String(item['id'] ?? idx), item])) };
      }
      if (query.type === undefined && auditLogQueue.length > 0) {
        const combined: Array<Record<string, unknown>> = auditLogQueue
          .splice(0, auditLogQueue.length)
          .flatMap((q) => q.entries.map((item) => ({ action: q.type, ...item })));
        return {
          entries: new Map(combined.map((item, idx) => [String(item['id'] ?? idx), item])),
        };
      }
      const matchIdx = auditLogQueue.findIndex((q) => q.type === query.type);
      if (matchIdx >= 0) {
        const entry = auditLogQueue.splice(matchIdx, 1)[0]!;
        return {
          entries: new Map(entry.entries.map((item, idx) => [String(item['id'] ?? idx), item])),
        };
      }
      return { entries: new Map() };
    },
    roles: {
      cache: roles,
      fetch: async (id?: string) => (id ? (roles.get(id) ?? null) : roles),
      create: async (opts: {
        name: string;
        color?: number;
        hoist?: boolean;
        mentionable?: boolean;
        permissions?: bigint | string | number;
      }) => {
        const newId = `recreated_role_${roles.size + 1}_${Date.now()}`;
        const created = makeRole(newId, opts.name, 5, {
          color: opts.color ?? 0,
          hoist: opts.hoist ?? false,
          mentionable: opts.mentionable ?? false,
          permissions: opts.permissions !== undefined ? BigInt(opts.permissions) : 0n,
          onDelete: (id) => {
            deletedRoles.push(id);
            roles.delete(id);
          },
        });
        roles.set(newId, created);
        events.push(`role_create:${opts.name}`);
        return created;
      },
    },
    channels: {
      cache: channels,
      fetch: async (id?: string) => (id ? (channels.get(id) ?? null) : channels),
      create: async (opts: {
        name: string;
        type?: ChannelType;
        parent?: string | null;
        topic?: string | null;
        position?: number;
        nsfw?: boolean;
        rateLimitPerUser?: number;
        permissionOverwrites?: Array<{ id: string; type?: OverwriteType; allow?: bigint; deny?: bigint }>;
      }) => {
        const newId = `recreated_ch_${channels.size + 1}_${Math.floor(Math.random() * 10000)}`;
        const ows = (opts.permissionOverwrites ?? []).map((ow) =>
          makeOverwrite(ow.id, ow.type ?? OverwriteType.Role, BigInt(ow.allow ?? 0n), BigInt(ow.deny ?? 0n)),
        );
        const created = makeChannel(newId, opts.name, ows, events);
        created.type = opts.type ?? ChannelType.GuildText;
        created.parentId = opts.parent ?? null;
        created.topic = opts.topic ?? null;
        created.position = opts.position ?? 0;
        created.nsfw = opts.nsfw ?? false;
        created.rateLimitPerUser = opts.rateLimitPerUser ?? 0;
        channels.set(newId, created);
        events.push(`channel_create:${opts.name}`);
        return created;
      },
      delete: async (id: string) => {
        events.push(`channel_delete:${id}`);
        deletedChannels.push(id);
        channels.delete(id);
      },
    },
    edit: async (patch: {
      name?: string;
      verificationLevel?: number;
      explicitContentFilter?: number;
      afkTimeout?: number;
    }) => {
      events.push('guild_edit');
      if (patch.name !== undefined) guildObj.name = patch.name;
      if (patch.verificationLevel !== undefined) guildObj.verificationLevel = patch.verificationLevel;
      if (patch.explicitContentFilter !== undefined) guildObj.explicitContentFilter = patch.explicitContentFilter;
      if (patch.afkTimeout !== undefined) guildObj.afkTimeout = patch.afkTimeout;
      return guildObj;
    },
    members: {
      cache: members,
      fetchMe: async () => members.get(botId)!,
      fetch: async (arg?: string | { user: string; force?: boolean }) => {
        if (!arg) return members;
        const userId = typeof arg === 'string' ? arg : arg.user;
        const found = members.get(userId);
        if (!found) {
          throw new Error(`Unknown Member ${userId}`);
        }
        return found;
      },
      ban: async (userId: string, options?: { reason?: string }) => {
        events.push(`guild_ban:${userId}`);
        bans.push({ userId, reason: options?.reason });
      },
    },
    client: null as unknown as Client,
  };

  const clientObj = {
    user: { id: botId, username: 'BRAF-RP' },
    users: {
      fetch: async (id: string) => {
        const known = users.get(id);
        if (known) return known;
        const m = members.get(id);
        if (m) return m.user;
        throw new Error(`Unknown User ${id}`);
      },
    },
    guilds: {
      fetch: async (id: string) => (id === guildId ? guildObj : null),
    },
  };

  guildObj.client = clientObj as unknown as Client;

  // Baseline @everyone and BRAF-RP top role
  roles.set(guildId, makeRole(guildId, '@everyone', 0));
  const botTopRole = makeRole('role_braf_rp', 'BRAF-RP', botTopPosition, {
    managed: true,
    tags: { botId },
  });
  roles.set(botTopRole.id, botTopRole);

  const registerMember = (cfg: {
    id: string;
    username: string;
    bot?: boolean;
    verifiedBot?: boolean;
    roleIds?: string[];
    highestPosOverride?: number;
    bannable?: boolean;
    kickable?: boolean;
    moderatable?: boolean;
    isAdmin?: boolean;
  }): MockMember => {
    const roleCache = new MockCollection<string, MockRole>();
    const everyone = roles.get(guildId)!;
    roleCache.set(guildId, everyone);
    for (const rId of cfg.roleIds ?? []) {
      const r = roles.get(rId);
      if (r) roleCache.set(rId, r);
    }

    const computeHighest = (): MockRole => {
      if (cfg.highestPosOverride !== undefined) {
        return makeRole('override', 'Override', cfg.highestPosOverride);
      }
      let best = everyone;
      for (const r of roleCache.values()) {
        if (r.position > best.position) best = r;
      }
      return best;
    };

    const member: MockMember = {
      id: cfg.id,
      user: {
        id: cfg.id,
        username: cfg.username,
        bot: cfg.bot ?? false,
        flags: { has: () => Boolean(cfg.verifiedBot) },
        fetch: async () => member.user,
      },
      guild: guildObj as unknown as Guild,
      bannable: cfg.bannable ?? true,
      kickable: cfg.kickable ?? true,
      moderatable: cfg.moderatable ?? true,
      permissions: {
        has: (bit: bigint) => {
          if (cfg.isAdmin) return true;
          for (const r of roleCache.values()) {
            if (r.permissions.has(bit)) return true;
          }
          return false;
        },
      },
      roles: {
        cache: roleCache,
        get highest() {
          return computeHighest();
        },
        remove: async (ids: string[]) => {
          events.push(`roles_remove:${cfg.id}`);
          removedRoles.push({ userId: cfg.id, roleIds: [...ids] });
          for (const id of ids) {
            roleCache.delete(id);
          }
          return member;
        },
        add: async (ids: string[]) => {
          events.push(`roles_add:${cfg.id}`);
          addedRoles.push({ userId: cfg.id, roleIds: [...ids] });
          for (const id of ids) {
            const r = roles.get(id);
            if (r) roleCache.set(id, r);
          }
          return member;
        },
      },
      ban: async (options?: { reason?: string }) => {
        events.push(`member_ban:${cfg.id}`);
        bans.push({ userId: cfg.id, reason: options?.reason });
        return member;
      },
      kick: async (reason?: string) => {
        events.push(`member_kick:${cfg.id}`);
        kicks.push({ userId: cfg.id, reason });
        return member;
      },
      timeout: async (ms: number | null, reason?: string) => {
        events.push(`member_timeout:${cfg.id}`);
        timeouts.push({ userId: cfg.id, ms, reason });
        return member;
      },
    };
    members.set(cfg.id, member);
    users.set(cfg.id, { id: cfg.id, username: cfg.username, bot: cfg.bot ?? false });
    return member;
  };

  registerMember({ id: ownerId, username: 'king_owner', bannable: false, kickable: false, moderatable: false, isAdmin: true });
  registerMember({ id: botId, username: 'BRAF-RP', bot: true, roleIds: [botTopRole.id], bannable: false, isAdmin: true });

  // expose helper via cast in local tests
  (guildObj as unknown as { __addMember: typeof registerMember }).__addMember = registerMember;
  (guildObj as unknown as { __deletedRoles: string[] }).__deletedRoles = deletedRoles;

  return {
    guild: guildObj as unknown as Guild,
    client: clientObj as unknown as Client,
    events,
    dms,
    bans,
    kicks,
    timeouts,
    removedRoles,
    addedRoles,
    deletedChannels,
    deletedRoles,
    roles,
    channels,
    members,
    users,
    auditLogQueue,
    setAuditLogHandler: (fn) => {
      auditLogHandler = fn;
    },
  };
}

function addMockMember(
  harness: FakeGuildHarness,
  cfg: {
    id: string;
    username: string;
    bot?: boolean;
    verifiedBot?: boolean;
    roleIds?: string[];
    highestPosOverride?: number;
    bannable?: boolean;
    kickable?: boolean;
    moderatable?: boolean;
    isAdmin?: boolean;
  },
): MockMember {
  const fn = (harness.guild as unknown as { __addMember: (c: typeof cfg) => MockMember }).__addMember;
  return fn(cfg);
}

describe('BRAF-RP Mock Flows: Lockdown Order, Role Stripping & Exact Restore', () => {
  it('enforces exact lockdown order, skips managed/booster roles, strips bots, cleans artifacts, and restores exact overwrites & roles', async () => {
    const db = new RaidDatabase(':memory:');
    try {
      const harness = createFakeGuildHarness();
      const gId = harness.guild.id;

      const trooperRole = makeRole('r_trooper', 'Trooper', 10);
      const officerRole = makeRole('r_officer', 'Officer', 20);
      const boosterRole = makeRole('r_booster', 'Server Booster', 15, {
        managed: true,
        tags: { premiumSubscriberRole: true },
      });
      const integrationRole = makeRole('r_int_bot', 'HelperBotRole', 12, {
        managed: true,
        tags: { botId: 'bot_helper' },
      });
      harness.roles.set(trooperRole.id, trooperRole);
      harness.roles.set(officerRole.id, officerRole);
      harness.roles.set(boosterRole.id, boosterRole);
      harness.roles.set(integrationRole.id, integrationRole);

      const customAllow = PermissionFlagsBits.ViewChannel | PermissionFlagsBits.SendMessages | PermissionFlagsBits.UseExternalApps;
      const customDeny = PermissionFlagsBits.ManageWebhooks;
      const chGeneral = makeChannel(
        'ch_general',
        'general',
        [
          makeOverwrite(gId, OverwriteType.Role, PermissionFlagsBits.ViewChannel, 0n),
          makeOverwrite(trooperRole.id, OverwriteType.Role, customAllow, customDeny),
        ],
        harness.events,
      );
      harness.channels.set(chGeneral.id, chGeneral);

      const human = addMockMember(harness, {
        id: 'u_human',
        username: 'trooper_alice',
        roleIds: [trooperRole.id, officerRole.id, boosterRole.id],
      });
      const helperBot = addMockMember(harness, {
        id: 'bot_helper',
        username: 'helper_bot',
        bot: true,
        roleIds: [trooperRole.id, integrationRole.id],
      });
      const badBot = addMockMember(harness, {
        id: 'bot_malicious',
        username: 'nuke_bot',
        bot: true,
        roleIds: [trooperRole.id],
      });

      const snapshotService = new SnapshotService(db);
      await snapshotService.captureSnapshot(harness.guild, 'LIVE');

      const lockdown = new LockdownService(db, snapshotService, { dryRun: false });
      const res = await lockdown.activateLockdown({
        guild: harness.guild,
        reason: 'Bot nuke test',
        triggeredBy: { id: badBot.id, username: badBot.user.username },
        botToRemoveFirst: badBot as unknown as GuildMember,
      });

      // Verify exact sequence order: ban bot -> owner DM -> lock channel -> strip roles
      const banIdx = harness.events.indexOf(`member_ban:${badBot.id}`);
      const dmIdx = harness.events.findIndex((e) => e.startsWith('owner_dm:LOCKDOWN ACTIVATED'));
      const lockIdx = harness.events.indexOf('channel_set:ch_general');
      const stripHumanIdx = harness.events.indexOf(`roles_remove:${human.id}`);
      const stripBotIdx = harness.events.indexOf(`roles_remove:${helperBot.id}`);

      assert.ok(banIdx >= 0, 'malicious bot should be banned');
      assert.ok(dmIdx > banIdx, 'owner DM should happen after banning bot');
      assert.ok(lockIdx > dmIdx, 'channel lock should happen after owner DM');
      assert.ok(stripHumanIdx > lockIdx, 'human role strip should happen after channel lock');
      assert.ok(stripBotIdx > lockIdx, 'other bot role strip should happen after channel lock');

      // Owner and BRAF-RP must NOT be stripped
      assert.equal(harness.removedRoles.some((r) => r.userId === harness.guild.ownerId), false);
      assert.equal(harness.removedRoles.some((r) => r.userId === harness.client.user?.id), false);

      // Managed integration and booster roles must be skipped & reported
      const humanStrip = harness.removedRoles.find((r) => r.userId === human.id);
      assert.deepEqual(humanStrip?.roleIds.sort(), [officerRole.id, trooperRole.id].sort());
      const helperStrip = harness.removedRoles.find((r) => r.userId === helperBot.id);
      assert.deepEqual(helperStrip?.roleIds, [trooperRole.id]);
      assert.equal(res.skippedUnremovableRolesCount, 2);
      assert.ok(res.failures.some((f) => f.action.includes('Server Booster')));
      assert.ok(res.failures.some((f) => f.action.includes('HelperBotRole')));

      // During lockdown, owner & BRAF-RP keep access, trooper loses SendMessages/UseExternalApps
      const lockedTrooperOw = chGeneral.permissionOverwrites.cache.get(trooperRole.id)!;
      assert.equal(lockedTrooperOw.allow.has(PermissionFlagsBits.SendMessages), false);
      assert.equal(lockedTrooperOw.deny.has(PermissionFlagsBits.SendMessages), true);
      assert.equal(lockedTrooperOw.deny.has(PermissionFlagsBits.UseExternalApps), true);
      assert.equal(
        chGeneral.permissionOverwrites.cache.get(harness.guild.ownerId)?.allow.has(PermissionFlagsBits.ViewChannel),
        true,
      );
      assert.equal(
        chGeneral.permissionOverwrites.cache.get(harness.client.user!.id)?.allow.has(PermissionFlagsBits.ManageRoles),
        true,
      );

      // Simulate incident-created channel & role during lockdown
      const raidCh = makeChannel('ch_nuke', 'fucked-by-raiders', [], harness.events);
      harness.channels.set(raidCh.id, raidCh);
      const raidRole = makeRole('r_nuke', 'raided-role', 5, {
        onDelete: (id) => {
          harness.deletedRoles.push(id);
          harness.roles.delete(id);
        },
      });
      harness.roles.set(raidRole.id, raidRole);

      const ownerUser = { id: harness.guild.ownerId, username: 'king_owner' } as User;
      const unlockRes = await lockdown.unlockServer(harness.guild, ownerUser);

      assert.equal(unlockRes.artifactsDeleted, 2);
      assert.deepEqual(harness.deletedChannels, ['ch_nuke']);
      assert.deepEqual(harness.deletedRoles, ['r_nuke']);
      assert.equal(unlockRes.channelsRestored, 1);
      assert.equal(unlockRes.channelsVerified, 1);
      assert.equal(unlockRes.membersVerified, unlockRes.membersRestored);

      // Verify exact original channel overwrite bitfields restored (not reset)
      const restoredTrooperOw = chGeneral.permissionOverwrites.cache.get(trooperRole.id)!;
      assert.equal(restoredTrooperOw.allow.bitfield, customAllow);
      assert.equal(restoredTrooperOw.deny.bitfield, customDeny);

      // Verify exact assignable roles restored and unassignable skipped notes listed
      assert.equal(human.roles.cache.has(trooperRole.id), true);
      assert.equal(human.roles.cache.has(officerRole.id), true);
      assert.equal(helperBot.roles.cache.has(trooperRole.id), true);
      assert.equal(db.getLockdownState(gId)?.phase, 'IDLE');
    } finally {
      db.close();
    }
  });

  it('resumes cleanly from crash checkpoints in every lockdown phase and keeps LOCKED awaiting owner', async () => {
    const phases: Array<'LOCKING_CHANNELS' | 'STRIPPING_ROLES' | 'DELETING_ARTIFACTS' | 'RESTORING' | 'LOCKED'> = [
      'LOCKING_CHANNELS',
      'STRIPPING_ROLES',
      'DELETING_ARTIFACTS',
      'RESTORING',
      'LOCKED',
    ];

    for (const startPhase of phases) {
      const db = new RaidDatabase(':memory:');
      try {
        const harness = createFakeGuildHarness();
        const gId = harness.guild.id;
        const r1 = makeRole('r1', 'Corporal', 5);
        harness.roles.set(r1.id, r1);
        const ch1 = makeChannel('ch1', 'done-ch', [], harness.events);
        const ch2 = makeChannel('ch2', 'pending-ch', [], harness.events);
        harness.channels.set(ch1.id, ch1);
        harness.channels.set(ch2.id, ch2);
        const m1 = addMockMember(harness, { id: 'u1', username: 'user1', roleIds: [r1.id] });
        const m2 = addMockMember(harness, { id: 'u2', username: 'user2', roleIds: [r1.id] });

        const snapshotService = new SnapshotService(db);
        const frozenSnap = await snapshotService.captureSnapshot(harness.guild, 'FROZEN_INCIDENT', 'LD-CRASH');

        if (startPhase === 'DELETING_ARTIFACTS') {
          harness.channels.set('ch_art', makeChannel('ch_art', 'spam-room', [], harness.events));
        }

        db.initializeLockdownTransaction({
          state: {
            guildId: gId,
            phase: startPhase,
            incidentId: 'LD-CRASH',
            frozenSnapshotId: frozenSnap.id,
            reason: 'Simulated crash',
            triggeredById: 'bad_bot',
            triggeredByUsername: 'bad_bot',
            startedAt: new Date().toISOString(),
          },
          channels: [
            {
              guildId: gId,
              incidentId: 'LD-CRASH',
              channelId: ch1.id,
              channelName: ch1.name,
              originalOverwrites: [
                {
                  channelId: ch1.id,
                  targetId: r1.id,
                  targetType: OverwriteType.Role,
                  allow: String(PermissionFlagsBits.SendMessages),
                  deny: '0',
                },
              ],
            },
            {
              guildId: gId,
              incidentId: 'LD-CRASH',
              channelId: ch2.id,
              channelName: ch2.name,
              originalOverwrites: [],
            },
          ],
          members: [
            {
              guildId: gId,
              incidentId: 'LD-CRASH',
              userId: m1.id,
              username: m1.user.username,
              isBot: false,
              originalRoleIds: [r1.id],
              unremovableRoleIds: [],
            },
            {
              guildId: gId,
              incidentId: 'LD-CRASH',
              userId: m2.id,
              username: m2.user.username,
              isBot: false,
              originalRoleIds: [r1.id],
              unremovableRoleIds: [],
            },
          ],
        });

        if (startPhase === 'LOCKING_CHANNELS') {
          db.updateLockdownChannelStatus(gId, 'LD-CRASH', ch1.id, 'LOCKED');
        } else if (startPhase === 'STRIPPING_ROLES') {
          db.updateLockdownMemberStatus(gId, 'LD-CRASH', m1.id, 'STRIPPED');
        } else if (startPhase === 'RESTORING') {
          db.updateLockdownChannelStatus(gId, 'LD-CRASH', ch1.id, 'RESTORED');
          db.updateLockdownMemberStatus(gId, 'LD-CRASH', m1.id, 'RESTORED');
          m2.roles.cache.delete(r1.id);
        }

        const lockdown = new LockdownService(db, snapshotService, { dryRun: false });
        await lockdown.resumeInterruptedWork(harness.client);

        const finalPhase = db.getLockdownState(gId)?.phase;
        if (startPhase === 'LOCKING_CHANNELS') {
          assert.equal(finalPhase, 'LOCKED');
          assert.equal(harness.events.includes('channel_set:ch1'), false);
          assert.equal(harness.events.includes('channel_set:ch2'), true);
          assert.equal(harness.removedRoles.some((r) => r.userId === m1.id), true);
          assert.equal(harness.removedRoles.some((r) => r.userId === m2.id), true);
        } else if (startPhase === 'STRIPPING_ROLES') {
          assert.equal(finalPhase, 'LOCKED');
          assert.equal(harness.removedRoles.some((r) => r.userId === m1.id), false);
          assert.equal(harness.removedRoles.some((r) => r.userId === m2.id), true);
        } else if (startPhase === 'DELETING_ARTIFACTS') {
          assert.equal(finalPhase, 'IDLE');
          assert.deepEqual(harness.deletedChannels, ['ch_art']);
        } else if (startPhase === 'RESTORING') {
          assert.equal(finalPhase, 'IDLE');
          assert.equal(harness.events.includes('channel_set:ch1'), false);
          assert.equal(harness.events.includes('channel_set:ch2'), true);
          assert.equal(m2.roles.cache.has(r1.id), true);
        } else if (startPhase === 'LOCKED') {
          assert.equal(finalPhase, 'LOCKED');
          assert.equal(harness.dms.length, 0);
        }
      } finally {
        db.close();
      }
    }
  });
});

describe('BRAF-RP Mock Flows: Member Raid, Trusted/Verified Bot Limits & Unverified Bot Monitoring', () => {
  it('counts destructive member actions, kicks at threshold, auto-bans on rejoin, and skips trusted users', async () => {
    const db = new RaidDatabase(':memory:');
    try {
      const harness = createFakeGuildHarness();
      const gId = harness.guild.id;
      const raider = addMockMember(harness, { id: 'u_raider', username: 'rogue_mod' });
      const trusted = addMockMember(harness, { id: 'u_trusted', username: 'trusted_admin' });

      db.addTrustedEntity({
        guildId: gId,
        entityId: trusted.id,
        entityType: 'user',
        label: 'Trusted Admin',
        addedById: harness.guild.ownerId,
        addedByUsername: 'king_owner',
      });

      const snapshotService = new SnapshotService(db);
      const lockdown = new LockdownService(db, snapshotService, { dryRun: false });
      const memberModule = new MemberRaidModule(db, lockdown, { dryRun: false });

      // Trusted user is never kicked
      for (let i = 1; i <= 4; i += 1) {
        db.recordActionEvent({
          guildId: gId,
          actorId: trusted.id,
          actorUsername: trusted.user.username,
          actorIsBot: false,
          actionType: 'channel_delete',
          targetId: `tc_${i}`,
          targetName: `trusted-ch-${i}`,
        });
      }
      await memberModule.evaluateHumanDestructiveAction({
        guild: harness.guild,
        actorId: trusted.id,
        actorUsername: trusted.user.username,
        actionType: 'channel_delete',
        targetId: 'tc_4',
        targetName: 'trusted-ch-4',
        structuralDamageOccurred: true,
      });
      assert.equal(harness.kicks.length, 0);

      // Non-trusted raider: 1 action does NOT trigger (default threshold is now 2)
      db.recordActionEvent({
        guildId: gId,
        actorId: raider.id,
        actorUsername: raider.user.username,
        actorIsBot: false,
        actionType: 'channel_delete',
        targetId: 'rc_1',
        targetName: 'raider-ch-1',
      });
      await memberModule.evaluateHumanDestructiveAction({
        guild: harness.guild,
        actorId: raider.id,
        actorUsername: raider.user.username,
        actionType: 'channel_delete',
        targetId: 'rc_1',
        targetName: 'raider-ch-1',
        structuralDamageOccurred: false,
      });
      assert.equal(harness.kicks.length, 0);

      // 2nd action triggers kick + owner DM + kicked_raiders record
      db.recordActionEvent({
        guildId: gId,
        actorId: raider.id,
        actorUsername: raider.user.username,
        actorIsBot: false,
        actionType: 'channel_delete',
        targetId: 'rc_2',
        targetName: 'raider-ch-2',
      });
      await memberModule.evaluateHumanDestructiveAction({
        guild: harness.guild,
        actorId: raider.id,
        actorUsername: raider.user.username,
        actionType: 'channel_delete',
        targetId: 'rc_2',
        targetName: 'raider-ch-2',
        structuralDamageOccurred: false,
      });
      assert.equal(harness.kicks.length, 1);
      assert.equal(harness.kicks[0]?.userId, raider.id);
      assert.ok(db.getPendingKickedRaider(gId, raider.id) !== null);

      // Rejoin triggers immediate auto-ban
      await memberModule.handleHumanMemberRejoin(harness.guild, raider.id, raider.user.username);
      assert.equal(harness.bans.length, 1);
      assert.equal(harness.bans[0]?.userId, raider.id);
      assert.equal(db.getPendingKickedRaider(gId, raider.id), null);
    } finally {
      db.close();
    }
  });

  it('still enforces destructive-action limit against trusted AND verified bots', async () => {
    const db = new RaidDatabase(':memory:');
    try {
      const harness = createFakeGuildHarness();
      const gId = harness.guild.id;
      const verifiedTrustedBot = addMockMember(harness, {
        id: 'bot_verified',
        username: 'big_verified_bot',
        bot: true,
        verifiedBot: true,
      });

      db.addTrustedEntity({
        guildId: gId,
        entityId: verifiedTrustedBot.id,
        entityType: 'bot',
        label: 'Big Verified Bot',
        addedById: harness.guild.ownerId,
        addedByUsername: 'king_owner',
      });

      const auditLogService = new AuditLogService(db);
      const snapshotService = new SnapshotService(db);
      const lockdown = new LockdownService(db, snapshotService, { dryRun: false });
      const botMonitor = new BotMonitorModule(db, auditLogService, lockdown);

      for (let i = 1; i <= 3; i += 1) {
        db.recordActionEvent({
          guildId: gId,
          actorId: verifiedTrustedBot.id,
          actorUsername: verifiedTrustedBot.user.username,
          actorIsBot: true,
          actionType: 'channel_delete',
          targetId: `c_${i}`,
          targetName: `chan-${i}`,
        });
        await botMonitor.recordAndEvaluateBotOrAdderAction({
          guild: harness.guild,
          actorId: verifiedTrustedBot.id,
          actorUsername: verifiedTrustedBot.user.username,
          actorIsBot: true,
          actionType: 'channel_delete',
          targetId: `c_${i}`,
          targetName: `chan-${i}`,
          isDestructive: true,
        });
      }

      assert.equal(harness.bans.some((b) => b.userId === verifiedTrustedBot.id), true);
      assert.equal(db.getLockdownState(gId)?.phase, 'LOCKED');
    } finally {
      db.close();
    }
  });

  it('bans a raiding bot even when the server is already in lockdown', async () => {
    const db = new RaidDatabase(':memory:');
    try {
      const harness = createFakeGuildHarness();
      const gId = harness.guild.id;
      const first = addMockMember(harness, { id: 'u_first_bot', username: 'first_bot', bot: true });
      const second = addMockMember(harness, { id: 'u_second_bot', username: 'second_bot', bot: true });
      const audit = new AuditLogService(db);
      const lockdown = new LockdownService(db, new SnapshotService(db), { dryRun: false });
      const monitor = new BotMonitorModule(db, audit, lockdown);
      const raid = async (botId: string, username: string) => {
        for (const n of [1, 2]) {
          const target = `${botId}-ch-${n}`;
          db.recordActionEvent({ guildId: gId, actorId: botId, actorUsername: username, actorIsBot: true, actionType: 'channel_delete', targetId: target, targetName: target });
          await monitor.recordAndEvaluateBotOrAdderAction({ guild: harness.guild, actorId: botId, actorUsername: username, actorIsBot: true, actionType: 'channel_delete', targetId: target, targetName: target, isDestructive: true });
        }
      };

      await raid(first.id, 'first_bot');
      assert.equal(db.getLockdownState(gId)?.phase, 'LOCKED');
      const incidentId = db.getLockdownState(gId)?.incidentId;

      await raid(second.id, 'second_bot');
      assert.deepEqual(harness.bans.map((b) => b.userId), [first.id, second.id]);
      assert.equal(db.getLockdownState(gId)?.incidentId, incidentId);
      assert.match(getEmbedText(harness.dms.at(-1)!), /Raiding Bot During Active Lockdown/);
    } finally {
      db.close();
    }
  });

  it('bans the user who added a raiding bot, but not trusted adders', async () => {
    for (const trusted of [false, true]) {
      resetOwnerDmThrottleForTests();
      const db = new RaidDatabase(':memory:');
      try {
        const harness = createFakeGuildHarness();
        const gId = harness.guild.id;
        const adder = addMockMember(harness, { id: 'u_adder', username: 'adder' });
        const bot = addMockMember(harness, { id: 'u_raid_bot', username: 'raid_bot', bot: true });
        if (trusted) {
          db.addTrustedEntity({ guildId: gId, entityId: adder.id, entityType: 'user', label: 'a', addedById: harness.guild.ownerId, addedByUsername: 'king_owner' });
        }
        harness.setAuditLogHandler((q) =>
          q.type === AuditLogEvent.BotAdd
            ? [{ id: '999000222', target: { id: bot.id }, executor: { id: adder.id, username: 'adder', bot: false, partial: false }, createdTimestamp: Date.now() - 86_400_000 }]
            : [],
        );
        const lockdown = new LockdownService(db, new SnapshotService(db), { dryRun: false });
        const monitor = new BotMonitorModule(db, new AuditLogService(db), lockdown, { dryRun: false });
        const raid = () =>
          monitor.recordAndEvaluateBotOrAdderAction({ guild: harness.guild, actorId: bot.id, actorUsername: 'raid_bot', actorIsBot: true, actionType: 'channel_create', targetId: 'c1', targetName: 'fucked-by-raiders', isDestructive: true, abusiveReason: 'Abusive channel' });

        await raid();
        await raid();

        assert.deepEqual(harness.bans.map((b) => b.userId), trusted ? [bot.id, bot.id] : [bot.id, adder.id, bot.id]);
        assert.equal(harness.dms.filter((d) => getEmbedText(d).includes('Raiding Bot Adder')).length, 1);
      } finally {
        db.close();
      }
    }
  });

  it('counts kicks and bans done by a bot and bans it', async () => {
    const db = new RaidDatabase(':memory:');
    const snapshotService = new SnapshotService(db);
    try {
      const harness = createFakeGuildHarness();
      const bot = addMockMember(harness, { id: 'u_ban_bot', username: 'ban_bot', bot: true });
      const client = Object.assign(new EventEmitter(), { user: harness.client.user });
      (harness.guild as unknown as { client: unknown }).client = client;
      harness.setAuditLogHandler((q) => {
        const executor = { id: bot.id, username: 'ban_bot', bot: true, partial: false };
        const targets = q.type === AuditLogEvent.MemberBanAdd ? ['v1', 'v2'] : q.type === AuditLogEvent.MemberKick ? ['v3'] : [];
        return targets.map((id) => ({ id: `77700${id.slice(1)}`, target: { id }, executor, createdTimestamp: Date.now() }));
      });
      registerDiscordEventHandlers({
        client: client as unknown as Client,
        db,
        snapshotService,
        auditLogService: new AuditLogService(db),
        lockdownService: new LockdownService(db, snapshotService, { dryRun: false }),
      });
      const emit = async (event: string, payload: unknown) => {
        await Promise.all(client.listeners(event).map((listener) => listener(payload)));
      };

      await emit(Events.GuildBanAdd, { guild: harness.guild, user: { id: 'v1', username: 'v1' } });
      assert.equal(harness.bans.length, 0);
      await emit(Events.GuildMemberRemove, { guild: harness.guild, id: 'v3', user: { username: 'v3' } });

      assert.equal(harness.bans[0]?.userId, bot.id);
      assert.equal(db.getLockdownState(harness.guild.id)?.phase, 'LOCKED');
    } finally {
      snapshotService.cancelScheduledLiveRefresh('100000000000000001');
      db.close();
    }
  });

  it('treats hyphenated channel names as abusive', () => {
    assert.equal(isAbusiveName('fucked-by-raiders'), true);
    assert.equal(isAbusiveName('general-chat'), false);
  });

  it('monitors both unverified bot and adder closely and reports to owner without auto-punishing adder', async () => {
    const db = new RaidDatabase(':memory:');
    try {
      const harness = createFakeGuildHarness();
      const adder = addMockMember(harness, { id: 'u_adder', username: 'mod_adder' });
      const unverifiedBot = addMockMember(harness, {
        id: '333333333333333333',
        username: 'sketchy_bot',
        bot: true,
        verifiedBot: false,
      });

      harness.auditLogQueue.push({
        type: AuditLogEvent.BotAdd,
        entries: [
          {
            id: '999000111',
            target: { id: unverifiedBot.id },
            executor: { id: adder.id, username: adder.user.username, bot: false, partial: false },
            createdTimestamp: Date.now(),
          },
        ],
      });

      const auditLogService = new AuditLogService(db);
      const snapshotService = new SnapshotService(db);
      const lockdown = new LockdownService(db, snapshotService, { dryRun: false });
      const botMonitor = new BotMonitorModule(db, auditLogService, lockdown, {
        advisoryLookup: async (p) => ({
          botId: p.botId,
          botUsername: p.botUsername,
          accountCreatedAt: '2026-12-10T00:00:00.000Z',
          accountAgeDays: 8,
          isNewBot: true,
          discordVerifiedFlag: false,
          inTrustedBotsList: false,
          advisoryOnlyNotice: 'ADVISORY ONLY',
          signals: {
            directoryMatches: [],
            mentionSourcesCount: 1,
            riskKeywordsNearTarget: ['raid'],
            pagesFetched: 1,
            pagesBlockedOrFailed: 0,
          },
          sources: [
            { source: 'Mock Search', ok: true, found: true, summary: '1 result found.' },
          ],
        }),
      });

      await botMonitor.handleBotJoin(unverifiedBot as unknown as GuildMember);
      assert.ok(db.getActiveMonitoredBotByActor(harness.guild.id, unverifiedBot.id) !== null);
      assert.ok(db.getActiveMonitoredBotByActor(harness.guild.id, adder.id) !== null);
      assert.match(getEmbedText(harness.dms[0]!), /Unverified/i);
      assert.match(getEmbedText(harness.dms[0]!), /risk keywords near bot name\/id: raid/i);

      // Adder performs actions — must report to owner DM, NEVER auto-ban/kick/strip adder
      await botMonitor.recordAndEvaluateBotOrAdderAction({
        guild: harness.guild,
        actorId: adder.id,
        actorUsername: adder.user.username,
        actorIsBot: false,
        actionType: 'role_update',
        targetId: 'r_test',
        targetName: 'Cadet',
        isDestructive: true,
      });
      await botMonitor.recordAndEvaluateBotOrAdderAction({
        guild: harness.guild,
        actorId: unverifiedBot.id,
        actorUsername: unverifiedBot.user.username,
        actorIsBot: true,
        actionType: 'channel_create',
        targetId: 'c_new',
        targetName: 'test-room',
        isDestructive: false,
      });

      await new Promise((resolve) => setImmediate(resolve));
      assert.equal(harness.bans.length, 0);
      assert.equal(harness.kicks.length, 0);
      assert.equal(harness.removedRoles.length, 0);
      assert.ok(harness.dms.some((d) => getEmbedText(d).includes('Monitored Bot Adder Activity')));
      assert.ok(harness.dms.some((d) => getEmbedText(d).includes('Monitored Unverified Bot Activity')));
    } finally {
      db.close();
    }
  });
});

describe('BRAF-RP Mock Flows: External & Guild-Installed Apps', () => {
  function makeAppMessage(params: {
    harness: FakeGuildHarness;
    channel: MockChannel;
    msgId: string;
    appId: string;
    appName: string;
    triggererId: string;
    triggererUsername: string;
    installKind: 'user_install' | 'guild_install';
    installerId?: string;
    commandName?: string;
    content?: string;
  }): Message {
    const owners: Record<string, string> =
      params.installKind === 'user_install'
        ? { [String(ApplicationIntegrationType.UserInstall)]: params.installerId ?? params.triggererId }
        : { [String(ApplicationIntegrationType.GuildInstall)]: params.harness.guild.id };

    return {
      id: params.msgId,
      guild: params.harness.guild,
      channel: params.channel,
      channelId: params.channel.id,
      client: params.harness.client,
      applicationId: params.appId,
      author: { id: params.appId, username: params.appName },
      content: params.content ?? 'spam flood payload',
      embeds: [],
      createdTimestamp: Date.now(),
      inGuild: () => true,
      interactionMetadata: {
        user: { id: params.triggererId, username: params.triggererUsername },
        authorizingIntegrationOwners: owners,
        commandName: params.commandName ?? 'flood',
      },
    } as unknown as Message;
  }

  it('user-installed same account bans single account without separate timeout', async () => {
    const db = new RaidDatabase(':memory:');
    try {
      const harness = createFakeGuildHarness();
      const ch = makeChannel('ch1', 'general', [], harness.events);
      harness.channels.set(ch.id, ch);
      const user = addMockMember(harness, { id: 'u_same', username: 'self_raider' });

      const mod = new ExternalAppModule(db, { dryRun: false, integrationRetryDelayMs: 0 });
      for (let i = 1; i <= 2; i += 1) {
        await mod.handleMessageCreate(
          makeAppMessage({
            harness,
            channel: ch,
            msgId: `m_${i}`,
            appId: 'app_spec',
            appName: 'SSPEC Obliterator',
            triggererId: user.id,
            triggererUsername: user.user.username,
            installKind: 'user_install',
            installerId: user.id,
            commandName: 'troll',
          }),
        );
      }

      assert.equal(harness.bans.length, 1);
      assert.equal(harness.bans[0]?.userId, user.id);
      assert.equal(harness.timeouts.length, 0);
      assert.equal(ch.deletedIds.length, 2);
      assert.equal(harness.dms.length, 1);
    } finally {
      db.close();
    }
  });

  it('user-installed different accounts bans triggerer and times out installer', async () => {
    const db = new RaidDatabase(':memory:');
    try {
      const harness = createFakeGuildHarness();
      const ch = makeChannel('ch1', 'general', [], harness.events);
      harness.channels.set(ch.id, ch);
      const installer = addMockMember(harness, { id: 'u_inst', username: 'app_installer' });
      const triggerer = addMockMember(harness, { id: 'u_trig', username: 'app_triggerer' });

      const mod = new ExternalAppModule(db, { dryRun: false, integrationRetryDelayMs: 0 });
      for (let i = 1; i <= 2; i += 1) {
        await mod.handleMessageCreate(
          makeAppMessage({
            harness,
            channel: ch,
            msgId: `m_${i}`,
            appId: 'app_spec',
            appName: 'SSPEC Obliterator',
            triggererId: triggerer.id,
            triggererUsername: triggerer.user.username,
            installKind: 'user_install',
            installerId: installer.id,
            commandName: 'flood',
          }),
        );
      }

      assert.equal(harness.bans.length, 1);
      assert.equal(harness.bans[0]?.userId, triggerer.id);
      assert.equal(harness.timeouts.length, 1);
      assert.equal(harness.timeouts[0]?.userId, installer.id);
      const dmText = getEmbedText(harness.dms[0]!);
      assert.match(dmText, /app_triggerer \(u_trig\)/);
      assert.match(dmText, /app_installer \(u_inst\)/);
    } finally {
      db.close();
    }
  });

  it('guild-installed app finds installer via IntegrationCreate retry, bans triggerer, and times out installer', async () => {
    const db = new RaidDatabase(':memory:');
    try {
      const harness = createFakeGuildHarness();
      const ch = makeChannel('ch1', 'general', [], harness.events);
      harness.channels.set(ch.id, ch);
      const installer = addMockMember(harness, { id: 'u_g_inst', username: 'guild_installer' });
      const triggerer = addMockMember(harness, { id: 'u_g_trig', username: 'guild_triggerer' });

      let attempts = 0;
      harness.setAuditLogHandler((q) => {
        if (q.type !== AuditLogEvent.IntegrationCreate) return [];
        attempts += 1;
        // Simulate audit log appearing on the 2nd attempt
        if (attempts < 2) return [];
        return [
          {
            id: '777001',
            target: { id: 'int_1', applicationId: 'app_guild_cmd', name: 'FloodCmds' },
            executor: { id: installer.id, username: installer.user.username, bot: false, partial: false },
            createdTimestamp: Date.now(),
          },
        ];
      });

      const auditLogService = new AuditLogService(db);
      const mod = new ExternalAppModule(db, {
        auditLogService,
        dryRun: false,
        integrationRetryAttempts: 3,
        integrationRetryDelayMs: 0,
      });

      for (let i = 1; i <= 2; i += 1) {
        await mod.handleMessageCreate(
          makeAppMessage({
            harness,
            channel: ch,
            msgId: `gm_${i}`,
            appId: 'app_guild_cmd',
            appName: 'FloodCmds',
            triggererId: triggerer.id,
            triggererUsername: triggerer.user.username,
            installKind: 'guild_install',
            commandName: 'flood',
          }),
        );
      }

      assert.equal(attempts, 2);
      assert.equal(harness.bans.length, 1);
      assert.equal(harness.bans[0]?.userId, triggerer.id);
      assert.equal(harness.timeouts.length, 1);
      assert.equal(harness.timeouts[0]?.userId, installer.id);
      assert.match(getEmbedText(harness.dms[0]!), /Guild-Installed App/);
    } finally {
      db.close();
    }
  });

  it('guild-installed app explicitly reports when installer cannot be found', async () => {
    const db = new RaidDatabase(':memory:');
    try {
      const harness = createFakeGuildHarness();
      const ch = makeChannel('ch1', 'general', [], harness.events);
      harness.channels.set(ch.id, ch);
      const triggerer = addMockMember(harness, { id: 'u_g_trig2', username: 'guild_triggerer2' });

      const auditLogService = new AuditLogService(db);
      const mod = new ExternalAppModule(db, {
        auditLogService,
        dryRun: false,
        integrationRetryAttempts: 2,
        integrationRetryDelayMs: 0,
      });

      for (let i = 1; i <= 2; i += 1) {
        await mod.handleMessageCreate(
          makeAppMessage({
            harness,
            channel: ch,
            msgId: `gm2_${i}`,
            appId: 'app_unknown_inst',
            appName: 'GhostApp',
            triggererId: triggerer.id,
            triggererUsername: triggerer.user.username,
            installKind: 'guild_install',
            commandName: 'troll',
          }),
        );
      }

      assert.equal(harness.bans.length, 1);
      assert.equal(harness.timeouts.length, 0);
      assert.match(getEmbedText(harness.dms[0]!), /NOT FOUND/i);
    } finally {
      db.close();
    }
  });

  it('DMs owner once when a new guild integration is installed and deduplicates repeats', async () => {
    const db = new RaidDatabase(':memory:');
    try {
      const harness = createFakeGuildHarness();
      const installer = addMockMember(harness, { id: 'u_admin', username: 'admin_installer' });

      harness.setAuditLogHandler((q) => {
        if (q.type !== AuditLogEvent.IntegrationCreate) return [];
        return [
          {
            id: '888001',
            target: { id: 'int_99', applicationId: 'app_99', name: 'NewCmdApp' },
            executor: { id: installer.id, username: installer.user.username, bot: false, partial: false },
            createdTimestamp: Date.now(),
          },
        ];
      });

      const auditLogService = new AuditLogService(db);
      const snapshotService = new SnapshotService(db);
      const lockdown = new LockdownService(db, snapshotService, { dryRun: false });
      const botMonitor = new BotMonitorModule(db, auditLogService, lockdown);

      await botMonitor.handleGuildIntegrationsUpdate(harness.guild);
      await botMonitor.handleGuildIntegrationsUpdate(harness.guild);

      assert.equal(harness.dms.length, 1);
      assert.match(getEmbedText(harness.dms[0]!), /New Server App \/ Integration Installed/);
      assert.match(getEmbedText(harness.dms[0]!), /admin_installer \(u_admin\)/);
      const cached = db.findGuildIntegrationInstaller(harness.guild.id, 'app_99');
      assert.equal(cached?.installerId, installer.id);
    } finally {
      db.close();
    }
  });
});

describe('BRAF-RP Mock Flows: Whole-Internet Advisory Lookup & SSRF Defenses', () => {
  it('extracts simple signals from arbitrary public HTTPS result pages with no AI summary', async () => {
    const publicDns: DnsLookupFn = async () => [{ address: '93.184.216.34', family: 4 }];
    const mockProvider: SearchProvider = {
      name: 'MockBrave',
      isConfigured: () => true,
      search: async () => [
        {
          title: 'ShadowNuke Bot review',
          url: 'https://some-random-forum.example/threads/shadownuke',
          snippet: 'Warning about ShadowNuke bot',
          provider: 'MockBrave',
        },
        {
          title: 'Top.gg Listing',
          url: 'https://top.gg/bot/444444444444444444',
          snippet: 'Directory entry for ShadowNuke',
          provider: 'MockBrave',
        },
      ],
    };

    const rawRequest: RawHttpsRequestFn = async ({ url }) => {
      if (url.hostname === 'some-random-forum.example') {
        return {
          status: 200,
          finalUrl: url.toString(),
          contentType: 'text/html; charset=utf-8',
          headers: { 'content-type': 'text/html; charset=utf-8' },
          bodyText: '<html><body><script>ignore()</script><p>Warning: ShadowNuke is a known token grabber and raid tool!</p></body></html>',
        };
      }
      return {
        status: 200,
        finalUrl: url.toString(),
        contentType: 'text/html',
        headers: { 'content-type': 'text/html' },
        bodyText: '<html><body><h1>444444444444444444</h1></body></html>',
      };
    };

    const report = await runAdvisoryBotLookup(
      {
        botId: '444444444444444444',
        botUsername: 'ShadowNuke',
        discordVerifiedFlag: false,
        inTrustedBotsList: false,
      },
      {
        providers: [mockProvider],
        skipDirectApis: true,
        fetchOptions: { dnsLookup: publicDns, rawRequest },
      },
    );

    assert.deepEqual(report.signals.directoryMatches, ['top.gg']);
    assert.equal(report.signals.pagesFetched, 2);
    assert.equal(report.signals.pagesBlockedOrFailed, 0);
    assert.equal(report.signals.mentionSourcesCount, 2);
    assert.ok(report.signals.riskKeywordsNearTarget.includes('token grabber'));
    assert.ok(report.signals.riskKeywordsNearTarget.includes('raid'));
    assert.match(report.advisoryOnlyNotice, /no AI summary/i);
  });

  it('handles all search providers failing cleanly without throwing', async () => {
    const failingProvider: SearchProvider = {
      name: 'FailingProvider',
      isConfigured: () => true,
      search: async () => {
        throw new Error('Upstream 503');
      },
    };
    const report = await runAdvisoryBotLookup(
      {
        botId: '444444444444444444',
        botUsername: 'UnknownBot',
        discordVerifiedFlag: false,
        inTrustedBotsList: false,
      },
      {
        providers: [failingProvider],
        skipDirectApis: true,
      },
    );
    assert.equal(report.sources.length, 1);
    assert.equal(report.sources[0]?.ok, false);
    assert.equal(report.signals.pagesFetched, 0);
  });

  it('blocks SSRF via DNS-to-private-IP, redirect-to-private-IP, redirect-to-HTTP, non-text content-type, and oversized body', async () => {
    // 1. Content-type helper
    assert.equal(isTextContentType('text/html; charset=utf-8'), true);
    assert.equal(isTextContentType('application/json'), true);
    assert.equal(isTextContentType('image/png'), false);
    assert.equal(isTextContentType('application/octet-stream'), false);

    // 2. DNS resolves to private IP
    await assert.rejects(() =>
      safeHttpsGet('https://rebind.attacker.example/page', {
        dnsLookup: async () => [{ address: '192.168.1.50', family: 4 }],
        rawRequest: async () => {
          throw new Error('Should not have connected');
        },
      }),
    );

    // 3. Redirect hop to cloud metadata IP
    await assert.rejects(
      () =>
        safeHttpsGet('https://public.example/start', {
          dnsLookup: async (host) =>
            host === 'public.example'
              ? [{ address: '93.184.216.34', family: 4 }]
              : [{ address: '169.254.169.254', family: 4 }],
          rawRequest: async ({ url }) => {
            if (url.hostname === 'public.example') {
              return {
                status: 302,
                finalUrl: url.toString(),
                contentType: 'text/plain',
                bodyText: '',
                headers: { location: 'https://169.254.169.254/latest/meta-data/' },
              };
            }
            throw new Error('Should not follow redirect to metadata IP');
          },
        }),
      /private\/internal/i,
    );

    // 4. Redirect hop to HTTP scheme
    await assert.rejects(
      () =>
        safeHttpsGet('https://public.example/start', {
          dnsLookup: async () => [{ address: '93.184.216.34', family: 4 }],
          rawRequest: async () => ({
            status: 301,
            finalUrl: 'https://public.example/start',
            contentType: 'text/plain',
            bodyText: '',
            headers: { location: 'http://public.example/insecure' },
          }),
        }),
      /non-HTTPS/i,
    );

    // 5. Redirect hop strips API key / Authorization headers
    const seenHeaders: Array<Record<string, string>> = [];
    const okRedirect = await safeHttpsGet('https://public.example/start', {
      headers: { Authorization: 'secret-token', 'X-Subscription-Token': 'brave-key' },
      dnsLookup: async () => [{ address: '93.184.216.34', family: 4 }],
      rawRequest: async ({ url, headers }) => {
        seenHeaders.push({ ...headers });
        if (url.pathname === '/start') {
          return {
            status: 302,
            finalUrl: url.toString(),
            contentType: 'text/plain',
            bodyText: '',
            headers: { location: 'https://other.example/final' },
          };
        }
        return {
          status: 200,
          finalUrl: url.toString(),
          contentType: 'text/plain',
          bodyText: 'ok',
          headers: { 'content-type': 'text/plain' },
        };
      },
    });
    assert.equal(okRedirect.status, 200);
    assert.equal(seenHeaders[1]?.['Authorization'], undefined);
    assert.equal(seenHeaders[1]?.['X-Subscription-Token'], undefined);
  });
});

describe('BRAF-RP Mock Flows: DRY_RUN=true Mode', () => {
  it('performs zero bans, kicks, timeouts, role removals, channel locks, or deletions while DMing [DRY RUN] plans', async () => {
    const db = new RaidDatabase(':memory:');
    try {
      const harness = createFakeGuildHarness();
      const ch = makeChannel('ch1', 'general', [], harness.events);
      harness.channels.set(ch.id, ch);
      const role = makeRole('r1', 'Member', 5);
      harness.roles.set(role.id, role);
      const userA = addMockMember(harness, { id: 'u_a', username: 'installer_a', roleIds: [role.id] });
      const userB = addMockMember(harness, { id: 'u_b', username: 'triggerer_b', roleIds: [role.id] });
      const badBot = addMockMember(harness, { id: 'b_bad', username: 'bad_bot', bot: true, roleIds: [role.id] });

      const snapshotService = new SnapshotService(db);
      const lockdown = new LockdownService(db, snapshotService, { dryRun: true });
      const extMod = new ExternalAppModule(db, { dryRun: true, integrationRetryDelayMs: 0 });
      const memMod = new MemberRaidModule(db, lockdown, { dryRun: true });

      // 1. External app raid in DRY_RUN
      for (let i = 1; i <= 2; i += 1) {
        await extMod.handleMessageCreate({
          id: `dm_${i}`,
          guild: harness.guild,
          channel: ch,
          channelId: ch.id,
          client: harness.client,
          applicationId: 'app_x',
          author: { id: 'app_x', username: 'FloodApp' },
          content: 'flood',
          embeds: [],
          createdTimestamp: Date.now(),
          inGuild: () => true,
          interactionMetadata: {
            user: { id: userB.id, username: userB.user.username },
            authorizingIntegrationOwners: { [String(ApplicationIntegrationType.UserInstall)]: userA.id },
            commandName: 'flood',
          },
        } as unknown as Message);
      }

      // 2. Member raid in DRY_RUN
      for (let i = 1; i <= 3; i += 1) {
        db.recordActionEvent({
          guildId: harness.guild.id,
          actorId: userB.id,
          actorUsername: userB.user.username,
          actorIsBot: false,
          actionType: 'channel_delete',
          targetId: `c_${i}`,
          targetName: `c-${i}`,
        });
      }
      await memMod.evaluateHumanDestructiveAction({
        guild: harness.guild,
        actorId: userB.id,
        actorUsername: userB.user.username,
        actionType: 'channel_delete',
        targetId: 'c_3',
        targetName: 'c-3',
        structuralDamageOccurred: true,
      });

      // 3. Direct lockdown in DRY_RUN
      await lockdown.activateLockdown({
        guild: harness.guild,
        reason: 'Dry run bot test',
        triggeredBy: { id: badBot.id, username: badBot.user.username },
        botToRemoveFirst: badBot as unknown as GuildMember,
      });

      assert.equal(harness.bans.length, 0);
      assert.equal(harness.kicks.length, 0);
      assert.equal(harness.timeouts.length, 0);
      assert.equal(harness.removedRoles.length, 0);
      assert.equal(ch.overwriteHistory.length, 0);
      assert.equal(ch.deletedIds.length, 0);
      assert.equal(harness.deletedChannels.length, 0);
      assert.equal(harness.deletedRoles.length, 0);
      assert.equal(db.getLockdownState(harness.guild.id), null);
      assert.ok(harness.dms.length >= 3);
      for (const dm of harness.dms) {
        assert.match(getEmbedText(dm), /\[DRY RUN\]/);
      }
    } finally {
      db.close();
    }
  });
});

describe('BRAF-RP Mock Flows: Administrator Timeout Fallback & Role Restore', () => {
  it('records full role list, strips removable roles, skips managed/booster roles, applies timeout, and restores via restoreSavedMemberRoles', async () => {
    const db = new RaidDatabase(':memory:');
    try {
      const harness = createFakeGuildHarness();
      const adminRole = makeRole('r_admin', 'Staff Admin', 30, {
        permissions: PermissionFlagsBits.Administrator,
      });
      const cadetRole = makeRole('r_cadet', 'Cadet', 10);
      const boosterRole = makeRole('r_boost', 'Server Booster', 15, {
        managed: true,
        tags: { premiumSubscriberRole: true },
      });
      harness.roles.set(adminRole.id, adminRole);
      harness.roles.set(cadetRole.id, cadetRole);
      harness.roles.set(boosterRole.id, boosterRole);

      const adminInstaller = addMockMember(harness, {
        id: 'u_admin_inst',
        username: 'admin_installer',
        roleIds: [adminRole.id, cadetRole.id, boosterRole.id],
      });
      const botMember = harness.members.get(harness.client.user!.id)!;

      // Verify target initially has Administrator via removable role
      assert.equal(adminInstaller.permissions.has(PermissionFlagsBits.Administrator), true);

      const res = await applyTimeoutWithAdminFallback({
        db,
        guild: harness.guild,
        botMember: botMember as unknown as GuildMember,
        target: adminInstaller as unknown as GuildMember,
        timeoutMinutes: 30,
        incidentId: 'INC-ADMIN-TMO',
        reason: 'External app raid installer',
        dryRun: false,
      });

      assert.equal(res.usedAdminFallback, true);
      assert.equal(res.timedOut, true);
      assert.ok(res.snapshotId !== null);
      assert.deepEqual([...res.removedRoleIds].sort(), [adminRole.id, cadetRole.id].sort());
      assert.ok(res.skippedRoles.some((r) => r.roleId === boosterRole.id));
      assert.equal(harness.timeouts.length, 1);
      assert.equal(harness.timeouts[0]?.userId, adminInstaller.id);
      assert.equal(adminInstaller.roles.cache.has(adminRole.id), false);
      assert.equal(adminInstaller.roles.cache.has(cadetRole.id), false);
      assert.equal(adminInstaller.roles.cache.has(boosterRole.id), true);

      // Verify snapshot saved BEFORE removal and owner received DM
      const savedSnap = db.getLatestMemberRoleSnapshot(harness.guild.id, adminInstaller.id, true);
      assert.ok(savedSnap !== null);
      assert.deepEqual([...savedSnap.originalRoleIds].sort(), [adminRole.id, cadetRole.id, boosterRole.id].sort());
      assert.match(getEmbedText(harness.dms[0]!), /Admin Timeout Fallback Executed/);
      assert.match(getEmbedText(harness.dms[0]!), /Server Booster/);

      // Restore recorded roles via /raidprotection restore-member-roles helper
      const ownerUser = { id: harness.guild.ownerId, username: 'king_owner' } as User;
      const restoreRes = await restoreSavedMemberRoles({
        db,
        guild: harness.guild,
        userId: adminInstaller.id,
        requestedBy: ownerUser,
        dryRun: false,
      });

      assert.equal(restoreRes.found, true);
      assert.deepEqual([...restoreRes.restoredRoleIds].sort(), [adminRole.id, cadetRole.id].sort());
      assert.equal(adminInstaller.roles.cache.has(adminRole.id), true);
      assert.equal(adminInstaller.roles.cache.has(cadetRole.id), true);
      assert.equal(db.getLatestMemberRoleSnapshot(harness.guild.id, adminInstaller.id, true), null);
    } finally {
      db.close();
    }
  });

  it('refuses admin timeout fallback on server owner or higher/equal roles and shows plan in DRY_RUN', async () => {
    const db = new RaidDatabase(':memory:');
    try {
      const harness = createFakeGuildHarness({ botTopPosition: 50 });
      const botMember = harness.members.get(harness.client.user!.id)!;
      const ownerMember = harness.members.get(harness.guild.ownerId)!;

      const ownerRes = await applyTimeoutWithAdminFallback({
        db,
        guild: harness.guild,
        botMember: botMember as unknown as GuildMember,
        target: ownerMember as unknown as GuildMember,
        timeoutMinutes: 15,
        incidentId: 'INC-OWNER',
        reason: 'Test owner block',
        dryRun: false,
      });
      assert.equal(ownerRes.timedOut, false);
      assert.equal(ownerRes.removedRoleIds.length, 0);
      assert.ok(ownerRes.failures.some((f) => /server owner/i.test(f.reason)));

      const higherAdmin = addMockMember(harness, {
        id: 'u_high',
        username: 'high_admin',
        highestPosOverride: 80,
        isAdmin: true,
      });
      const highRes = await applyTimeoutWithAdminFallback({
        db,
        guild: harness.guild,
        botMember: botMember as unknown as GuildMember,
        target: higherAdmin as unknown as GuildMember,
        timeoutMinutes: 15,
        incidentId: 'INC-HIGH',
        reason: 'Test hierarchy block',
        dryRun: false,
      });
      assert.equal(highRes.timedOut, false);
      assert.equal(highRes.removedRoleIds.length, 0);
      assert.ok(highRes.failures.some((f) => /Role hierarchy block/i.test(f.reason)));

      const adminRole = makeRole('r_adm_dry', 'DryAdmin', 20, {
        permissions: PermissionFlagsBits.Administrator,
      });
      harness.roles.set(adminRole.id, adminRole);
      const dryAdmin = addMockMember(harness, {
        id: 'u_dry_adm',
        username: 'dry_admin',
        roleIds: [adminRole.id],
      });
      const dryRes = await applyTimeoutWithAdminFallback({
        db,
        guild: harness.guild,
        botMember: botMember as unknown as GuildMember,
        target: dryAdmin as unknown as GuildMember,
        timeoutMinutes: 15,
        incidentId: 'INC-DRY',
        reason: 'Test dry run plan',
        dryRun: true,
      });
      assert.equal(dryRes.timedOut, false);
      assert.equal(dryRes.usedAdminFallback, true);
      assert.equal(dryRes.removedRoleIds.length, 0);
      assert.equal(harness.removedRoles.length, 0);
      assert.equal(harness.timeouts.length, 0);
      assert.equal(db.getLatestMemberRoleSnapshot(harness.guild.id, dryAdmin.id, false), null);
      assert.match(getEmbedText(harness.dms[0]!), /\[DRY RUN\] Admin Timeout Fallback Plan/);
    } finally {
      db.close();
    }
  });
});

describe('BRAF-RP Mock Flows: Tombstones, Pre-Trigger Snapshot Gap, ID Remapping & Edit Reverts', () => {
  it('recovers two channels deleted before threshold trigger, recreates deleted role with old->new ID mapping, and reverts renamed channel/role/server', async () => {
    const db = new RaidDatabase(':memory:');
    try {
      const harness = createFakeGuildHarness();
      const gId = harness.guild.id;

      const squadRole = makeRole('r_squad', 'Alpha Squad', 15, {
        permissions: PermissionFlagsBits.ViewChannel | PermissionFlagsBits.SendMessages,
        hoist: true,
        color: 0x112233,
      });
      const editRole = makeRole('r_edit', 'Original Role', 12, {
        permissions: PermissionFlagsBits.ViewChannel,
      });
      harness.roles.set(squadRole.id, squadRole);
      harness.roles.set(editRole.id, editRole);

      const customAllow = PermissionFlagsBits.ViewChannel | PermissionFlagsBits.SendMessages;
      const customDeny = PermissionFlagsBits.ManageWebhooks;
      const chPre1 = makeChannel(
        'ch_pre_1',
        'orders',
        [makeOverwrite(squadRole.id, OverwriteType.Role, customAllow, customDeny)],
        harness.events,
      );
      chPre1.topic = 'Official orders';
      const chPre2 = makeChannel('ch_pre_2', 'briefing', [], harness.events);
      chPre2.topic = 'Daily briefing';
      const chRenamed = makeChannel('ch_renamed', 'headquarters', [], harness.events);
      chRenamed.topic = 'HQ Topic';

      harness.channels.set(chPre1.id, chPre1);
      harness.channels.set(chPre2.id, chPre2);
      harness.channels.set(chRenamed.id, chRenamed);

      const soldier = addMockMember(harness, {
        id: 'u_soldier',
        username: 'private_jones',
        roleIds: [squadRole.id, editRole.id],
      });
      const badBot = addMockMember(harness, {
        id: 'b_nuke',
        username: 'nuke_bot',
        bot: true,
      });

      const snapshotService = new SnapshotService(db);
      // Capture healthy baseline BEFORE any destructive actions
      await snapshotService.captureSnapshot(harness.guild, 'LIVE');
      const windowStartMs = Date.now();

      // 1. TWO channels deleted BEFORE threshold trigger (with tombstones recorded on delete)
      snapshotService.recordTombstone({
        guildId: gId,
        entityType: 'channel',
        entityId: chPre1.id,
        entityName: chPre1.name,
        eventType: 'delete',
        state: snapshotService.serializeChannel(chPre1 as unknown as Guild['channels']['cache'] extends Map<string, infer T> ? T : never),
        occurredAt: windowStartMs + 10,
      });
      harness.channels.delete(chPre1.id);

      snapshotService.recordTombstone({
        guildId: gId,
        entityType: 'channel',
        entityId: chPre2.id,
        entityName: chPre2.name,
        eventType: 'delete',
        state: snapshotService.serializeChannel(chPre2 as unknown as Guild['channels']['cache'] extends Map<string, infer T> ? T : never),
        occurredAt: windowStartMs + 20,
      });
      harness.channels.delete(chPre2.id);

      // 2. Role deleted during incident window
      snapshotService.recordTombstone({
        guildId: gId,
        entityType: 'role',
        entityId: squadRole.id,
        entityName: squadRole.name,
        eventType: 'delete',
        state: snapshotService.serializeRole(squadRole as unknown as Role),
        occurredAt: windowStartMs + 30,
      });
      harness.roles.delete(squadRole.id);
      soldier.roles.cache.delete(squadRole.id);

      // 3. Channel, role, and guild settings renamed during incident window
      snapshotService.recordTombstone({
        guildId: gId,
        entityType: 'channel',
        entityId: chRenamed.id,
        entityName: chRenamed.name,
        eventType: 'update',
        state: snapshotService.serializeChannel(chRenamed as unknown as Guild['channels']['cache'] extends Map<string, infer T> ? T : never),
        occurredAt: windowStartMs + 40,
      });
      await chRenamed.edit({ name: 'hacked-channel', topic: 'Owned' });

      snapshotService.recordTombstone({
        guildId: gId,
        entityType: 'role',
        entityId: editRole.id,
        entityName: editRole.name,
        eventType: 'update',
        state: snapshotService.serializeRole(editRole as unknown as Role),
        occurredAt: windowStartMs + 50,
      });
      await editRole.edit({ name: 'Hacked Role', permissions: PermissionFlagsBits.Administrator });

      snapshotService.recordTombstone({
        guildId: gId,
        entityType: 'guild',
        entityId: gId,
        entityName: harness.guild.name,
        eventType: 'update',
        state: snapshotService.serializeGuildSettings(harness.guild),
        occurredAt: windowStartMs + 60,
      });
      (harness.guild as unknown as { name: string }).name = 'Nuked Server';

      // Trigger lockdown with incidentWindowStartMs pointing to first destructive action
      const lockdown = new LockdownService(db, snapshotService, { dryRun: false });
      await lockdown.activateLockdown({
        guild: harness.guild,
        reason: 'Bot nuke after 2 pre-deletes and renames',
        triggeredBy: { id: badBot.id, username: badBot.user.username },
        botToRemoveFirst: badBot as unknown as GuildMember,
        incidentWindowStartMs: windowStartMs,
      });

      const lockdownState = db.getLockdownState(gId)!;
      assert.ok(lockdownState.frozenSnapshotId !== null);
      const frozen = db.getSnapshotById(lockdownState.frozenSnapshotId)!;
      assert.ok(frozen.channels.some((c) => c.channelId === 'ch_pre_1'));
      assert.ok(frozen.channels.some((c) => c.channelId === 'ch_pre_2'));
      assert.ok(frozen.roles.some((r) => r.roleId === 'r_squad'));

      // Unlock and verify recreation, ID remapping, member role restoration, and edit reverts
      const ownerUser = { id: harness.guild.ownerId, username: 'king_owner' } as User;
      const unlockRes = await lockdown.unlockServer(harness.guild, ownerUser);

      assert.equal(unlockRes.rolesRecreated, 1);
      assert.equal(unlockRes.channelsRecreated, 2);
      assert.equal(unlockRes.guildSettingsReverted, true);
      assert.ok(unlockRes.entitiesReverted >= 2);

      // Verify entity_id_map recorded oldId -> newId for recreated role and channels
      const roleMap = new Map(
        db.getEntityIdMappings(gId, lockdownState.incidentId, 'role').map((m) => [m.oldId, m.newId]),
      );
      const newSquadRoleId = roleMap.get(squadRole.id);
      assert.ok(newSquadRoleId && newSquadRoleId !== squadRole.id);

      const chMap = new Map(
        db.getEntityIdMappings(gId, lockdownState.incidentId, 'channel').map((m) => [m.oldId, m.newId]),
      );
      const newCh1Id = chMap.get(chPre1.id)!;
      const newCh2Id = chMap.get(chPre2.id)!;
      assert.ok(newCh1Id && newCh2Id);

      // Recreated #orders must have custom overwrite remapped to the NEW recreated role ID
      const recreatedCh1 = harness.channels.get(newCh1Id)!;
      assert.equal(recreatedCh1.name, 'orders');
      assert.equal(recreatedCh1.topic, 'Official orders');
      const remappedOw = recreatedCh1.permissionOverwrites.cache.get(newSquadRoleId);
      assert.ok(remappedOw, 'Recreated channel overwrite should reference the remapped new role ID');
      assert.equal(remappedOw.allow.bitfield, customAllow);
      assert.equal(remappedOw.deny.bitfield, customDeny);

      // Soldier must receive recreated role back via ID map
      assert.equal(soldier.roles.cache.has(newSquadRoleId), true);

      // Renamed channel, role, and guild name must revert to original values
      assert.equal(chRenamed.name, 'headquarters');
      assert.equal(chRenamed.topic, 'HQ Topic');
      assert.equal(editRole.name, 'Original Role');
      assert.equal(editRole.permissions.bitfield, PermissionFlagsBits.ViewChannel);
      assert.equal(harness.guild.name, 'BRAF Test HQ');
    } finally {
      db.close();
    }
  });

  it('enforces a minimum 24-hour retention floor when pruning tombstones', () => {
    const db = new RaidDatabase(':memory:');
    try {
      const now = Date.now();
      // 23 hours old — MUST be kept
      db.recordTombstone({
        guildId: 'g1',
        entityType: 'channel',
        entityId: 'c_recent',
        entityName: 'recent',
        eventType: 'delete',
        state: {
          channelId: 'c_recent',
          name: 'recent',
          type: ChannelType.GuildText,
          parentId: null,
          position: 0,
          topic: null,
          nsfw: false,
          rateLimitPerUser: 0,
          bitrate: null,
          userLimit: null,
          overwrites: [],
        },
        occurredAt: now - 23 * 60 * 60 * 1000,
      });
      // 25 hours old — eligible for pruning
      db.recordTombstone({
        guildId: 'g1',
        entityType: 'channel',
        entityId: 'c_old',
        entityName: 'old',
        eventType: 'delete',
        state: {
          channelId: 'c_old',
          name: 'old',
          type: ChannelType.GuildText,
          parentId: null,
          position: 0,
          topic: null,
          nsfw: false,
          rateLimitPerUser: 0,
          bitrate: null,
          userLimit: null,
          overwrites: [],
        },
        occurredAt: now - 25 * 60 * 60 * 1000,
      });

      // Even if caller passes a tiny retention (e.g. 1000ms), floor MUST remain 24h
      const deleted = db.pruneExpiredTombstones(1_000, now);
      assert.equal(deleted, 1);

      const remaining = db.getTombstonesSince('g1', now - 48 * 60 * 60 * 1000);
      assert.equal(remaining.length, 1);
      assert.equal(remaining[0]?.entityId, 'c_recent');
    } finally {
      db.close();
    }
  });
});

describe('BRAF-RP Mock Flows: Module 3 Member Raid Lockdown, Role Stripping & Audit Retry', () => {
  it('locks all channels and strips all removable roles from every member & bot when a human raider mixes deletes and renames (even if final event sets structuralDamageOccurred=false)', async () => {
    const db = new RaidDatabase(':memory:');
    try {
      const harness = createFakeGuildHarness();
      const gId = harness.guild.id;

      const trooperRole = makeRole('r_m3_trooper', 'Trooper', 10);
      const staffRole = makeRole('r_m3_staff', 'Staff', 20);
      harness.roles.set(trooperRole.id, trooperRole);
      harness.roles.set(staffRole.id, staffRole);

      const ch1 = makeChannel('ch_m3_1', 'general', [], harness.events);
      const ch2 = makeChannel('ch_m3_2', 'announcements', [], harness.events);
      harness.channels.set(ch1.id, ch1);
      harness.channels.set(ch2.id, ch2);

      const raider = addMockMember(harness, {
        id: 'u_m3_raider',
        username: 'rogue_player',
        roleIds: [staffRole.id],
      });
      const innocentHuman = addMockMember(harness, {
        id: 'u_m3_innocent',
        username: 'innocent_trooper',
        roleIds: [trooperRole.id, staffRole.id],
      });
      const helperBot = addMockMember(harness, {
        id: 'b_m3_helper',
        username: 'helper_bot',
        bot: true,
        roleIds: [trooperRole.id],
      });

      const snapshotService = new SnapshotService(db);
      await snapshotService.captureSnapshot(harness.guild, 'LIVE');

      const lockdown = new LockdownService(db, snapshotService, { dryRun: false });
      const memberModule = new MemberRaidModule(db, lockdown, { dryRun: false });

      // Action 1: channel_delete
      db.recordActionEvent({
        guildId: gId,
        actorId: raider.id,
        actorUsername: raider.user.username,
        actorIsBot: false,
        actionType: 'channel_delete',
        targetId: 'gone_1',
        targetName: 'deleted-ch',
      });
      await memberModule.evaluateHumanDestructiveAction({
        guild: harness.guild,
        actorId: raider.id,
        actorUsername: raider.user.username,
        actionType: 'channel_delete',
        targetId: 'gone_1',
        targetName: 'deleted-ch',
        structuralDamageOccurred: true,
      });

      // Action 2: guild_update
      db.recordActionEvent({
        guildId: gId,
        actorId: raider.id,
        actorUsername: raider.user.username,
        actorIsBot: false,
        actionType: 'guild_update',
        targetId: gId,
        targetName: 'Nuked HQ',
      });
      await memberModule.evaluateHumanDestructiveAction({
        guild: harness.guild,
        actorId: raider.id,
        actorUsername: raider.user.username,
        actionType: 'guild_update',
        targetId: gId,
        targetName: 'Nuked HQ',
        structuralDamageOccurred: true,
      });

      // Action 3: role_update rename passing structuralDamageOccurred=false
      db.recordActionEvent({
        guildId: gId,
        actorId: raider.id,
        actorUsername: raider.user.username,
        actorIsBot: false,
        actionType: 'role_update',
        targetId: trooperRole.id,
        targetName: 'Renamed',
      });
      await memberModule.evaluateHumanDestructiveAction({
        guild: harness.guild,
        actorId: raider.id,
        actorUsername: raider.user.username,
        actionType: 'role_update',
        targetId: trooperRole.id,
        targetName: 'Renamed',
        structuralDamageOccurred: false,
      });

      // Raider must be kicked
      assert.equal(harness.kicks.length, 1);
      assert.equal(harness.kicks[0]?.userId, raider.id);

      // Server MUST be LOCKED
      assert.equal(db.getLockdownState(gId)?.phase, 'LOCKED');
      assert.equal(
        ch1.permissionOverwrites.cache.get(gId)?.deny.has(PermissionFlagsBits.SendMessages),
        true,
      );
      assert.equal(
        ch2.permissionOverwrites.cache.get(gId)?.deny.has(PermissionFlagsBits.SendMessages),
        true,
      );

      // ALL removable roles MUST be stripped from ALL members (humans & bots alike)
      assert.equal(innocentHuman.roles.cache.has(trooperRole.id), false);
      assert.equal(innocentHuman.roles.cache.has(staffRole.id), false);
      assert.equal(helperBot.roles.cache.has(trooperRole.id), false);
      assert.equal(raider.roles.cache.has(staffRole.id), false);
    } finally {
      db.close();
    }
  });

  it('retries Discord audit log lookup when entry propagates on a subsequent attempt', async () => {
    const db = new RaidDatabase(':memory:');
    try {
      const harness = createFakeGuildHarness();
      const raider = addMockMember(harness, { id: 'u_lag_raider', username: 'lag_raider' });

      let attempts = 0;
      harness.setAuditLogHandler((q) => {
        if (q.type !== AuditLogEvent.ChannelDelete) return [];
        attempts += 1;
        if (attempts < 2) return [];
        return [
          {
            id: '555000111',
            target: { id: 'ch_deleted_lag' },
            executor: { id: raider.id, username: raider.user.username, bot: false, partial: false },
            createdTimestamp: Date.now(),
          },
        ];
      });

      const auditLogService = new AuditLogService(db);
      const actor = await auditLogService.findActorForEvent({
        guild: harness.guild,
        action: AuditLogEvent.ChannelDelete,
        targetId: 'ch_deleted_lag',
        retryAttempts: 3,
        retryDelayMs: 0,
      });

      assert.equal(attempts, 2);
      assert.equal(actor?.executorId, raider.id);
      assert.equal(actor?.executorUsername, 'lag_raider');
    } finally {
      db.close();
    }
  });

  it('falls back to per-role removal during lockdown when batch role strip fails', async () => {
    const db = new RaidDatabase(':memory:');
    try {
      const harness = createFakeGuildHarness();
      const rGood = makeRole('r_good', 'Good Role', 10);
      const rBlocked = makeRole('r_blocked', 'Blocked Role', 12);
      harness.roles.set(rGood.id, rGood);
      harness.roles.set(rBlocked.id, rBlocked);

      const ch = makeChannel('ch_fb', 'general', [], harness.events);
      harness.channels.set(ch.id, ch);

      const member = addMockMember(harness, {
        id: 'u_fb_member',
        username: 'partial_strip_member',
        roleIds: [rGood.id, rBlocked.id],
      });

      // Override remove: fail when batching or removing rBlocked, succeed for rGood alone
      member.roles.remove = async (ids: string[]) => {
        if (ids.includes(rBlocked.id)) {
          throw new Error('Mock role blocked');
        }
        for (const id of ids) {
          member.roles.cache.delete(id);
        }
        harness.removedRoles.push({ userId: member.id, roleIds: [...ids] });
        return member;
      };

      const snapshotService = new SnapshotService(db);
      await snapshotService.captureSnapshot(harness.guild, 'LIVE');

      const lockdown = new LockdownService(db, snapshotService, { dryRun: false });
      const res = await lockdown.activateLockdown({
        guild: harness.guild,
        reason: 'Test per-role fallback',
        triggeredBy: { id: 'u_trigger', username: 'raider' },
      });

      // rGood MUST still be removed even though rBlocked failed!
      assert.equal(member.roles.cache.has(rGood.id), false);
      assert.equal(member.roles.cache.has(rBlocked.id), true);
      assert.equal(db.getLockdownState(harness.guild.id)?.phase, 'LOCKED');
      assert.ok(res.failures.some((f) => f.action === 'strip_roles' && f.reason.includes(rBlocked.id)));
    } finally {
      db.close();
    }
  });

  it('falls back to guild.members.cache and still locks server + strips all roles when guild.members.fetch() fails', async () => {
    const db = new RaidDatabase(':memory:');
    try {
      const harness = createFakeGuildHarness();
      const gId = harness.guild.id;
      const role = makeRole('r_cache_fb', 'Officer', 15);
      harness.roles.set(role.id, role);
      const ch = makeChannel('ch_cache_fb', 'general', [], harness.events);
      harness.channels.set(ch.id, ch);
      const member = addMockMember(harness, {
        id: 'u_cache_fb',
        username: 'cached_member',
        roleIds: [role.id],
      });

      const snapshotService = new SnapshotService(db);
      await snapshotService.captureSnapshot(harness.guild, 'LIVE');

      // Simulate Discord Gateway Opcode 8 failure ("Members didn't arrive in time.") on full-guild fetch
      const origFetch = harness.guild.members.fetch;
      harness.guild.members.fetch = (async (arg?: string | { user: string; force?: boolean }) => {
        if (!arg) {
          throw new Error("Members didn't arrive in time.");
        }
        return origFetch(arg as string);
      }) as typeof harness.guild.members.fetch;

      const lockdown = new LockdownService(db, snapshotService, { dryRun: false });
      const res = await lockdown.activateLockdown({
        guild: harness.guild,
        reason: 'Member raid during Opcode 8 timeout',
        triggeredBy: { id: 'u_raider', username: 'raider' },
      });

      assert.equal(db.getLockdownState(gId)?.phase, 'LOCKED');
      assert.equal(res.channelsLocked, 1);
      assert.equal(
        ch.permissionOverwrites.cache.get(gId)?.deny.has(PermissionFlagsBits.SendMessages),
        true,
      );
      assert.equal(member.roles.cache.has(role.id), false);
      assert.equal(res.membersStripped, 1);
    } finally {
      db.close();
    }
  });

  it('kicks raider, DMs owner, and auto-bans on rejoin after 2 kicks/bans in 60 seconds', async () => {
    const db = new RaidDatabase(':memory:');
    try {
      const harness = createFakeGuildHarness();
      const gId = harness.guild.id;
      const raider = addMockMember(harness, {
        id: 'u_mass_mod',
        username: 'mass_kicker',
      });

      const snapshotService = new SnapshotService(db);
      const lockdown = new LockdownService(db, snapshotService, { dryRun: false });
      const memberModule = new MemberRaidModule(db, lockdown, { dryRun: false });

      // Action 1: kick 1 player -> should NOT trigger yet
      db.recordActionEvent({
        guildId: gId,
        actorId: raider.id,
        actorUsername: raider.user.username,
        actorIsBot: false,
        actionType: 'member_kick',
        targetId: 'victim_1',
        targetName: 'trooper_one',
        auditLogId: 'audit_mod_1',
      });
      await memberModule.evaluateHumanMassModerationAction({
        guild: harness.guild,
        actorId: raider.id,
        actorUsername: raider.user.username,
        actionType: 'member_kick',
        targetId: 'victim_1',
        targetName: 'trooper_one',
      });
      assert.equal(harness.kicks.length, 0);

      // Duplicate audit log entry -> must be ignored so count stays 1
      db.recordActionEvent({
        guildId: gId,
        actorId: raider.id,
        actorUsername: raider.user.username,
        actorIsBot: false,
        actionType: 'member_kick',
        targetId: 'victim_1',
        targetName: 'trooper_one',
        auditLogId: 'audit_mod_1',
      });
      await memberModule.evaluateHumanMassModerationAction({
        guild: harness.guild,
        actorId: raider.id,
        actorUsername: raider.user.username,
        actionType: 'member_kick',
        targetId: 'victim_1',
        targetName: 'trooper_one',
      });
      assert.equal(harness.kicks.length, 0);

      // Action 2: ban a second player within 60s -> MUST kick raider, DM owner, and arm rejoin auto-ban
      db.recordActionEvent({
        guildId: gId,
        actorId: raider.id,
        actorUsername: raider.user.username,
        actorIsBot: false,
        actionType: 'member_ban',
        targetId: 'victim_2',
        targetName: 'trooper_two',
        auditLogId: 'audit_mod_2',
      });
      await memberModule.evaluateHumanMassModerationAction({
        guild: harness.guild,
        actorId: raider.id,
        actorUsername: raider.user.username,
        actionType: 'member_ban',
        targetId: 'victim_2',
        targetName: 'trooper_two',
      });

      assert.equal(harness.kicks.length, 1);
      assert.equal(harness.kicks[0]?.userId, raider.id);
      assert.ok(db.getPendingKickedRaider(gId, raider.id) !== null);
      assert.ok(
        harness.dms.some((dm) => getEmbedText(dm).includes('Mass Kick/Ban Raid Detected')),
      );

      // Rejoin -> MUST auto-ban immediately
      await memberModule.handleHumanMemberRejoin(harness.guild, raider.id, raider.user.username);
      assert.equal(harness.bans.length, 1);
      assert.equal(harness.bans[0]?.userId, raider.id);
      assert.equal(db.getPendingKickedRaider(gId, raider.id), null);
    } finally {
      db.close();
    }
  });

  it('triggers member raid kick & lockdown on 2 destructive actions (lowered from 3)', async () => {
    const db = new RaidDatabase(':memory:');
    try {
      const harness = createFakeGuildHarness();
      const gId = harness.guild.id;
      const role = makeRole('r_2att', 'Trooper', 10);
      harness.roles.set(role.id, role);
      const ch = makeChannel('ch_2att', 'ops', [], harness.events);
      harness.channels.set(ch.id, ch);
      const raider = addMockMember(harness, {
        id: 'u_2att_raider',
        username: 'fast_nuker',
        roleIds: [role.id],
      });

      const snapshotService = new SnapshotService(db);
      await snapshotService.captureSnapshot(harness.guild, 'LIVE');
      const lockdown = new LockdownService(db, snapshotService, { dryRun: false });
      const memberModule = new MemberRaidModule(db, lockdown, { dryRun: false });

      // Action 1: channel_delete -> no kick yet
      db.recordActionEvent({
        guildId: gId,
        actorId: raider.id,
        actorUsername: raider.user.username,
        actorIsBot: false,
        actionType: 'channel_delete',
        targetId: 'gone_ch_1',
        targetName: 'deleted-ops',
        auditLogId: 'audit_2att_1',
      });
      await memberModule.evaluateHumanDestructiveAction({
        guild: harness.guild,
        actorId: raider.id,
        actorUsername: raider.user.username,
        actionType: 'channel_delete',
        targetId: 'gone_ch_1',
        targetName: 'deleted-ops',
        structuralDamageOccurred: true,
      });
      assert.equal(harness.kicks.length, 0);
      assert.equal(db.getLockdownState(gId), null);

      // Action 2: role_update (permission change) -> MUST kick + lock server + strip roles
      db.recordActionEvent({
        guildId: gId,
        actorId: raider.id,
        actorUsername: raider.user.username,
        actorIsBot: false,
        actionType: 'role_update',
        targetId: role.id,
        targetName: role.name,
        auditLogId: 'audit_2att_2',
      });
      await memberModule.evaluateHumanDestructiveAction({
        guild: harness.guild,
        actorId: raider.id,
        actorUsername: raider.user.username,
        actionType: 'role_update',
        targetId: role.id,
        targetName: role.name,
        structuralDamageOccurred: true,
      });
      assert.equal(harness.kicks.length, 1);
      assert.equal(db.getLockdownState(gId)?.phase, 'LOCKED');
      assert.equal(raider.roles.cache.has(role.id), false);
    } finally {
      db.close();
    }
  });

  it('throttles LIVE guild.members.fetch() calls and backs off cleanly on opcode 8 rate limits', async () => {
    const db = new RaidDatabase(':memory:');
    try {
      const harness = createFakeGuildHarness();
      addMockMember(harness, { id: 'u_op8_1', username: 'member_one' });

      let fetchCalls = 0;
      const origFetch = harness.guild.members.fetch;
      harness.guild.members.fetch = (async (arg?: string | { user: string; force?: boolean }) => {
        if (!arg) {
          fetchCalls += 1;
        }
        return origFetch(arg as string);
      }) as typeof harness.guild.members.fetch;

      const snapshotService = new SnapshotService(db);
      await snapshotService.captureSnapshot(harness.guild, 'LIVE');
      await snapshotService.captureSnapshot(harness.guild, 'LIVE');
      await snapshotService.captureSnapshot(harness.guild, 'LIVE');
      // Only the initial LIVE capture should invoke full-guild Opcode 8 fetch
      assert.equal(fetchCalls, 1);

      // Simulate opcode 8 rate limit on a MANUAL capture -> should back off without throwing
      harness.guild.members.fetch = (async () => {
        fetchCalls += 1;
        throw new Error('Request with opcode 8 was rate limited. Retry after 26.299 seconds.');
      }) as typeof harness.guild.members.fetch;

      const manual1 = await snapshotService.captureSnapshot(harness.guild, 'MANUAL');
      assert.equal(manual1.members.length >= 1, true);
      assert.equal(fetchCalls, 2);

      // Next MANUAL capture inside cooldown window MUST skip opcode 8 fetch completely
      await snapshotService.captureSnapshot(harness.guild, 'MANUAL');
      assert.equal(fetchCalls, 2);
    } finally {
      db.close();
    }
  });

  it('catches distinct follow-up webhook bursts from an external app even when interactionMetadata is omitted', async () => {
    const db = new RaidDatabase(':memory:');
    try {
      const harness = createFakeGuildHarness();
      const ch = makeChannel('ch_ext_roast', 'operation-notices', [], harness.events);
      harness.channels.set(ch.id, ch);
      const raider = addMockMember(harness, { id: 'u_roast_raider', username: 'roast_spammer' });

      const extModule = new ExternalAppModule(db, { dryRun: false });
      const now = Date.now();

      // First message includes interactionMetadata (e.g. "hi" from /roastuser)
      await extModule.handleMessageCreate({
        id: 'm_roast_1',
        channelId: ch.id,
        channel: ch,
        guild: harness.guild,
        inGuild: () => true,
        client: harness.client,
        webhookId: 'wh_1',
        applicationId: '1570743807081980025',
        author: { id: '1570743807081980025', username: 'S.S.P.E.C Obliterator', bot: true },
        content: 'hi',
        embeds: [],
        createdTimestamp: now,
        interactionMetadata: {
          user: { id: raider.id, username: raider.user.username },
          authorizingIntegrationOwners: {
            [ApplicationIntegrationType.UserInstall]: raider.id,
          },
        },
      } as unknown as Message);

      // Next 4 distinct roast messages omit interactionMetadata (replied to deleted original message)
      const roasts = [
        '@Ansh9534 If common sense was money you would be broke',
        '@Ansh9534 Anything is better than being you',
        '@Ansh9534 Certified clown',
        '@Ansh9534 Your brain offline',
      ];
      for (let i = 0; i < roasts.length; i += 1) {
        await extModule.handleMessageCreate({
          id: `m_roast_${i + 2}`,
          channelId: ch.id,
          channel: ch,
          guild: harness.guild,
          inGuild: () => true,
          client: harness.client,
          webhookId: 'wh_1',
          applicationId: '1570743807081980025',
          author: { id: '1570743807081980025', username: 'S.S.P.E.C Obliterator', bot: true },
          content: roasts[i],
          embeds: [],
          createdTimestamp: now + (i + 1) * 500,
          interactionMetadata: null,
        } as unknown as Message);
      }

      // Triggerer must be banned, spam messages deleted, and owner notified
      assert.equal(harness.bans.length, 1);
      assert.equal(harness.bans[0]?.userId, raider.id);
      assert.ok(ch.deletedIds.length >= 4);
      assert.ok(harness.dms.some((dm) => getEmbedText(dm).includes('S.S.P.E.C Obliterator')));
    } finally {
      db.close();
    }
  });

  it('coalesces concurrent multi-type audit log lookups into a single unfiltered REST call', async () => {
    const db = new RaidDatabase(':memory:');
    try {
      const harness = createFakeGuildHarness();
      const now = Date.now();
      let fetchCount = 0;

      harness.setAuditLogHandler(() => {
        fetchCount += 1;
        return [
          {
            id: '8001',
            action: AuditLogEvent.ChannelDelete,
            target: { id: 'ch_1' },
            executor: { id: 'bot_nuker', username: 'nuker', bot: true, partial: false },
            createdTimestamp: now,
          },
          {
            id: '8002',
            action: AuditLogEvent.RoleDelete,
            target: { id: 'r_1' },
            executor: { id: 'bot_nuker', username: 'nuker', bot: true, partial: false },
            createdTimestamp: now,
          },
          {
            id: '8003',
            action: AuditLogEvent.ChannelOverwriteUpdate,
            target: { id: 'ch_2' },
            executor: { id: 'bot_nuker', username: 'nuker', bot: true, partial: false },
            createdTimestamp: now,
          },
          {
            id: '8004',
            action: AuditLogEvent.GuildUpdate,
            target: { id: harness.guild.id },
            executor: { id: 'bot_nuker', username: 'nuker', bot: true, partial: false },
            createdTimestamp: now,
          },
        ];
      });

      const auditLogService = new AuditLogService(db);
      const results = await Promise.all([
        auditLogService.findActorForEvent({
          guild: harness.guild,
          action: AuditLogEvent.ChannelDelete,
          targetId: 'ch_1',
          preferUnfiltered: true,
        }),
        auditLogService.findActorForEvent({
          guild: harness.guild,
          action: AuditLogEvent.RoleDelete,
          targetId: 'r_1',
          preferUnfiltered: true,
        }),
        auditLogService.findActorForAnyEvent({
          guild: harness.guild,
          actions: [
            AuditLogEvent.ChannelOverwriteUpdate,
            AuditLogEvent.ChannelOverwriteCreate,
            AuditLogEvent.ChannelOverwriteDelete,
            AuditLogEvent.ChannelUpdate,
          ],
          targetId: 'ch_2',
        }),
        auditLogService.findActorForEvent({
          guild: harness.guild,
          action: AuditLogEvent.GuildUpdate,
          targetId: harness.guild.id,
          preferUnfiltered: true,
        }),
      ]);

      assert.equal(fetchCount, 1);
      for (const r of results) {
        assert.equal(r?.executorId, 'bot_nuker');
        assert.equal(r?.executorIsBot, true);
      }
    } finally {
      db.close();
    }
  });

  it('registers unverified bot in monitored_bots immediately before slow advisoryLookup finishes', async () => {
    const db = new RaidDatabase(':memory:');
    try {
      const harness = createFakeGuildHarness();
      const unverifiedBot = addMockMember(harness, {
        id: 'bot_fast_nuker',
        username: 'FastNuker',
        bot: true,
        verifiedBot: false,
      });

      let observedWhileLookupPending = false;
      const auditLogService = new AuditLogService(db);
      const snapshotService = new SnapshotService(db);
      const lockdown = new LockdownService(db, snapshotService, { dryRun: false });
      const botMonitor = new BotMonitorModule(db, auditLogService, lockdown, {
        advisoryLookup: async (p) => {
          observedWhileLookupPending =
            db.getActiveMonitoredBotByActor(harness.guild.id, unverifiedBot.id) !== null;
          return {
            botId: p.botId,
            botUsername: p.botUsername,
            accountCreatedAt: '2026-12-30T00:00:00.000Z',
            accountAgeDays: 1,
            isNewBot: true,
            discordVerifiedFlag: false,
            inTrustedBotsList: false,
            advisoryOnlyNotice: 'ADVISORY ONLY',
            signals: {
              directoryMatches: [],
              mentionSourcesCount: 0,
              riskKeywordsNearTarget: [],
              pagesFetched: 0,
              pagesBlockedOrFailed: 0,
            },
            sources: [],
          };
        },
      });

      await botMonitor.handleBotJoin(unverifiedBot as unknown as GuildMember);
      assert.equal(observedWhileLookupPending, true);
    } finally {
      db.close();
    }
  });

  it('triggers bot ban and lockdown on the 2nd destructive action and uses cache without stalling on members.fetch', async () => {
    const db = new RaidDatabase(':memory:');
    try {
      const harness = createFakeGuildHarness();
      const ch = makeChannel('ch_fast_lock', 'general', [], harness.events);
      harness.channels.set(ch.id, ch);
      const nukerBot = addMockMember(harness, {
        id: 'bot_two_strike',
        username: 'TwoStrikeBot',
        bot: true,
        roleIds: [],
      });

      const auditLogService = new AuditLogService(db);
      const snapshotService = new SnapshotService(db);
      // Startup always captures an initial LIVE snapshot before a raid occurs
      await snapshotService.captureSnapshot(harness.guild, 'LIVE');

      let membersFetchCalled = 0;
      const origFetch = harness.guild.members.fetch.bind(harness.guild.members);
      harness.guild.members.fetch = (async (arg?: unknown) => {
        if (!arg) membersFetchCalled += 1;
        return origFetch(arg as string);
      }) as typeof harness.guild.members.fetch;

      const lockdown = new LockdownService(db, snapshotService, { dryRun: false });
      const botMonitor = new BotMonitorModule(db, auditLogService, lockdown);

      // Action #1 — recorded, does not lock down yet
      db.recordActionEvent({
        guildId: harness.guild.id,
        actorId: nukerBot.id,
        actorUsername: nukerBot.user.username,
        actorIsBot: true,
        actionType: 'channel_delete',
        targetId: 'c_del_1',
        targetName: 'rules',
        auditLogId: '9001',
      });
      await botMonitor.recordAndEvaluateBotOrAdderAction({
        guild: harness.guild,
        actorId: nukerBot.id,
        actorUsername: nukerBot.user.username,
        actorIsBot: true,
        actionType: 'channel_delete',
        targetId: 'c_del_1',
        targetName: 'rules',
        isDestructive: true,
      });
      assert.equal(harness.bans.length, 0);

      // Action #2 — immediately bans bot & locks down without calling full guild.members.fetch()
      db.recordActionEvent({
        guildId: harness.guild.id,
        actorId: nukerBot.id,
        actorUsername: nukerBot.user.username,
        actorIsBot: true,
        actionType: 'role_delete',
        targetId: 'r_del_1',
        targetName: 'Officer',
        auditLogId: '9002',
      });
      await botMonitor.recordAndEvaluateBotOrAdderAction({
        guild: harness.guild,
        actorId: nukerBot.id,
        actorUsername: nukerBot.user.username,
        actorIsBot: true,
        actionType: 'role_delete',
        targetId: 'r_del_1',
        targetName: 'Officer',
        isDestructive: true,
      });

      assert.equal(harness.bans.length, 1);
      assert.equal(harness.bans[0]?.userId, nukerBot.id);
      assert.equal(db.getLockdownState(harness.guild.id)?.phase, 'LOCKED');
      assert.equal(membersFetchCalled, 0);
    } finally {
      db.close();
    }
  });

  it('after banning a raiding bot, still locks channels whose overwrites reference deleted roles, strips members, logs MALICIOUS_BOT, and DMs completion summary', async () => {
    const db = new RaidDatabase(':memory:');
    try {
      const harness = createFakeGuildHarness();
      const gId = harness.guild.id;
      const deletedRole = makeRole('r_deleted_by_bot', 'Deleted Squad', 10);
      const survivingRole = makeRole('r_surviving', 'Trooper', 8);
      harness.roles.set(deletedRole.id, deletedRole);
      harness.roles.set(survivingRole.id, survivingRole);

      const ch = makeChannel(
        'ch_with_deleted_ow',
        'ops',
        [
          makeOverwrite(deletedRole.id, OverwriteType.Role, PermissionFlagsBits.SendMessages, 0n),
          makeOverwrite(survivingRole.id, OverwriteType.Role, PermissionFlagsBits.SendMessages, 0n),
        ],
        harness.events,
      );
      harness.channels.set(ch.id, ch);

      // Make set() fail just like Discord API if any overwrite references a role no longer in guild.roles.cache
      const origSet = ch.permissionOverwrites.set.bind(ch.permissionOverwrites);
      ch.permissionOverwrites.set = async (overwrites) => {
        for (const ow of overwrites) {
          if (
            ow.type === OverwriteType.Role &&
            ow.id !== gId &&
            !harness.roles.has(String(ow.id))
          ) {
            throw new Error(`Invalid Form Body: Unknown Role ${String(ow.id)}`);
          }
        }
        return origSet(overwrites);
      };

      const member = addMockMember(harness, {
        id: 'u_innocent',
        username: 'innocent_member',
        roleIds: [survivingRole.id],
      });
      const raidBot = addMockMember(harness, {
        id: 'bot_deleter',
        username: 'RaidBot',
        bot: true,
        roleIds: [],
      });

      const snapshotService = new SnapshotService(db);
      await snapshotService.captureSnapshot(harness.guild, 'LIVE');

      // Raid bot deletes the role before lockdown triggers
      snapshotService.recordTombstone({
        guildId: gId,
        entityType: 'role',
        eventType: 'delete',
        entityId: deletedRole.id,
        entityName: deletedRole.name,
        state: snapshotService.serializeRole(deletedRole as unknown as Role),
      });
      harness.roles.delete(deletedRole.id);

      const auditLogService = new AuditLogService(db);
      const lockdown = new LockdownService(db, snapshotService, { dryRun: false });
      const botMonitor = new BotMonitorModule(db, auditLogService, lockdown);

      db.recordActionEvent({
        guildId: gId,
        actorId: raidBot.id,
        actorUsername: raidBot.user.username,
        actorIsBot: true,
        actionType: 'role_delete',
        targetId: deletedRole.id,
        targetName: deletedRole.name,
        auditLogId: '9501',
      });
      db.recordActionEvent({
        guildId: gId,
        actorId: raidBot.id,
        actorUsername: raidBot.user.username,
        actorIsBot: true,
        actionType: 'channel_update',
        targetId: ch.id,
        targetName: ch.name,
        auditLogId: '9502',
      });

      await botMonitor.recordAndEvaluateBotOrAdderAction({
        guild: harness.guild,
        actorId: raidBot.id,
        actorUsername: raidBot.user.username,
        actorIsBot: true,
        actionType: 'channel_update',
        targetId: ch.id,
        targetName: ch.name,
        isDestructive: true,
      });

      assert.equal(harness.bans.length, 1);
      assert.equal(harness.bans[0]?.userId, raidBot.id);
      assert.equal(db.getLockdownState(gId)?.phase, 'LOCKED');
      assert.equal(
        ch.permissionOverwrites.cache.get(gId)?.deny.has(PermissionFlagsBits.SendMessages),
        true,
      );
      assert.equal(member.roles.cache.has(survivingRole.id), false);

      const incidents = db.listIncidents(gId, 5);
      const botLockIncident = incidents.find((inc) => inc.type === 'MALICIOUS_BOT');
      assert.ok(botLockIncident !== undefined);

      // Original overwrite for deletedRole must still be preserved in SQLite for /raidprotection unlock
      const chRows = db.getLockdownChannels(gId, botLockIncident.id);
      assert.ok(chRows[0]?.originalOverwrites.some((ow) => ow.targetId === deletedRole.id));

      // Completion DM must always be sent with recovery command
      assert.ok(
        harness.dms.some((dm) => {
          const text = getEmbedText(dm);
          return text.includes('Lockdown Complete') && text.includes('/raidprotection unlock');
        }),
      );
    } finally {
      db.close();
    }
  });

  it('detects BotAdd and abusive channel create via real-time GuildAuditLogEntryCreate with zero REST audit-log calls', async () => {
    const db = new RaidDatabase(':memory:');
    const snapshotService = new SnapshotService(db);
    try {
      const harness = createFakeGuildHarness();
      const adder = addMockMember(harness, { id: 'u_lazy_adder', username: 'lazyplayer0233' });
      const raidBot = addMockMember(harness, { id: 'bot_cxe', username: 'cxe', bot: true });
      let restAuditCalls = 0;
      harness.setAuditLogHandler(() => {
        restAuditCalls += 1;
        return [];
      });

      const client = Object.assign(new EventEmitter(), { user: harness.client.user, users: { cache: new Map() } });
      (harness.guild as unknown as { client: unknown }).client = client;

      registerDiscordEventHandlers({
        client: client as unknown as Client,
        db,
        snapshotService,
        auditLogService: new AuditLogService(db),
        lockdownService: new LockdownService(db, snapshotService, { dryRun: false }),
      });

      const emit = async (event: string, ...args: unknown[]) => {
        await Promise.all(client.listeners(event).map((l) => l(...args)));
      };

      const start = Date.now();
      await emit(
        Events.GuildAuditLogEntryCreate,
        {
          id: '900001',
          action: AuditLogEvent.BotAdd,
          target: { id: raidBot.id },
          targetId: raidBot.id,
          executor: { id: adder.id, username: adder.user.username, bot: false, partial: false },
          changes: [],
          createdTimestamp: Date.now(),
        },
        harness.guild,
      );

      await emit(
        Events.GuildAuditLogEntryCreate,
        {
          id: '900002',
          action: AuditLogEvent.ChannelCreate,
          target: { id: 'ch_spam_1' },
          targetId: 'ch_spam_1',
          executor: { id: raidBot.id, username: raidBot.user.username, bot: true, partial: false },
          changes: [{ key: 'name', new: '📊-fucked-by-op' }],
          createdTimestamp: Date.now(),
        },
        harness.guild,
      );
      const elapsedMs = Date.now() - start;

      assert.equal(restAuditCalls, 0, 'real-time gateway audit path must make zero REST audit log calls');
      assert.deepEqual(harness.bans.map((b) => b.userId), [raidBot.id, adder.id]);
      assert.equal(db.getLockdownState(harness.guild.id)?.phase, 'LOCKED');
      assert.ok(elapsedMs < 40, `expected <40ms local detection & lockdown, got ${elapsedMs}ms`);
    } finally {
      snapshotService.cancelScheduledLiveRefresh('100000000000000001');
      db.close();
    }
  });

  it('suppresses duplicate Monitored Bot Adder Activity DMs within 5 minutes and formats DMs professionally', async () => {
    const db = new RaidDatabase(':memory:');
    try {
      const harness = createFakeGuildHarness();
      const adder = addMockMember(harness, { id: 'u_spam_adder', username: 'spam_adder' });
      const bot = addMockMember(harness, { id: 'bot_spam_pair', username: 'pair_bot', bot: true });
      db.upsertMonitoredBot({
        guildId: harness.guild.id,
        botId: bot.id,
        botUsername: bot.user.username,
        adderId: adder.id,
        adderUsername: adder.user.username,
        isVerified: false,
        isTrusted: false,
        monitorUntil: new Date(Date.now() + 3600_000).toISOString(),
      });

      const monitor = new BotMonitorModule(
        db,
        new AuditLogService(db),
        new LockdownService(db, new SnapshotService(db), { dryRun: false }),
        { dryRun: false },
      );

      for (let i = 1; i <= 5; i += 1) {
        await monitor.recordAndEvaluateBotOrAdderAction({
          guild: harness.guild,
          actorId: adder.id,
          actorUsername: adder.user.username,
          actorIsBot: false,
          actionType: 'channel_update',
          targetId: `ch_${i}`,
          targetName: `ch-${i}`,
          isDestructive: false,
        });
      }

      assert.equal(harness.dms.length, 1, '5 rapid monitored adder edits should send only 1 consolidated DM');
      const rawEmbed = harness.dms[0]?.embeds?.[0]?.data as { author?: { name?: string } } | undefined;
      assert.match(rawEmbed?.author?.name ?? '', /BRAF-RP Security Operations/);
    } finally {
      db.close();
    }
  });

  it('persists historical and self integrations to SQLite without DMing owner, while DMing once for a fresh third-party install', async () => {
    const db = new RaidDatabase(':memory:');
    try {
      const harness = createFakeGuildHarness({ guildId: '100000000000000091' });
      const installer = addMockMember(harness, { id: 'u_inst_hist', username: 'admin_hist' });
      const selfId = harness.client.user!.id;
      const selfName = harness.client.user!.username;
      const tenMinutesAgo = Date.now() - 10 * 60_000;

      harness.setAuditLogHandler((q) => {
        if (q.type !== AuditLogEvent.IntegrationCreate) return [];
        return [
          {
            id: '910001',
            target: { id: 'int_hist', applicationId: 'app_hist', name: 'Invite Tracker' },
            executor: { id: installer.id, username: installer.user.username, bot: false, partial: false },
            createdTimestamp: tenMinutesAgo,
          },
          {
            id: '910002',
            target: { id: 'int_self', applicationId: selfId, name: selfName },
            executor: { id: installer.id, username: installer.user.username, bot: false, partial: false },
            createdTimestamp: Date.now(),
          },
          {
            id: '910003',
            target: { id: 'int_fresh_1', applicationId: 'app_fresh', name: 'FreshRaidApp' },
            executor: { id: installer.id, username: installer.user.username, bot: false, partial: false },
            createdTimestamp: Date.now(),
          },
          {
            id: '910004',
            target: { id: 'int_fresh_2', applicationId: 'app_fresh_dup', name: 'FreshRaidApp' },
            executor: { id: installer.id, username: installer.user.username, bot: false, partial: false },
            createdTimestamp: Date.now(),
          },
        ];
      });

      const monitor = new BotMonitorModule(
        db,
        new AuditLogService(db),
        new LockdownService(db, new SnapshotService(db), { dryRun: false }),
      );

      await monitor.handleGuildIntegrationsUpdate(harness.guild);

      // All entries are persisted in SQLite for attribution
      assert.equal(db.findGuildIntegrationInstaller(harness.guild.id, 'app_hist')?.installerId, installer.id);
      assert.equal(db.findGuildIntegrationInstaller(harness.guild.id, selfId)?.installerId, installer.id);
      assert.equal(db.findGuildIntegrationInstaller(harness.guild.id, 'app_fresh')?.installerId, installer.id);

      // Only the single fresh, non-self, non-duplicate integration sends a DM
      assert.equal(harness.dms.length, 1);
      assert.match(getEmbedText(harness.dms[0]!), /FreshRaidApp/);
    } finally {
      db.close();
    }
  });

  it('caps non-critical owner DMs at 4 per 60 seconds per guild while still allowing CRITICAL alerts', async () => {
    const harness = createFakeGuildHarness({ guildId: '100000000000000092' });
    const results = [];
    for (let i = 1; i <= 7; i += 1) {
      results.push(
        await sendOwnerDmReport(harness.guild, {
          title: `Routine Notice ${i}`,
          severity: 'HIGH',
          description: `Notice body ${i}`,
        }),
      );
    }

    assert.equal(results.filter((r) => r.delivered).length, 4);
    assert.equal(results.filter((r) => r.suppressed).length, 3);
    assert.equal(harness.dms.length, 4);

    const crit = await sendOwnerDmReport(harness.guild, {
      title: 'Lockdown Summary',
      severity: 'CRITICAL',
      description: 'Critical incident report must bypass non-critical burst cap.',
    });
    assert.equal(crit.delivered, true);
    assert.equal(harness.dms.length, 5);
  });

  it('bans unverified bot and adder on strike 1 of channel_delete in sub-millisecond local dispatch with zero REST audit calls', async () => {
    const db = new RaidDatabase(':memory:');
    const snapshotService = new SnapshotService(db);
    try {
      const harness = createFakeGuildHarness({ guildId: '100000000000000093' });
      const adder = addMockMember(harness, { id: 'u_zero_tol_adder', username: 'zero_tol_adder' });
      const raidBot = addMockMember(harness, { id: 'bot_zero_tol', username: 'zero_tol_bot', bot: true });
      let restAuditCalls = 0;
      harness.setAuditLogHandler(() => {
        restAuditCalls += 1;
        return [];
      });

      const client = Object.assign(new EventEmitter(), { user: harness.client.user, users: { cache: new Map() } });
      (harness.guild as unknown as { client: unknown }).client = client;

      registerDiscordEventHandlers({
        client: client as unknown as Client,
        db,
        snapshotService,
        auditLogService: new AuditLogService(db),
        lockdownService: new LockdownService(db, snapshotService, { dryRun: false }),
      });

      const emit = async (event: string, ...args: unknown[]) => {
        await Promise.all(client.listeners(event).map((l) => l(...args)));
      };

      // Step 1: BotAdd populates RAM hot-path cache immediately
      await emit(
        Events.GuildAuditLogEntryCreate,
        {
          id: '930001',
          action: AuditLogEvent.BotAdd,
          target: { id: raidBot.id },
          targetId: raidBot.id,
          executor: { id: adder.id, username: adder.user.username, bot: false, partial: false },
          changes: [],
          createdTimestamp: Date.now(),
        },
        harness.guild,
      );

      // Step 2: VERY FIRST channel_delete (strike 1 — no strike 2 wait!)
      const startNs = process.hrtime.bigint();
      await emit(
        Events.GuildAuditLogEntryCreate,
        {
          id: '930002',
          action: AuditLogEvent.ChannelDelete,
          target: { id: 'ch_victim_1' },
          targetId: 'ch_victim_1',
          executor: { id: raidBot.id, username: raidBot.user.username, bot: true, partial: false },
          changes: [],
          createdTimestamp: Date.now(),
        },
        harness.guild,
      );
      const totalMs = Number(process.hrtime.bigint() - startNs) / 1_000_000;

      assert.equal(restAuditCalls, 0);
      assert.deepEqual(harness.bans.map((b) => b.userId), [raidBot.id, adder.id]);
      assert.equal(db.getLockdownState(harness.guild.id)?.phase, 'LOCKED');
      assert.ok(totalMs < 40, `expected <40ms total strike-1 lockdown, got ${totalMs.toFixed(2)}ms`);
    } finally {
      snapshotService.cancelScheduledLiveRefresh('100000000000000093');
      db.close();
    }
  });

  it('starts locking channels immediately without waiting for a slow ban HTTP response', async () => {
    const db = new RaidDatabase(':memory:');
    const snapshotService = new SnapshotService(db);
    try {
      const harness = createFakeGuildHarness({ guildId: '100000000000000094' });
      const ch = makeChannel('ch_par_lock', 'general', [], harness.events);
      harness.channels.set(ch.id, ch);
      const bot = addMockMember(harness, { id: 'bot_slow_ban', username: 'slow_ban_bot', bot: true });

      const order: string[] = [];
      let releaseBan!: () => void;
      const delayedBan = new Promise<void>((resolve) => {
        releaseBan = resolve;
      });
      bot.ban = async () => {
        order.push('ban_started');
        await delayedBan;
        order.push('ban_finished');
        harness.bans.push({ userId: bot.id, reason: 'delayed test' });
        return bot;
      };

      const origSet = ch.permissionOverwrites.set.bind(ch.permissionOverwrites);
      ch.permissionOverwrites.set = async (overwrites) => {
        order.push('channel_locked');
        const res = await origSet(overwrites);
        // Release the slow ban AFTER channel lock has already executed!
        releaseBan();
        return res;
      };

      const lockdown = new LockdownService(db, snapshotService, { dryRun: false });
      const res = await lockdown.activateLockdown({
        guild: harness.guild,
        reason: 'Parallel ban + lock test',
        triggeredBy: { id: bot.id, username: bot.user.username },
        preDispatchedBotBan: bot.ban().then(() => undefined),
      });

      assert.equal(res.channelsLocked, 1);
      assert.equal(order[0], 'ban_started');
      assert.equal(order[1], 'channel_locked', 'channel must lock BEFORE slow ban HTTP response finishes');
      assert.equal(order[2], 'ban_finished');
    } finally {
      db.close();
    }
  });
});
