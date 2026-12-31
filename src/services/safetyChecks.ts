import {
  PermissionFlagsBits,
  type Guild,
  type GuildMember,
  type Role,
} from 'discord.js';
import type { ActionFailure } from '../types/raid.js';

export type MemberEnforcementAction = 'ban' | 'kick' | 'timeout' | 'strip_roles';

export interface ActionabilityCheck {
  allowed: boolean;
  reason?: string;
}

export interface RoleStripClassification {
  removableRoleIds: string[];
  unremovableRoles: Array<{ roleId: string; roleName: string; reason: string }>;
}

const ABUSIVE_NAME_PATTERNS: RegExp[] = [
  /\bf+u+c+k+(?:e+d+|i+n+g+)?\s*by\b/i,
  /\bn+u+k+e+d+(?:\s*by)?\b/i,
  /\br+a+i+d+e+d+(?:\s*by)?\b/i,
  /\bh+a+c+k+e+d+(?:\s*by)?\b/i,
  /\bo+w+n+e+d+\s*by\b/i,
  /\bcrash(?:ed)?\s*by\b/i,
  /\be+z+\s*r+a+i+d+\b/i,
  /\bs+s+p+e+c+\b/i,
];

export function isGuildOwner(guild: Guild, userId: string): boolean {
  return guild.ownerId === userId;
}

export function formatUserIdentity(userId: string, username: string): string {
  return `${username} (${userId})`;
}

export function isAbusiveName(name: string): boolean {
  // Discord turns spaces in text channel names into hyphens ("fucked-by-x").
  const normalized = name.replace(/[-_.|]+/g, ' ').trim();
  if (normalized.length === 0) {
    return false;
  }
  return ABUSIVE_NAME_PATTERNS.some((pattern) => pattern.test(normalized));
}

export function checkMemberActionability(
  guild: Guild,
  botMember: GuildMember,
  target: GuildMember,
  action: MemberEnforcementAction,
): ActionabilityCheck {
  if (target.id === guild.ownerId) {
    return {
      allowed: false,
      reason: `Cannot ${action} server owner ${formatUserIdentity(target.id, target.user.username)}: Discord prohibits bots from acting against the guild owner.`,
    };
  }

  if (target.id === botMember.id) {
    return {
      allowed: false,
      reason: `Cannot ${action} BRAF-RP itself.`,
    };
  }

  if (action === 'ban') {
    if (!botMember.permissions.has(PermissionFlagsBits.BanMembers)) {
      return { allowed: false, reason: 'BRAF-RP lacks BanMembers permission.' };
    }
    if (!target.bannable) {
      return {
        allowed: false,
        reason: `Target ${formatUserIdentity(target.id, target.user.username)} has a role equal to or higher than BRAF-RP's top role (not bannable).`,
      };
    }
  }

  if (action === 'kick') {
    if (!botMember.permissions.has(PermissionFlagsBits.KickMembers)) {
      return { allowed: false, reason: 'BRAF-RP lacks KickMembers permission.' };
    }
    if (!target.kickable) {
      return {
        allowed: false,
        reason: `Target ${formatUserIdentity(target.id, target.user.username)} has a role equal to or higher than BRAF-RP's top role (not kickable).`,
      };
    }
  }

  if (action === 'timeout') {
    if (!botMember.permissions.has(PermissionFlagsBits.ModerateMembers)) {
      return { allowed: false, reason: 'BRAF-RP lacks ModerateMembers permission.' };
    }
    if (target.permissions.has(PermissionFlagsBits.Administrator)) {
      return {
        allowed: false,
        reason: `Cannot timeout ${formatUserIdentity(target.id, target.user.username)}: Discord prohibits timing out members with Administrator permission.`,
      };
    }
    if (!target.moderatable) {
      return {
        allowed: false,
        reason: `Target ${formatUserIdentity(target.id, target.user.username)} has a role equal to or higher than BRAF-RP's top role (not moderatable).`,
      };
    }
  }

  if (action === 'strip_roles') {
    if (!botMember.permissions.has(PermissionFlagsBits.ManageRoles)) {
      return { allowed: false, reason: 'BRAF-RP lacks ManageRoles permission.' };
    }
  }

  if (botMember.roles.highest.position <= target.roles.highest.position) {
    return {
      allowed: false,
      reason: `Role hierarchy block: ${formatUserIdentity(target.id, target.user.username)}'s highest role (${target.roles.highest.name}) is >= BRAF-RP's highest role (${botMember.roles.highest.name}).`,
    };
  }

  return { allowed: true };
}

export function classifyMemberRolesForStrip(
  guild: Guild,
  botMember: GuildMember,
  member: GuildMember,
): RoleStripClassification {
  const removableRoleIds: string[] = [];
  const unremovableRoles: Array<{ roleId: string; roleName: string; reason: string }> = [];
  const botTopPos = botMember.roles.highest.position;

  for (const role of member.roles.cache.values()) {
    if (role.id === guild.id) {
      // @everyone cannot be removed or assigned
      continue;
    }

    const reason = getUnassignableRoleReason(role, botTopPos);
    if (reason) {
      unremovableRoles.push({ roleId: role.id, roleName: role.name, reason });
    } else {
      removableRoleIds.push(role.id);
    }
  }

  return { removableRoleIds, unremovableRoles };
}

export function getUnassignableRoleReason(role: Role, botHighestRolePosition: number): string | null {
  if (role.tags?.premiumSubscriberRole) {
    return 'Server Booster role (managed by Discord Nitro boost)';
  }
  if (role.managed) {
    return 'Managed integration/bot role (cannot be manually removed or assigned)';
  }
  if (role.position >= botHighestRolePosition) {
    return `Role position (${role.position}) is >= BRAF-RP top role (${botHighestRolePosition})`;
  }
  return null;
}

export function toFailure(
  targetType: ActionFailure['targetType'],
  targetId: string,
  targetName: string,
  action: string,
  reason: string,
): ActionFailure {
  return { targetType, targetId, targetName, action, reason };
}

export function sanitizeDiscordText(input: string, maxLength = 500): string {
  // Remove control characters, neutralize @everyone/@here pings and markdown links
  const cleaned = input
    .replace(/[\u0000-\u001F\u007F]/g, ' ')
    .replace(/@(everyone|here)/gi, '@\u200b$1')
    .replace(/<@([!&]?\d+)>/g, '[@$1]')
    .replace(/`/g, "'")
    .replace(/\s+/g, ' ')
    .trim();

  if (cleaned.length <= maxLength) {
    return cleaned;
  }
  return `${cleaned.slice(0, Math.max(0, maxLength - 3))}...`;
}
