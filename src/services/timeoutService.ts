import crypto from 'node:crypto';
import {
  PermissionFlagsBits,
  type Guild,
  type GuildMember,
  type User,
} from 'discord.js';
import type { RaidDatabase } from '../db/database.js';
import type { ActionFailure, SkippedRoleRecord } from '../types/raid.js';
import { sendOwnerDmReport } from './ownerNotifier.js';
import { runWithRetry } from './rateLimiter.js';
import {
  checkMemberActionability,
  classifyMemberRolesForStrip,
  formatUserIdentity,
  getUnassignableRoleReason,
  toFailure,
} from './safetyChecks.js';

export interface TimeoutWithFallbackResult {
  timedOut: boolean;
  usedAdminFallback: boolean;
  removedRoleIds: string[];
  skippedRoles: SkippedRoleRecord[];
  snapshotId: number | null;
  actionSummary: string | null;
  failures: ActionFailure[];
}

export interface RestoreMemberRolesResult {
  found: boolean;
  snapshotId: number | null;
  incidentId: string | null;
  restoredRoleIds: string[];
  skippedRoles: SkippedRoleRecord[];
  failures: ActionFailure[];
}

export async function applyTimeoutWithAdminFallback(params: {
  db: RaidDatabase;
  guild: Guild;
  botMember: GuildMember;
  target: GuildMember;
  timeoutMinutes: number;
  incidentId: string;
  reason: string;
  dryRun: boolean;
}): Promise<TimeoutWithFallbackResult> {
  const { db, guild, botMember, target, timeoutMinutes, incidentId, reason, dryRun } = params;
  const targetId = target.id;
  const targetUsername = target.user.username;
  const identity = formatUserIdentity(targetId, targetUsername);

  // 1. Server owner or bot itself — never touch
  if (targetId === guild.ownerId) {
    return {
      timedOut: false,
      usedAdminFallback: false,
      removedRoleIds: [],
      skippedRoles: [],
      snapshotId: null,
      actionSummary: null,
      failures: [
        toFailure(
          'user',
          targetId,
          targetUsername,
          'timeout_installer',
          `Cannot timeout server owner ${identity}: Discord prohibits bots from acting against the guild owner.`,
        ),
      ],
    };
  }

  if (targetId === botMember.id) {
    return {
      timedOut: false,
      usedAdminFallback: false,
      removedRoleIds: [],
      skippedRoles: [],
      snapshotId: null,
      actionSummary: null,
      failures: [
        toFailure('bot', targetId, targetUsername, 'timeout_installer', 'Cannot timeout BRAF-RP itself.'),
      ],
    };
  }

  // 2. Role hierarchy check — if target top role >= BRAF-RP top role, do nothing & report honestly
  if (botMember.roles.highest.position <= target.roles.highest.position) {
    return {
      timedOut: false,
      usedAdminFallback: false,
      removedRoleIds: [],
      skippedRoles: [],
      snapshotId: null,
      actionSummary: null,
      failures: [
        toFailure(
          'user',
          targetId,
          targetUsername,
          'timeout_installer',
          `Role hierarchy block: ${identity}'s highest role (${target.roles.highest.name}) is >= BRAF-RP's highest role (${botMember.roles.highest.name}).`,
        ),
      ],
    };
  }

  if (!botMember.permissions.has(PermissionFlagsBits.ModerateMembers)) {
    return {
      timedOut: false,
      usedAdminFallback: false,
      removedRoleIds: [],
      skippedRoles: [],
      snapshotId: null,
      actionSummary: null,
      failures: [
        toFailure(
          'user',
          targetId,
          targetUsername,
          'timeout_installer',
          'BRAF-RP lacks ModerateMembers permission.',
        ),
      ],
    };
  }

  const hasAdmin = target.permissions.has(PermissionFlagsBits.Administrator);

  // 3. Normal path (target does NOT have Administrator)
  if (!hasAdmin) {
    const check = checkMemberActionability(guild, botMember, target, 'timeout');
    if (!check.allowed) {
      return {
        timedOut: false,
        usedAdminFallback: false,
        removedRoleIds: [],
        skippedRoles: [],
        snapshotId: null,
        actionSummary: null,
        failures: [
          toFailure(
            'user',
            targetId,
            targetUsername,
            'timeout_installer',
            check.reason ?? 'Blocked by Discord hierarchy',
          ),
        ],
      };
    }

    if (dryRun) {
      return {
        timedOut: false,
        usedAdminFallback: false,
        removedRoleIds: [],
        skippedRoles: [],
        snapshotId: null,
        actionSummary: `[DRY RUN] WOULD TIMEOUT ${identity} for ${timeoutMinutes} minute(s)`,
        failures: [],
      };
    }

    try {
      await runWithRetry(
        () => target.timeout(timeoutMinutes * 60_000, reason),
        { context: 'timeout_member' },
      );
      return {
        timedOut: true,
        usedAdminFallback: false,
        removedRoleIds: [],
        skippedRoles: [],
        snapshotId: null,
        actionSummary: `TIMED OUT ${identity} for ${timeoutMinutes} minute(s)`,
        failures: [],
      };
    } catch (error) {
      return {
        timedOut: false,
        usedAdminFallback: false,
        removedRoleIds: [],
        skippedRoles: [],
        snapshotId: null,
        actionSummary: null,
        failures: [
          toFailure(
            'user',
            targetId,
            targetUsername,
            'timeout_installer',
            error instanceof Error ? error.message : String(error),
          ),
        ],
      };
    }
  }

  // 4. Administrator timeout fallback
  const failures: ActionFailure[] = [];
  if (!botMember.permissions.has(PermissionFlagsBits.ManageRoles)) {
    return {
      timedOut: false,
      usedAdminFallback: true,
      removedRoleIds: [],
      skippedRoles: [],
      snapshotId: null,
      actionSummary: null,
      failures: [
        toFailure(
          'user',
          targetId,
          targetUsername,
          'timeout_admin_fallback',
          `${identity} has Administrator (cannot be timed out directly) and BRAF-RP lacks ManageRoles permission to strip roles first.`,
        ),
      ],
    };
  }

  const originalRoleIds = target.roles.cache
    .filter((r) => r.id !== guild.id)
    .map((r) => r.id);
  const classification = classifyMemberRolesForStrip(guild, botMember, target);
  const skippedRoles: SkippedRoleRecord[] = classification.unremovableRoles;
  const skippedNames = skippedRoles.map((r) => `${r.roleName} (${r.roleId}): ${r.reason}`);

  for (const skip of skippedRoles) {
    failures.push(
      toFailure(
        'user',
        targetId,
        targetUsername,
        `skip_unremovable_role:${skip.roleName}`,
        skip.reason,
      ),
    );
  }

  if (dryRun) {
    const removedNames = classification.removableRoleIds.map((id) => {
      const r = target.roles.cache.get(id);
      return r ? `${r.name} (${r.id})` : id;
    });
    const planSummary =
      `[DRY RUN] ${identity} has Administrator — WOULD record ${originalRoleIds.length} role(s), ` +
      `remove ${classification.removableRoleIds.length} removable role(s), ` +
      `skip ${skippedRoles.length} unremovable role(s), then TIMEOUT for ${timeoutMinutes} minute(s).`;

    await sendOwnerDmReport(guild, {
      title: `[DRY RUN] Admin Timeout Fallback Plan [${incidentId}]`,
      severity: 'HIGH',
      description:
        `Dry-run mode is enabled. No roles were removed and no timeout was applied.\n` +
        `${identity} holds **Administrator**, which prevents Discord from applying a direct timeout.\n` +
        `Planned action: record the complete role list, remove eligible roles, and apply a ${timeoutMinutes}-minute timeout.`,
      fields: [
        {
          name: `Roles It WOULD Remove (${removedNames.length})`,
          value: removedNames.join('\n').slice(0, 1000) || 'None',
          inline: false,
        },
        {
          name: `Unremovable Roles It WOULD Skip (${skippedNames.length})`,
          value: skippedNames.join('\n').slice(0, 1000) || 'None',
          inline: false,
        },
      ],
      failures,
    });

    return {
      timedOut: false,
      usedAdminFallback: true,
      removedRoleIds: [],
      skippedRoles,
      snapshotId: null,
      actionSummary: planSummary,
      failures,
    };
  }

  // Step 1: Record the member's FULL role list in SQLite FIRST (before removing anything!)
  const snap = db.saveMemberRoleSnapshot({
    guildId: guild.id,
    userId: targetId,
    username: targetUsername,
    incidentId,
    originalRoleIds,
    removedRoleIds: classification.removableRoleIds,
    skippedRoles,
    timeoutMinutes,
    reason,
  });

  // Step 2: Remove ALL removable roles
  const removedNames: string[] = [];
  if (classification.removableRoleIds.length > 0) {
    try {
      await runWithRetry(
        () =>
          target.roles.remove(
            classification.removableRoleIds,
            `BRAF-RP Admin Timeout Fallback [${incidentId}]: ${reason}`,
          ),
        { context: 'admin_timeout_strip_roles' },
      );
      for (const rId of classification.removableRoleIds) {
        const r = guild.roles.cache.get(rId);
        removedNames.push(r ? `${r.name} (${rId})` : rId);
      }
    } catch (error) {
      failures.push(
        toFailure(
          'user',
          targetId,
          targetUsername,
          'strip_roles_for_timeout',
          error instanceof Error ? error.message : String(error),
        ),
      );
    }
  }

  // Step 3: Re-fetch member (best effort) and apply timeout
  const refreshedTarget = await guild.members.fetch({ user: targetId, force: true }).catch(() => target);
  let timedOut = false;

  if (refreshedTarget.permissions.has(PermissionFlagsBits.Administrator)) {
    failures.push(
      toFailure(
        'user',
        targetId,
        targetUsername,
        'timeout_after_strip',
        'Member still has Administrator permission after removing removable roles (likely via an unremovable managed/integration/higher role); Discord still blocks timeout.',
      ),
    );
  } else {
    try {
      await runWithRetry(
        () => refreshedTarget.timeout(timeoutMinutes * 60_000, reason),
        { context: 'admin_timeout_apply' },
      );
      timedOut = true;
    } catch (error) {
      failures.push(
        toFailure(
          'user',
          targetId,
          targetUsername,
          'timeout_after_strip',
          error instanceof Error ? error.message : String(error),
        ),
      );
    }
  }

  const summaryText = timedOut
    ? `Admin timeout fallback: recorded ${originalRoleIds.length} role(s), removed ${removedNames.length} removable role(s) (${skippedRoles.length} skipped), then TIMED OUT ${identity} for ${timeoutMinutes} minute(s).`
    : `Admin timeout fallback (partial): recorded ${originalRoleIds.length} role(s), removed ${removedNames.length} removable role(s) (${skippedRoles.length} skipped), timeout FAILED (see failures).`;

  db.saveIncident({
    id: `TMO-${crypto.randomUUID().slice(0, 8).toUpperCase()}`,
    guildId: guild.id,
    type: 'TIMEOUT_FALLBACK',
    severity: 'HIGH',
    summary: summaryText,
    details: {
      parentIncidentId: incidentId,
      snapshotId: snap.id,
      userId: targetId,
      username: targetUsername,
      timeoutMinutes,
      originalRoleIds,
      removedRoleIds: classification.removableRoleIds,
      skippedRoles,
      timedOut,
    },
    actionsTaken: [summaryText],
    failures,
    createdAt: new Date().toISOString(),
  });

  // Step 4: DM the owner what was done, which roles were removed, and which could not be
  await sendOwnerDmReport(guild, {
    title: `Admin Timeout Fallback Executed [${incidentId}]`,
    severity: timedOut ? 'HIGH' : 'CRITICAL',
    description:
      `${identity} held **Administrator**, which prevented a direct Discord timeout.\n` +
      `BRAF-RP archived their role assignments (Snapshot #${snap.id}), removed eligible roles, and ` +
      (timedOut
        ? `applied a **${timeoutMinutes}-minute timeout**.`
        : `**could not apply the timeout** (review Platform Limits & Failures below).`) +
      `\nUse \`/raidprotection restore-member-roles\` to restore their roles when appropriate.`,
    fields: [
      {
        name: `Roles Removed (${removedNames.length})`,
        value: removedNames.join('\n').slice(0, 1000) || 'None',
        inline: false,
      },
      {
        name: `Roles Skipped / Unremovable (${skippedNames.length})`,
        value: skippedNames.join('\n').slice(0, 1000) || 'None',
        inline: false,
      },
    ],
    failures,
  });

  return {
    timedOut,
    usedAdminFallback: true,
    removedRoleIds: classification.removableRoleIds,
    skippedRoles,
    snapshotId: snap.id,
    actionSummary: summaryText,
    failures,
  };
}

export async function restoreSavedMemberRoles(params: {
  db: RaidDatabase;
  guild: Guild;
  userId: string;
  requestedBy: User;
  dryRun: boolean;
}): Promise<RestoreMemberRolesResult> {
  const { db, guild, userId, requestedBy, dryRun } = params;
  const snap =
    db.getLatestMemberRoleSnapshot(guild.id, userId, true) ??
    db.getLatestMemberRoleSnapshot(guild.id, userId, false);

  if (!snap) {
    return {
      found: false,
      snapshotId: null,
      incidentId: null,
      restoredRoleIds: [],
      skippedRoles: [],
      failures: [],
    };
  }

  const botMember = await runWithRetry(() => guild.members.fetchMe(), {
    context: 'restore_member_roles_fetch_me',
  });
  const member = await guild.members.fetch(userId).catch(() => null);
  if (!member) {
    return {
      found: true,
      snapshotId: snap.id,
      incidentId: snap.incidentId,
      restoredRoleIds: [],
      skippedRoles: [],
      failures: [
        toFailure(
          'user',
          userId,
          snap.username,
          'restore_member_roles',
          'Member is no longer in the server.',
        ),
      ],
    };
  }

  const guildRoles = await runWithRetry(() => guild.roles.fetch(), {
    context: 'restore_member_roles_fetch_roles',
  });
  const botTopPos = botMember.roles.highest.position;

  const rolesToAdd: string[] = [];
  const skippedRoles: SkippedRoleRecord[] = [];
  const failures: ActionFailure[] = [];

  for (const roleId of snap.originalRoleIds) {
    if (roleId === guild.id) continue;
    if (member.roles.cache.has(roleId)) continue;

    const role = guildRoles.get(roleId);
    if (!role) {
      skippedRoles.push({ roleId, roleName: roleId, reason: 'Role no longer exists in server' });
      continue;
    }

    const unassignableReason = getUnassignableRoleReason(role, botTopPos);
    if (unassignableReason) {
      skippedRoles.push({ roleId, roleName: role.name, reason: unassignableReason });
      continue;
    }

    rolesToAdd.push(roleId);
  }

  if (!dryRun) {
    if (rolesToAdd.length > 0) {
      try {
        await runWithRetry(
          () =>
            member.roles.add(
              rolesToAdd,
              `BRAF-RP Owner Role Restore (Snapshot #${snap.id}, by ${formatUserIdentity(requestedBy.id, requestedBy.username)})`,
            ),
          { context: 'restore_member_roles_add' },
        );
      } catch (error) {
        failures.push(
          toFailure(
            'user',
            userId,
            member.user.username,
            'restore_member_roles',
            error instanceof Error ? error.message : String(error),
          ),
        );
      }
    }

    if (failures.length === 0) {
      db.markMemberRoleSnapshotRestored(snap.id);
    }

    db.saveIncident({
      id: `RMR-${crypto.randomUUID().slice(0, 8).toUpperCase()}`,
      guildId: guild.id,
      type: 'RESTORE_MEMBER_ROLES',
      severity: 'INFO',
      summary: `Owner ${formatUserIdentity(requestedBy.id, requestedBy.username)} restored ${rolesToAdd.length} role(s) to ${formatUserIdentity(userId, member.user.username)} (Snapshot #${snap.id})`,
      details: {
        snapshotId: snap.id,
        parentIncidentId: snap.incidentId,
        userId,
        username: member.user.username,
        restoredRoleIds: rolesToAdd,
        skippedRoles,
      },
      actionsTaken: [
        `Restored ${rolesToAdd.length} role(s) from Snapshot #${snap.id}`,
        ...(skippedRoles.length > 0 ? [`Skipped ${skippedRoles.length} unassignable/missing role(s)`] : []),
      ],
      failures,
      createdAt: new Date().toISOString(),
    });
  }

  await sendOwnerDmReport(guild, {
    title: `${dryRun ? '[DRY RUN] ' : ''}Member Role Restore [${snap.incidentId}]`,
    severity: failures.length > 0 ? 'HIGH' : 'INFO',
    description:
      `${dryRun ? 'Dry-run mode is enabled. No roles were modified.\n' : ''}` +
      `Restoring roles for **${formatUserIdentity(userId, member.user.username)}** from Snapshot #${snap.id}.\n` +
      `${dryRun ? 'Would restore' : 'Restored'}: ${rolesToAdd.length} role(s) | Skipped: ${skippedRoles.length} role(s).`,
    fields: [
      {
        name: `Skipped / Unassignable (${skippedRoles.length})`,
        value:
          skippedRoles.map((r) => `• ${r.roleName} (${r.roleId}): ${r.reason}`).join('\n').slice(0, 1000) ||
          'None',
        inline: false,
      },
    ],
    failures,
  });

  return {
    found: true,
    snapshotId: snap.id,
    incidentId: snap.incidentId,
    restoredRoleIds: dryRun ? [] : rolesToAdd,
    skippedRoles,
    failures,
  };
}
