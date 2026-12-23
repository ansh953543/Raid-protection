import 'dotenv/config';
import { spawn } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';

/**
 * Safety wrapper for `npm run test:live`.
 * Refuses to execute unless:
 * - DISCORD_TOKEN is set
 * - TEST_GUILD_ID is set
 * - Target guild ID (if specified via TARGET_GUILD_ID or --guild) strictly equals TEST_GUILD_ID
 * - ALLOWED_GUILD_IDS (if specified) contains ONLY TEST_GUILD_ID
 * - DRY_RUN is NOT 'true'
 */
function parseTargetGuildArg(argv: string[]): string | undefined {
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === '--guild' && argv[i + 1]) {
      return argv[i + 1]?.trim();
    }
    if (arg?.startsWith('--guild=')) {
      return arg.slice('--guild='.length).trim();
    }
  }
  return undefined;
}

function fail(message: string): never {
  console.error(`[BRAF-RP LIVE TEST ABORTED] ${message}`);
  process.exit(1);
}

const token = process.env['DISCORD_TOKEN']?.trim();
const testGuildId = process.env['TEST_GUILD_ID']?.trim();
const envTargetGuildId = process.env['TARGET_GUILD_ID']?.trim();
const cliTargetGuildId = parseTargetGuildArg(process.argv.slice(2));
const targetGuildId = cliTargetGuildId ?? envTargetGuildId ?? testGuildId;
const allowedGuildIdsRaw = process.env['ALLOWED_GUILD_IDS']?.trim();
const dryRunRaw = (process.env['DRY_RUN'] ?? '').trim().toLowerCase();

if (!token) {
  fail('DISCORD_TOKEN is not set. Set it in your local .env file before running live tests.');
}
if (!testGuildId) {
  fail('TEST_GUILD_ID is not set. Live tests only ever run against your dedicated TEST server.');
}
if (!/^\d{17,20}$/.test(testGuildId)) {
  fail(`TEST_GUILD_ID ("${testGuildId}") is not a valid Discord snowflake ID.`);
}
if (targetGuildId !== testGuildId) {
  fail(
    `Refusing to run: target guild ID ("${targetGuildId}") does not match TEST_GUILD_ID ("${testGuildId}"). ` +
      'Never run live tests against any server other than your dedicated TEST server.',
  );
}
if (allowedGuildIdsRaw) {
  const allowedList = allowedGuildIdsRaw
    .split(',')
    .map((s) => s.trim())
    .filter(Boolean);
  if (allowedList.length !== 1 || allowedList[0] !== testGuildId) {
    fail(
      `Refusing to run: ALLOWED_GUILD_IDS must contain only TEST_GUILD_ID ("${testGuildId}"). Got: "${allowedGuildIdsRaw}".`,
    );
  }
}
if (dryRunRaw === 'true') {
  fail(
    'Refusing to run: DRY_RUN is set to "true". Live enforcement tests require DRY_RUN=false (or unset) on a disposable TEST server.',
  );
}

const localTsx = path.resolve(process.cwd(), 'node_modules', '.bin', 'tsx');
const command = fs.existsSync(localTsx) ? localTsx : 'tsx';
const args = ['--test', 'tests/live-discord.test.ts'];

console.log(`[BRAF-RP LIVE TEST] Starting live suite strictly scoped to TEST_GUILD_ID=${testGuildId} (DRY_RUN=${dryRunRaw || 'false'})`);

const child = spawn(command, args, {
  stdio: 'inherit',
  shell: false,
  env: {
    ...process.env,
    LIVE_DISCORD_TEST: 'true',
    TARGET_GUILD_ID: testGuildId,
  },
});

child.on('exit', (code, signal) => {
  if (signal) {
    process.kill(process.pid, signal);
    return;
  }
  process.exit(code ?? 1);
});

child.on('error', (err) => {
  fail(`Failed to launch live test runner: ${err.message}`);
});
