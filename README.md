# BRAF-RP — British Royal Armed Forces Raid Protection Bot

> **SAFETY & AUDIT WARNING**
> Develop and test **ONLY on a separate TEST Discord server**. Never deploy directly to a production community server. Before any production deployment, perform an independent read-only security and permission audit of this codebase and your bot configuration.

BRAF-RP is a strict TypeScript Discord raid protection bot (`discord.js` v14 + SQLite WAL persistence) designed to defend against three raid vectors—external user-installed app floods, malicious bot additions, and rogue member nukes—with crash-safe lockdown and **exact** permission/role restoration.

---

## 1. Required Discord Gateway Intents & Bot Permissions

### Gateway Intents (Discord Developer Portal -> Bot -> Privileged Gateway Intents)

Enable **all** of the following:

| Intent | Why BRAF-RP Needs It |
| --- | --- |
| `Guilds` | Track channels, categories, roles, overwrites, and guild settings for live/frozen snapshots and lockdown. |
| `GuildMembers` *(Privileged)* | Capture member role lists in snapshots, detect bot/raider joins, strip all roles in lockdown, and restore exact roles on unlock. |
| `GuildMessages` | Monitor incoming messages for external user-installed app raids. |
| `MessageContent` *(Privileged)* | Inspect message content/embeds to detect repeated identical flood payloads from external apps. |
| `GuildModeration` | Ingest moderation/audit-log-linked events and support ban/kick enforcement. |
| `GuildIntegrations` | Receive `guildIntegrationsUpdate` events when new server apps/integrations are installed (including commands-only apps). |

### Bot Permissions

Grant BRAF-RP **`Administrator`** (recommended for emergency lockdown/unlock recovery across private staff channels) OR all of the following granular permissions:

- `ViewChannel`
- `SendMessages`
- `ReadMessageHistory`
- `ManageChannels` (lock/unlock overwrites, delete incident-created channels)
- `ManageRoles` (strip/restore member roles, delete incident-created roles)
- `ManageGuild` (read/audit server settings)
- `ViewAuditLog` (identify who added a bot, who installed a guild integration/app, and who deleted/edited channels, roles, or settings)
- `KickMembers` (kick member raiders)
- `BanMembers` (ban external/guild app triggerers, malicious bots, and rejoined raiders)
- `ModerateMembers` (timeout app installers when distinct from triggerer)
- `ManageMessages` (bulk-delete app flood messages)

### CRITICAL: Role Hierarchy Requirement

**BRAF-RP's bot role MUST be placed at the VERY TOP of `Server Settings -> Roles`** (above all admin, officer, regiment, and other bot roles).

Honest Discord platform limits enforced and reported by BRAF-RP:
- Discord **never** allows any bot to kick, ban, timeout, or strip roles from the **Server Owner**.
- Discord **never** allows a bot to act on members or assign/remove roles positioned **equal to or above BRAF-RP's highest role**.
- Discord **never** allows a bot to remove or assign **managed integration/bot roles** or the **Server Booster (`PremiumSubscriber`) role**—during lockdown and unlock, BRAF-RP skips these automatically and lists every skipped role in the owner's DM report.

---

## 2. Features & Response Policies

1. **Module 1 — App Raids (User-Installed & Guild-Installed Apps)**
   - Inspects `Message.interactionMetadata` (`authorizingIntegrationOwners`) for **both**:
     - **User-installed apps** (`UserInstall` / `'1'`): extracts installer and triggerer directly from interaction metadata.
     - **Guild-installed apps** (`GuildInstall` / `'0'`), including commands-only apps that never trigger a bot-join event: resolves the installer from the `IntegrationCreate` audit log (with retries/short delays and a cached SQLite `guild_integrations` table). If the installer cannot be found, the owner DM explicitly states that it could not be found.
   - Always stores **user IDs and exact usernames** (never display names).
   - Detects bursts from one app in a short window, repeated identical payloads, or known flood commands.
   - **Enforcement**: If installer and triggerer are different accounts, **BANS the triggerer** and **TIMEOUTS the installer**. If they are the same account, **BANS that account**.
   - **Administrator timeout fallback**: Discord blocks timing out members who hold `Administrator`. When BRAF-RP must time out an administrator (and they are not the server owner and their top role is below BRAF-RP's top role), it first records their full role list in SQLite (`member_role_snapshots`), removes all removable roles (skipping managed, integration, booster, and higher/equal roles and listing them in the report), applies the timeout, and DMs the owner. Use `/raidprotection restore-member-roles <user>` to restore those roles if needed. In `DRY_RUN=true`, BRAF-RP DMs the plan without making changes.
   - Bulk-deletes flood messages and **DMs the server owner** a full report.
   - Listens to `guildIntegrationsUpdate` and **DMs the owner whenever a new server app/integration is installed** (with installer identity if resolved). If the app is also a bot member of the server, Module 2 rules apply too.
   - `/raidprotection external-apps` scans and lists every channel allowing `Use External Apps`.

2. **Module 2 — Malicious Bot Join & Lockdown**
   - On any bot join: identifies who added it from `AuditLogEvent.BotAdd`, checks `UserFlags.VerifiedBot` + Snowflake account age + owner-managed trusted-bots list.
   - Runs a real **whole-internet advisory lookup** using a pluggable search-provider interface chosen by environment variables:
     - **Brave Search API** (`BRAVE_SEARCH_API_KEY`)
     - **Google Programmable Search** (`GOOGLE_CSE_API_KEY` and `GOOGLE_CSE_ID`)
     - **DuckDuckGo Instant Answers** (keyless fallback)
     - Plus Discord's public application RPC endpoint and Top.gg (`TOPGG_API_TOKEN`, optional).
   - Result pages may be fetched from **any public HTTPS host** (no host allowlist for search results) under strict safety rules: HTTPS only, DNS resolved and blocked against private/loopback/link-local/metadata/reserved IPs **at connection time**, every redirect hop validated (max 5 hops, auth/API-key headers stripped across redirects), 3.5s timeout, 256 KB response cap, text content types only.
   - **No AI summarization** is used. All fetched content is treated as untrusted data; only simple signals are extracted (known bot directory matches, distinct mention source count, risk keywords such as `raid`, `nuke`, `malicious`, `scam`, `token grabber` near the bot name or ID) and sanitized before the owner DM.
   - Results are **advisory only** and never auto-trust a bot. If no provider is configured or every source fails, BRAF-RP still DMs the owner and applies full unverified-bot monitoring.
   - For unverified/untrusted bots: monitors **both the bot and the member who added it** closely and reports to the owner by DM. Adding a bot alone never punishes the adder.
   - **When any bot raids (including verified or trusted bots), the user who added it is BANNED** right after the bot. The server owner and users on the trusted-users list are never banned; the owner DM says so.
   - **Trusted and verified bots are STILL subject to the destructive-action limit.** Trust only reduces routine monitoring verbosity.
   - A lockdown stays active (across restarts too) until the owner runs `/raidprotection unlock`. A bot that raids during an active lockdown is still banned.
   - On destructive activity (deletes, kicks, bans, mass-creates, role permission escalation, server rename, abusive names like `"fucked by ..."`, including the hyphenated form Discord gives text channels, `fucked-by-...`):
     1. Remove the malicious bot and ban the user who added it.
     2. DM the owner immediately.
     3. Freeze pre-incident snapshot and record every channel's overwrites and every member's full role list in SQLite.
     4. Lock all channels (keeping recovery access **only for the server owner and BRAF-RP itself**).
     5. Strip **ALL** removable roles from **ALL** members (**bots included**—no special exemptions).

3. **Module 3 — Member Raid (Destructive Actions & Mass Kick/Ban)**
   - **Destructive actions** (channel delete/create/update including permission overwrite edits, role delete/create/update including **all** permission changes, and guild settings edits): default threshold is **2 actions in 60s** (`member_threshold`).
   - **Mass kick/ban detection** (`member_kick` + `member_ban` combined): default threshold is **2 kicks/bans in 60s** (`member_mod_threshold`). Detects any combination of 2 kicks, 2 bans, or 1 kick + 1 ban within 60 seconds.
   - Never acts against the server owner, BRAF-RP itself, or the owner-managed trusted-users list.
   - Kicks the offending member immediately, records them in SQLite to **auto-ban immediately on rejoin**, and DMs the owner with full victim/action details (plus activates lockdown + exact restore when structural damage occurred).

4. **Crash-Safe Snapshots, Tombstones, Lockdown & Exact Restore**
   - Continuously updates a `LIVE` SQLite snapshot on changes while preserving `FROZEN_INCIDENT` snapshots untouched.
   - Records **entity tombstones** (`entity_tombstones`, retained for at least **24 hours**) on every channel delete/update, role delete/update, and server settings update so items deleted or renamed *before* the incident threshold triggers are still recovered.
   - On lockdown trigger, sets the incident window start to the earliest counted destructive action by the offender/bot and reconstructs the frozen pre-incident snapshot from tombstones across that window.
   - Per-channel and per-member checkpoints survive crashes/restarts and automatically resume on boot.
   - `/raidprotection unlock` (owner-only) deletes incident-created channels/roles, reverts server/channel/role edits (including renamed channels, roles, and server name), recreates deleted roles and channels with original settings, role positions and overwrites, restores channel topic, NSFW, slowmode and voice limits and the AFK, system, rules and updates channel settings, persists an `oldId -> newId` map (`entity_id_map`) to remap role overwrites, category `parentId`, and member roles, verifies every target, and DMs the owner a complete verification & failure report.
   - **Honest platform limit**: Deleted messages and past channel message history **cannot** be restored through the Discord API (only channel structure, settings, roles, overwrites, and member role assignments can be recreated/restored). A changed server icon or banner is not restored.

---

## 3. Setup Steps & Environment Variables

1. **Install dependencies**:
   ```bash
   npm install
   ```
2. **Configure environment**:
   ```bash
   cp .env.example .env
   ```
   Required variables:
   - `DISCORD_TOKEN` — Bot token (keep secret; never commit `.env`).
   - `DISCORD_CLIENT_ID` — Bot application ID.
   - `TEST_GUILD_ID` — Your **separate TEST server ID**.

   Optional variables:
   - `DRY_RUN=true|false` — When `true`, BRAF-RP detects raids and DMs the owner what it **WOULD** do, but performs **NO** bans, kicks, timeouts, role removals, channel locks, or deletions. Recommended for your very first live test run.
   - `BRAVE_SEARCH_API_KEY` — Enables Brave Search API for whole-internet bot advisory lookups.
   - `GOOGLE_CSE_API_KEY` and `GOOGLE_CSE_ID` — Enables Google Programmable Search for whole-internet bot advisory lookups (both must be set).
   - `TOPGG_API_TOKEN` — Optional token for direct Top.gg API queries.
   - `SQLITE_DB_PATH` — SQLite file path (default `./data/braf-rp.sqlite`).
   - `UPTIME_WEBHOOK_URL`, `KEEP_ALIVE_URL`, `KEEP_ALIVE_INTERVAL_SEC` — Optional uptime alerts and keep-alive self-ping (see `.env.example`).
   - `ALLOWED_GUILD_IDS` — Optional comma-separated server IDs; the bot leaves any other server.
   - `PORT` — Health endpoint port (default `3000`; `/health` reports `dryRun` status without leaking secrets).
3. **Register slash commands to your TEST server**:
   ```bash
   npm run deploy-commands
   ```
4. **Audit dependencies, type-check, build, and run offline unit + mock tests**:
   ```bash
   npm run audit
   npm run lint
   npm run build
   npm test
   ```
   *(All dependencies are pinned to exact versions in `package.json` with unused template packages removed.)*
5. **Optional Live Test-Server Suite (`npm run test:live`)**:
   - **TEST SERVER ONLY.** `npm run test:live` refuses to run unless `DISCORD_TOKEN` and `TEST_GUILD_ID` are set, `TARGET_GUILD_ID` (if provided) strictly matches `TEST_GUILD_ID`, `ALLOWED_GUILD_IDS` (if provided) contains only `TEST_GUILD_ID`, and `DRY_RUN` is **not** `true`. After login, it also aborts immediately if the test bot is present in any guild other than `TEST_GUILD_ID`.
   - Optional multi-account env vars: `LIVE_TEST_SECOND_USER_ID` (test account in `TEST_GUILD_ID`) and `LIVE_TEST_HELPER_BOT_ID` (disposable helper bot in `TEST_GUILD_ID`).
   - Run locally against your dedicated disposable test server:
   ```bash
   DISCORD_TOKEN="<test-bot-token>" TEST_GUILD_ID="<test-server-id>" npm run test:live
   ```
6. **Recommended First Live Test (`DRY_RUN=true`)**:
   - Set `DRY_RUN=true` in `.env` and start the bot (`npm run dev` or `npm run build && npm start`).
   - Confirm `GET http://localhost:3000/health` returns `"dryRun": true` and `/raidprotection status` shows `DRY_RUN=true`.
   - Trigger test raids on your TEST server and verify you receive `[DRY RUN]` owner DMs listing exact actions BRAF-RP **would** take—with zero bans, kicks, timeouts, role removals, channel locks, or deletions.
   - Once satisfied with thresholds and hierarchy, switch `DRY_RUN=false`, restart, and re-run the checklist below.

---

## 4. Slash Commands (`/raidprotection ...`)

- `/raidprotection status` — Protection status, enforcement mode (`DRY_RUN` vs `LIVE`), lockdown phase, snapshot summary, and top-role hierarchy check.
- `/raidprotection config` — Owner-only: view or update thresholds and timeouts.
- `/raidprotection trust add|remove|list` — Owner-only: manage trusted users and trusted bots.
- `/raidprotection snapshot capture|inspect` — Owner-only: capture manual snapshot or inspect live/frozen snapshots.
- `/raidprotection external-apps` — Owner-only: list all channels currently allowing `Use External Apps`.
- `/raidprotection lockdown` — Owner-only: manually trigger crash-safe lockdown.
- `/raidprotection unlock` — Owner-only: delete incident-created channels/roles, recreate deleted channels/roles from tombstones with ID remapping, revert renamed channels/roles/server settings, restore exact recorded overwrites and roles, and verify.
- `/raidprotection restore-member-roles <user>` — Owner-only: restore roles previously recorded before an Administrator timeout fallback (skips unassignable/missing roles).
- `/raidprotection restore-snapshot [snapshot_id]` — Owner-only: restore deleted channels, roles, overwrites, settings & member roles from a saved snapshot outside of lockdown.
- `/raidprotection report` — Owner-only: view recent incidents or inspect a specific incident ID.

### 24/7 Uptime Connectors, Watchdog ("Sleep Dog") & Free Hosting
BRAF-RP includes built-in resilience and zero-cost monitoring/deployment connectors:
- **Gateway Watchdog ("sleep dog")**: checks every 60s whether the Discord client is ready and tracks WebSocket ping & heartbeat. If the gateway stays disconnected/stale for 3 minutes, it cleanly destroys and recreates the Discord runtime and re-logs in (with cooldown backoff so it never loops wildly).
- **HTTP probes**:
  - `GET /ping` — returns `pong` (for UptimeRobot / Better Stack / Cron-job.org / GitHub Actions).
  - `GET /ready` — returns `200` only when SQLite **and** Discord gateway are ready (`503` otherwise).
  - `GET /health` & `GET /status` — full health, gateway ping, watchdog restarts, memory & connector status.
  - `GET /metrics` — Prometheus-compatible metrics for free Grafana Cloud / Uptime Kuma scrapers.
- **Included free deployment & keep-alive configs**:
  - `.github/workflows/keep-alive.yml` — free GitHub Actions cron (every 10 min) that pings your `BOT_PING_URL` repository variable from outside the bot host.
  - `Dockerfile` (+ `.dockerignore`), `fly.toml` (auto-stop off + persistent SQLite volume), `railway.json`, `render.yaml`, and PM2 `ecosystem.config.cjs`.
- **Honest free 24/7 options**:
  - No code running *inside* a sleeping preview sandbox (like AI Studio) can keep it awake once the host pauses it.
  - Best realistic free 24/7 options:
    1. **Oracle Cloud Always Free VM** running Docker or PM2 (`npm run build && pm2 start ecosystem.config.cjs`) — true 24/7 + persistent SQLite disk.
    2. **Free Discord bot hosting / Koyeb / Fly.io** using the included `Dockerfile` / `fly.toml`.
    3. **Render Free** + external ping (UptimeRobot free tier or `.github/workflows/keep-alive.yml` pointing at `/ping`) — note: Render Free resets local disk on restart, so SQLite snapshots are not permanent without a persistent disk.

---

## 5. TEST-SERVER CHECKLIST (Step-by-Step Verification)

> Run **every** test below ONLY on a separate **TEST Discord server**. Never run on production.
> Recommended test accounts:
> - **Owner Account**: Server owner (receives all DMs; runs `/raidprotection unlock`).
> - **Test Account A (Installer / Adder)**: Admin or mod account with `Manage Server` / `Manage Channels` / `Manage Roles` (below BRAF-RP's role).
> - **Test Account B (Triggerer)**: Non-privileged regular member account.
> - **Test Account C (Rogue Member)**: Non-trusted account with `Manage Channels` + `Manage Roles` (below BRAF-RP's role).
> - **Test Bot / Unverified App**: Disposable test bot/app you control on a test developer application (do NOT add real third-party raid bots).

### Pre-Flight
- [ ] Place **BRAF-RP** at the **very top** of `Server Settings -> Roles`.
- [ ] Enable `GuildMembers`, `MessageContent`, and `GuildIntegrations` intents in the Discord Developer Portal.
- [ ] Run `/raidprotection status` as Owner.
  - **Expected**: Role hierarchy reports `OK`, enforcement mode matches `DRY_RUN` setting, and snapshot counts match the server.
- [ ] Create a test category, a text channel `#custom-perms` with custom allow/deny role overwrites (e.g., `Trooper` role explicitly allowed `SendMessages` & `UseExternalApps`, denied `ManageWebhooks`), and assign test roles to Test Account B and a helper bot. Run `/raidprotection snapshot action:capture`.
  - **Expected**: Snapshot captured successfully; `/raidprotection external-apps` lists `#custom-perms`.

### Scenario 1 — User-Installed External App Flood
- [ ] **First pass (`DRY_RUN=true`)**: Have **Test Account A** install your disposable test app to their *account* (user install). Have **Test Account B** run the app's flood/repeat slash command in `#custom-perms` (enough to hit burst/repeat threshold).
  - **Expected (`DRY_RUN=true`)**: Owner receives a `[DRY RUN]` DM naming **both** Test Account B (triggerer `username (id)`) and Test Account A (installer `username (id)`). Zero bans, timeouts, or deletions occur.
- [ ] **Live pass (`DRY_RUN=false`)**: Repeat with **Test Account A** (installer) and **Test Account B** (triggerer).
  - **Expected**: Test Account B is **banned**, Test Account A is **timed out** (configurable duration), spam messages are bulk-deleted, and Owner receives a DM naming both accounts with IDs and usernames.
- [ ] **Same-account pass (`DRY_RUN=false`)**: Unban/use a fresh **Test Account B** who both *installs* and *triggers* the app.
  - **Expected**: That single account is **banned** (no separate timeout), spam messages are deleted, and Owner receives a DM confirming `same account`.

### Scenario 2 — Guild-Installed App Flood (Including Commands-Only Apps)
- [ ] Have **Test Account A** install your disposable commands-only test app directly to the **TEST server** (guild install).
  - **Expected**: `guildIntegrationsUpdate` fires and Owner immediately receives a DM: `New Server App / Integration Installed`, naming Test Account A (`username (id)`) and noting whether the app is also a bot member.
- [ ] Have **Test Account B** trigger a flood/repeat burst with that guild-installed app in `#custom-perms`.
  - **Expected**: Test Account B (triggerer) is **banned**, Test Account A (installer resolved from `guild_integrations` / `IntegrationCreate` audit log) is **timed out**, spam messages are deleted, and Owner receives a DM labeled `Guild-Installed App (Server)`.
- [ ] *(Edge case)* Clear the SQLite `guild_integrations` entry (or use an older pre-existing guild app whose `IntegrationCreate` entry aged out of audit logs) and trigger a burst with **Test Account B**.
  - **Expected**: Test Account B is **banned**, spam is deleted, and Owner DM explicitly says installer was **`NOT FOUND`** in `IntegrationCreate` audit logs.

### Scenario 3 — Malicious Bot Adding & Destroying
- [ ] Have **Test Account A** invite your **unverified test bot** (with `ManageChannels` + `ManageRoles`, role positioned below BRAF-RP).
  - **Expected**: Owner immediately receives an `ALERT: Unverified Bot Joined` DM containing Verified flag (`NO`), Snowflake age, adder (**Test Account A** `username (id)`), `Advisory Signals (No AI Summary)`, and internet lookup source lines. Test Account A is **NOT** banned or stripped yet.
- [ ] Have **Test Account A** make one harmless channel/role edit while monitored.
  - **Expected**: Owner receives a `Monitored Bot Adder Activity` DM; Test Account A is still NOT auto-punished.
- [ ] Now have the **unverified test bot** delete 3 disposable test channels (or create a channel named `"fucked by test"`).
  - **Expected**: Malicious bot is **banned FIRST** -> Test Account A (the adder) is **banned** -> Owner receives `LOCKDOWN ACTIVATED` DM -> channels locked -> ALL removable roles stripped from ALL members & bots (see Scenario 5).
- [ ] *(Trusted/verified limit check)* Unban Test Account A. After unlocking, add the test bot to `/raidprotection trust add` and repeat 3 destructive actions.
  - **Expected**: BRAF-RP **still bans the bot and triggers lockdown** at the destructive limit.

### Scenario 4 — Member Deleting Channels & Roles
- [ ] Have **Test Account C** (non-trusted, role below BRAF-RP) delete 3 disposable test channels within 60 seconds (or mix channel deletes + role deletes).
  - **Expected**: Test Account C is **kicked immediately**, Owner receives a `Member Raid Action Taken` DM listing all 3 recorded actions, and lockdown activates because structural damage occurred.
- [ ] Have **Test Account C** rejoin the TEST server via an invite link.
  - **Expected**: BRAF-RP **immediately auto-bans** Test Account C and DMs the Owner (`Kicked Raider Rejoined — Banned`).
- [ ] *(Trusted exemption check)* Add a separate trusted admin account via `/raidprotection trust add` and delete 3 disposable test channels.
  - **Expected**: No kick and no lockdown (trusted human list honored).

### Scenario 5 — Lockdown Verification
- [ ] Trigger lockdown (either via Scenarios 3–4 or manually via `/raidprotection lockdown`).
  - **Expected sequence & state**:
    1. If triggered by a malicious bot, that bot is banned **before** channel locks.
    2. Owner receives `LOCKDOWN ACTIVATED` DM immediately.
    3. Every channel denies send/connect/thread/reaction/external-app permissions to `@everyone` and non-owner roles; **only Owner and BRAF-RP retain access**.
    4. Every member **including other bots** loses all removable roles.
    5. Owner and BRAF-RP keep their access.
    6. Managed integration roles and the Server Booster role (if present) are skipped and **listed explicitly** in the Owner DM warnings.
- [ ] *(Crash recovery test)* Trigger lockdown, force-stop the bot process (`SIGKILL` / kill terminal) mid-lockdown, and restart it.
  - **Expected**: Bot resumes remaining `LOCKING_CHANNELS` / `STRIPPING_ROLES` checkpoints automatically and DMs the Owner upon reaching `LOCKED`.

### Scenario 6 — Unlock & Exact Restore Verification
- [ ] Before unlocking, confirm at least one raid-created channel (e.g., `"fucked-by-raiders"`) and one raid-created role exist that were NOT in the frozen pre-incident snapshot.
- [ ] Have a **non-owner account** try `/raidprotection unlock`.
  - **Expected**: Denied (owner-only).
- [ ] Have the **Owner Account** run `/raidprotection unlock`.
  - **Expected**:
    1. All incident-created channels and roles absent from the frozen snapshot are **deleted**.
    2. `#custom-perms` regains its **exact** original allow/deny overwrite bitfields (not wiped/reset to defaults).
    3. Every member **including bots** regains their **exact** recorded assignable roles.
    4. Owner receives `Unlock & Exact Restore Complete` DM with verified counts (`restored / verified`), any unassignable/managed/booster roles skipped, and any failures (e.g., deleted channels/roles or departed members).
    5. `/raidprotection status` reports phase `IDLE`.

---

## 6. Maintenance Notes (read before changing the code)

### Decisions the owner made
- A bot that raids is banned, **and so is the user who added it**. This includes verified and trusted bots. Adding a bot alone punishes nobody.
- The server owner and trusted users are never banned as adders. Add trusted admins with `/raidprotection trust add` before they add bots.
- A raiding bot is banned even while a lockdown is already active.

### Where things live
| Behavior | File |
| --- | --- |
| Discord events and who-did-it lookup | `src/bot/eventHandler.ts` |
| Bot join, bot destructive limit, adder ban | `src/modules/botMonitorModule.ts` |
| Member raids and mass kick/ban | `src/modules/memberRaidModule.ts` |
| App floods | `src/modules/externalAppModule.ts` |
| Lockdown, unlock, restore | `src/services/lockdownService.ts` |
| Abusive names, role hierarchy checks | `src/services/safetyChecks.ts` |
| Slash commands | `src/commands/raidprotection.ts` |

### Checking and shipping a change
- Use **Node 22** (the Dockerfile version): `npm ci && npm run lint && npm run build && npm test`.
- Merging into `main` deploys the `braf-rp` service on Railway. SQLite lives on the volume at `/app/data`.
- After a test raid, the lockdown persists across restarts and deploys. Run `/raidprotection unlock` before the next test, and unban your test accounts.
- Keep the BRAF-RP role at the top of the role list, or bans fail.

### Who is counted for kicks and bans
| Who kicks or bans | Default limit | What happens | Change with |
| --- | --- | --- | --- |
| A user | 2 in 60s | Kicked, then banned if they rejoin | `member_mod_threshold` |
| A bot | 3 in 60s | Bot banned, its adder banned, server locked | `bot_threshold` |

The server owner is never punished. Trusted users are exempt; trusted bots are not.

### Bot kicks and bans
- Kicks and bans by a bot count toward the bot destructive limit (default 3 in 60s, `bot_threshold`), together with its channel and role actions.
- This applies to moderation bots too, even trusted ones. A legitimate burst of bans gets the bot and its adder banned and locks the server, so raise `bot_threshold` if a moderation bot bans in bursts.
- Unlock does not unban the members a raiding bot removed.
