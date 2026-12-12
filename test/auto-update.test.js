'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { execFileSync, spawnSync } = require('node:child_process');

const {
  PERSONA_ID,
  DEFAULT_INTERVAL_HOURS,
  MIN_INTERVAL_HOURS,
  MAX_INTERVAL_HOURS,
  LOCK_STALE_MS,
  MAX_AUTO_UPDATE_CLI_BYTES,
  HARDENED_GIT_FLAGS,
  GITHUB_LATEST_RELEASE_URL,
  normalizeSemver,
  compareSemver,
  parseIntervalHours,
  isRunningInCliHarness,
  resolveAutoUpdatePaths,
  isCrewFlashMobManagingUpdates,
  readAutoUpdateState,
  writeAutoUpdateState,
  updateAutoUpdateConfig,
  isUpdateCheckDue,
  tryAcquireUpdateLock,
  fetchJsonHttps,
  verifyClonedManifestVersion,
  applyEdgelordUpdate,
  checkAndMaybeAutoUpdate,
  maybeSpawnBackgroundUpdateCheck,
  getAutoUpdateStatusSummary,
} = require('../lib/auto-update');
const { runCli } = require('../engine/cli');

const REPO_ROOT = path.resolve(__dirname, '..');
const SESSION_START_PATH = path.join(REPO_ROOT, 'hooks', 'session-start.js');
const WORKER_SCRIPT_PATH = path.join(REPO_ROOT, 'lib', 'auto-update.js');

function makeTempDir(prefix = 'edgelord-auto-upd-') {
  return fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), prefix)));
}

function createCleanEnv(cfgDir, extra = {}) {
  const base = { ...process.env };
  for (const key of [
    'CREW_HARNESS',
    'CREW_APP',
    'CREW_RUN_ID',
    'CREW_ACTIVE_PERSONA',
    'CREW_SOLO_PERSONA',
    'CREW_ENCLAVE',
    'CREW_NO_NETWORK',
    'CREW_AUTO_UPDATE',
    'CREW_AUTO_UPDATE_PERSONAS',
    'CREW_AUTO_UPDATE_ALLOW_IN_TEST',
    'EDGELORD_AUTO_UPDATE',
    'EDGELORD_LEVEL',
    'CREW_ENABLED',
    'CREW_EAGER_LOAD',
    'CLAUDE_PLUGIN_ROOT',
    'CLAUDECODE',
    'CLAUDE_CODE_ENTRYPOINT',
    'CODEX_THREAD_ID',
    'CODEX_SANDBOX',
    'CODEX_CI',
    'ANTIGRAVITY_CLI',
    'AGY_SESSION_ID',
    'ANTIGRAVITY_SESSION_ID',
    'ANTIGRAVITY_CONVERSATION_ID',
    'ANTIGRAVITY_AGENT',
    'AGY_CONFIG_DIR',
    'GROK_SESSION_ID',
    'GROK_HOOK_EVENT',
    'GROK_WORKSPACE_ROOT',
    'GROK_LEADER_SOCKET',
    'CURSOR_PLUGIN_ROOT',
    'CURSOR_AGENT',
    'CURSOR_TRACE_ID',
    'GEMINI_CLI',
    'GEMINI_EXTENSION_ROOT',
    'GEMINI_EXTENSION_DIR',
    'COPILOT_CLI',
    'GITHUB_COPILOT_CLI',
    'OPENCODE',
    'OPENCODE_SESSION_ID',
    'KILO_SESSION_ID',
    'PI_CODING_AGENT',
    'PI_CODING_AGENT_DIR',
    'OMP_SESSION_ID',
  ]) {
    delete base[key];
  }
  return { ...base, CREW_CONFIG_DIR: cfgDir, ...extra };
}

function writeFlashmobPresence(cfgDir, autoUpdateCfg = undefined) {
  const personasDir = path.join(cfgDir, 'registry', 'personas');
  fs.mkdirSync(personasDir, { recursive: true });
  fs.writeFileSync(
    path.join(personasDir, 'flashmob.json'),
    JSON.stringify({ id: 'flashmob', version: '0.8.9' }),
    'utf8'
  );
  if (autoUpdateCfg !== undefined) {
    fs.writeFileSync(
      path.join(cfgDir, 'auto-update.json'),
      JSON.stringify(autoUpdateCfg, null, 2),
      'utf8'
    );
  }
}

test('1. semver comparison, 24-hour default cadence validation, and due-time math', () => {
  assert.equal(PERSONA_ID, 'edgelord');
  assert.equal(DEFAULT_INTERVAL_HOURS, 24);
  assert.equal(MIN_INTERVAL_HOURS, 1);
  assert.equal(MAX_INTERVAL_HOURS, 168);
  assert.equal(LOCK_STALE_MS, 5 * 60 * 1000);
  assert.equal(GITHUB_LATEST_RELEASE_URL, 'https://api.github.com/repos/openasocket/EdgeLord/releases/latest');

  assert.equal(normalizeSemver('v0.2.4'), '0.2.4');
  assert.equal(normalizeSemver('0.2.3'), '0.2.3');
  assert.equal(normalizeSemver('not-a-version'), null);
  assert.equal(normalizeSemver('0.2.4; rm -rf /'), null);
  assert.equal(normalizeSemver('--upload-pack=evil'), null);

  assert.equal(compareSemver('0.2.4', '0.2.3'), 1);
  assert.equal(compareSemver('0.2.3', '0.2.3'), 0);
  assert.equal(compareSemver('0.2.2', '0.2.3'), -1);
  assert.equal(compareSemver('1.0.0', '0.99.99'), 1);
  assert.equal(compareSemver('0.2.4', '0.2.4-rc.1'), 1);

  assert.equal(parseIntervalHours(undefined), 24);
  assert.equal(parseIntervalHours(1), 1);
  assert.equal(parseIntervalHours(24), 24);
  assert.equal(parseIntervalHours(168), 168);
  assert.throws(() => parseIntervalHours(0), /Invalid auto-update interval/i);
  assert.throws(() => parseIntervalHours(169), /Invalid auto-update interval/i);
  assert.throws(() => parseIntervalHours(12.5), /Invalid auto-update interval/i);
  assert.throws(() => parseIntervalHours('abc'), /Invalid auto-update interval/i);
  assert.throws(() => parseIntervalHours(true), /Invalid auto-update interval/i);

  const t0 = Date.parse('2026-12-12T00:00:00.000Z');
  const dayMs = 24 * 60 * 60 * 1000;

  assert.equal(isUpdateCheckDue({ enabled: true, intervalHours: 24, lastCheckedAt: null }, t0).due, true);
  assert.equal(
    isUpdateCheckDue(
      { enabled: true, intervalHours: 24, lastCheckedAt: new Date(t0).toISOString() },
      t0 + dayMs - 60_000
    ).due,
    false
  );
  assert.equal(
    isUpdateCheckDue(
      { enabled: true, intervalHours: 24, lastCheckedAt: new Date(t0).toISOString() },
      t0 + dayMs
    ).due,
    true
  );
  assert.equal(
    isUpdateCheckDue({ enabled: false, intervalHours: 24, lastCheckedAt: null }, t0).due,
    false
  );
});

test('2. CrewFlashMob deferral prevents duplicate checks/races and yields back when FlashMob disables persona updates', async () => {
  const tmp = makeTempDir('edgelord-auto-upd-defer-');
  const cfgDir = path.join(tmp, 'crew-cfg');
  const fakeRoot = path.join(tmp, 'fake-edgelord');
  fs.mkdirSync(fakeRoot, { recursive: true });
  fs.writeFileSync(path.join(fakeRoot, 'package.json'), JSON.stringify({ name: 'edgelord', version: '0.2.3' }), 'utf8');

  try {
    const env = createCleanEnv(cfgDir, { CLAUDECODE: '1' });

    // (a) Absent flashmob.json -> NOT deferred
    assert.equal(isCrewFlashMobManagingUpdates(env).deferred, false);

    // (b) flashmob.json present + no auto-update.json (FlashMob defaults: enabled=true, updatePersonas=true) -> DEFER
    writeFlashmobPresence(cfgDir);
    assert.equal(isCrewFlashMobManagingUpdates(env).deferred, true);

    const deferredCheck = await checkAndMaybeAutoUpdate({
      env,
      rootDir: fakeRoot,
      force: true,
      fetchLatest: async () => {
        throw new Error('fetchLatest MUST NOT be called when deferred to CrewFlashMob');
      },
    });
    assert.equal(deferredCheck.ok, true);
    assert.equal(deferredCheck.checked, false);
    assert.equal(deferredCheck.updated, false);
    assert.equal(deferredCheck.deferred, true);
    assert.equal(deferredCheck.status, 'deferred_to_flashmob');

    const deferredSpawn = maybeSpawnBackgroundUpdateCheck({
      env,
      allowInTest: true,
      spawn: () => {
        throw new Error('spawn MUST NOT run when deferred to CrewFlashMob');
      },
    });
    assert.equal(deferredSpawn.spawned, false);
    assert.equal(deferredSpawn.reason, 'deferred_to_flashmob');

    const statusSummary = getAutoUpdateStatusSummary({ env, rootDir: fakeRoot });
    assert.equal(statusSummary.deferredToFlashmob, true);
    assert.equal(statusSummary.status, 'deferred_to_flashmob');
    assert.equal(statusSummary.checkDue, false);

    // (c) flashmob.json present + auto-update.json explicitly enabled + updatePersonas=true -> DEFER
    writeFlashmobPresence(cfgDir, { enabled: true, updatePersonas: true, intervalHours: 8 });
    assert.equal(isCrewFlashMobManagingUpdates(env).deferred, true);

    // (d) flashmob.json present + auto-update.json sets updatePersonas: false -> DO NOT DEFER (solo owns it)
    writeFlashmobPresence(cfgDir, { enabled: true, updatePersonas: false, intervalHours: 8 });
    assert.equal(isCrewFlashMobManagingUpdates(env).deferred, false);
    let soloFetchCount = 0;
    const soloRes = await checkAndMaybeAutoUpdate({
      env,
      rootDir: fakeRoot,
      fetchLatest: async () => {
        soloFetchCount += 1;
        return { ok: true, version: '0.2.3', source: 'mock' };
      },
    });
    assert.equal(soloRes.ok, true);
    assert.equal(soloRes.checked, true);
    assert.equal(soloRes.status, 'up_to_date');
    assert.equal(soloFetchCount, 1);

    // (e) flashmob.json present + auto-update.json sets enabled: false -> DO NOT DEFER
    writeFlashmobPresence(cfgDir, { enabled: false, updatePersonas: true, intervalHours: 8 });
    assert.equal(isCrewFlashMobManagingUpdates(env).deferred, false);

    // (f) flashmob.json present + CREW_AUTO_UPDATE_PERSONAS=0 -> DO NOT DEFER
    writeFlashmobPresence(cfgDir, { enabled: true, updatePersonas: true, intervalHours: 8 });
    const envNoPersonas = createCleanEnv(cfgDir, { CLAUDECODE: '1', CREW_AUTO_UPDATE_PERSONAS: '0' });
    assert.equal(isCrewFlashMobManagingUpdates(envNoPersonas).deferred, false);

    // (g) Symlink at flashmob.json is NOT trusted (fail-closed)
    const decoyTarget = path.join(tmp, 'decoy.json');
    fs.writeFileSync(decoyTarget, JSON.stringify({ id: 'flashmob' }), 'utf8');
    const regFile = path.join(cfgDir, 'registry', 'personas', 'flashmob.json');
    fs.unlinkSync(regFile);
    fs.symlinkSync(decoyTarget, regFile);
    assert.equal(isCrewFlashMobManagingUpdates(env).deferred, false);
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test('3. 24h cadence, CLI harness vs Crew Desktop (CREW_APP=1), enclave, and kill-switch guards', async () => {
  const tmp = makeTempDir('edgelord-auto-upd-guards-');
  const cfgDir = path.join(tmp, 'crew-cfg');
  const fakeRoot = path.join(tmp, 'fake-edgelord');
  fs.mkdirSync(fakeRoot, { recursive: true });
  fs.writeFileSync(path.join(fakeRoot, 'package.json'), JSON.stringify({ name: 'edgelord', version: '0.2.3' }), 'utf8');

  try {
    const t0 = Date.parse('2026-12-12T10:00:00.000Z');

    // (a) Crew Desktop (`CREW_APP=1`) NEVER applies even if CLAUDECODE=1 or explicit harness is set
    let applyCalls = 0;
    const desktopEnv = createCleanEnv(cfgDir, { CREW_APP: '1', CLAUDECODE: '1' });
    assert.equal(isRunningInCliHarness(desktopEnv).isCliHarness, false);
    assert.equal(isRunningInCliHarness(desktopEnv, 'claude').isCliHarness, false);
    const desktopRes = await checkAndMaybeAutoUpdate({
      env: desktopEnv,
      rootDir: fakeRoot,
      nowMs: t0,
      fetchLatest: async () => ({ ok: true, version: '0.2.4', source: 'mock' }),
      applyUpdate: async () => {
        applyCalls += 1;
        return { ok: true, installedVersion: '0.2.4' };
      },
    });
    assert.equal(desktopRes.ok, true);
    assert.equal(desktopRes.checked, true);
    assert.equal(desktopRes.updated, false);
    assert.equal(desktopRes.updateAvailable, true);
    assert.equal(desktopRes.status, 'skipped_non_cli');
    assert.equal(applyCalls, 0);

    // State file persisted at $CREW_CONFIG_DIR/auto-update/edgelord.json with 0o600 permissions
    const { statePath } = resolveAutoUpdatePaths(desktopEnv);
    assert.equal(statePath, path.join(cfgDir, 'auto-update', 'edgelord.json'));
    const st = fs.lstatSync(statePath);
    assert.equal(st.isFile(), true);
    if (process.platform !== 'win32') {
      assert.equal(st.mode & 0o777, 0o600, 'auto-update state file must be 0o600');
    }

    // (b) 12 hours later inside Claude Code -> throttled (< 24h)
    let fetchCalls = 0;
    const claudeEnv = createCleanEnv(cfgDir, { CLAUDECODE: '1' });
    assert.equal(isRunningInCliHarness(claudeEnv).isCliHarness, true);
    const throttled = await checkAndMaybeAutoUpdate({
      env: claudeEnv,
      rootDir: fakeRoot,
      nowMs: t0 + 12 * 60 * 60 * 1000,
      fetchLatest: async () => {
        fetchCalls += 1;
        return { ok: true, version: '0.2.4', source: 'mock' };
      },
    });
    assert.equal(throttled.checked, false);
    assert.equal(throttled.reason, 'not_due');
    assert.equal(fetchCalls, 0);

    // (c) 24 hours later inside Claude Code -> due -> applies update automatically
    const updated = await checkAndMaybeAutoUpdate({
      env: claudeEnv,
      rootDir: fakeRoot,
      nowMs: t0 + 24 * 60 * 60 * 1000,
      fetchLatest: async () => {
        fetchCalls += 1;
        return { ok: true, version: '0.2.4', source: 'mock' };
      },
      applyUpdate: async ({ latestVersion, harness }) => {
        applyCalls += 1;
        assert.equal(latestVersion, '0.2.4');
        assert.equal(harness, 'claude');
        return { ok: true, method: 'mock-install', installedVersion: '0.2.4' };
      },
    });
    assert.equal(updated.ok, true);
    assert.equal(updated.checked, true);
    assert.equal(updated.updated, true);
    assert.equal(updated.status, 'updated');
    assert.equal(updated.previousVersion, '0.2.3');
    assert.equal(updated.installedVersion, '0.2.4');
    assert.equal(fetchCalls, 1);
    assert.equal(applyCalls, 1);

    // (d) Enclave & no-network modes hard-block even with force: true
    for (const blockVar of [{ CREW_ENCLAVE: '1' }, { CREW_NO_NETWORK: '1' }]) {
      const blockedEnv = createCleanEnv(cfgDir, { CLAUDECODE: '1', ...blockVar });
      const blockedRes = await checkAndMaybeAutoUpdate({
        env: blockedEnv,
        rootDir: fakeRoot,
        nowMs: t0 + 72 * 60 * 60 * 1000,
        force: true,
        fetchLatest: async () => {
          throw new Error('fetchLatest MUST NOT be called in enclave/no-network mode');
        },
      });
      assert.equal(blockedRes.ok, true);
      assert.equal(blockedRes.checked, false);
      assert.equal(blockedRes.status, 'skipped_enclave');
    }

    // (e) Env kill-switches (`CREW_AUTO_UPDATE=0`, `EDGELORD_AUTO_UPDATE=0`) disable without clobbering persisted enabled
    const killedEnv = createCleanEnv(cfgDir, { CLAUDECODE: '1', CREW_AUTO_UPDATE: '0' });
    const killedRes = await checkAndMaybeAutoUpdate({
      env: killedEnv,
      rootDir: fakeRoot,
      nowMs: t0 + 72 * 60 * 60 * 1000,
      fetchLatest: async () => {
        throw new Error('fetchLatest MUST NOT run when CREW_AUTO_UPDATE=0');
      },
    });
    assert.equal(killedRes.checked, false);
    assert.equal(killedRes.status, 'skipped_disabled');

    // Updating intervalHours under CREW_AUTO_UPDATE=0 preserves persisted enabled=true
    updateAutoUpdateConfig({ intervalHours: 48 }, { env: killedEnv, rootDir: fakeRoot });
    const rereadNormal = readAutoUpdateState({ env: claudeEnv, rootDir: fakeRoot });
    assert.equal(rereadNormal.enabled, true);
    assert.equal(rereadNormal.intervalHours, 48);

    // Persisted disable stops checks
    updateAutoUpdateConfig({ enabled: false }, { env: claudeEnv, rootDir: fakeRoot });
    const disabledRes = await checkAndMaybeAutoUpdate({
      env: claudeEnv,
      rootDir: fakeRoot,
      nowMs: t0 + 96 * 60 * 60 * 1000,
      fetchLatest: async () => {
        throw new Error('fetchLatest MUST NOT run when disabled');
      },
    });
    assert.equal(disabledRes.checked, false);
    assert.equal(disabledRes.status, 'skipped_disabled');
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test('4. symlink fail-closed state/lock protection, exclusive wx lockfile, and 5-minute stale lock recovery', async () => {
  const tmp = makeTempDir('edgelord-auto-upd-lock-');
  const cfgDir = path.join(tmp, 'crew-cfg');
  const env = createCleanEnv(cfgDir, { CODEX_THREAD_ID: 'thr-1' });
  const { autoUpdateDir, statePath, lockPath } = resolveAutoUpdatePaths(env);

  try {
    fs.mkdirSync(autoUpdateDir, { recursive: true });

    // (a) Active fresh lock blocks concurrent check and background spawn
    const t0 = Date.now();
    const release1 = tryAcquireUpdateLock(lockPath, cfgDir, t0);
    assert.equal(typeof release1, 'function');
    assert.equal(tryAcquireUpdateLock(lockPath, cfgDir, t0 + 1000), null, 'fresh lock must reject second acquirer');

    const lockedCheck = await checkAndMaybeAutoUpdate({
      env,
      force: true,
      nowMs: t0 + 1000,
      fetchLatest: async () => {
        throw new Error('fetchLatest MUST NOT run while locked');
      },
    });
    assert.equal(lockedCheck.checked, false);
    assert.equal(lockedCheck.status, 'locked');

    const lockedSpawn = maybeSpawnBackgroundUpdateCheck({
      env,
      nowMs: t0 + 1000,
      allowInTest: true,
      spawn: () => {
        throw new Error('spawn MUST NOT run while locked');
      },
    });
    assert.equal(lockedSpawn.spawned, false);
    assert.equal(lockedSpawn.reason, 'locked');

    // (b) Stale lock (>= 5 minutes old) is safely recovered
    const staleMtimeSec = (t0 - LOCK_STALE_MS - 10_000) / 1000;
    fs.utimesSync(lockPath, staleMtimeSec, staleMtimeSec);
    const release2 = tryAcquireUpdateLock(lockPath, cfgDir, t0);
    assert.equal(typeof release2, 'function', 'stale lock >= 5m must be recovered');
    // Releasing the old owner handle MUST NOT unlink the new owner's lock
    release1();
    assert.equal(fs.existsSync(lockPath), true, 'expired owner release must not unlink new owner lock');
    release2();
    assert.equal(fs.existsSync(lockPath), false);

    // (c) Symlink at edgelord.lock is refused fail-closed
    const outsideTarget = path.join(tmp, 'outside.txt');
    fs.writeFileSync(outsideTarget, 'untouched\n', 'utf8');
    fs.symlinkSync(outsideTarget, lockPath);
    assert.equal(tryAcquireUpdateLock(lockPath, cfgDir, t0), null);
    assert.equal(fs.readFileSync(outsideTarget, 'utf8'), 'untouched\n');
    fs.unlinkSync(lockPath);

    // (d) Symlink at edgelord.json is refused fail-closed on read, write, check, and spawn
    fs.symlinkSync(outsideTarget, statePath);
    assert.throws(() => writeAutoUpdateState({ enabled: true }, { env }), /Refusing symlink/i);
    assert.equal(fs.readFileSync(outsideTarget, 'utf8'), 'untouched\n');

    const symState = readAutoUpdateState({ env });
    assert.equal(symState.lastCheckStatus, 'symlink_rejected');
    assert.equal(symState.enabled, false);

    const symCheck = await checkAndMaybeAutoUpdate({
      env,
      force: true,
      fetchLatest: async () => {
        throw new Error('fetchLatest MUST NOT run when state file is symlink');
      },
    });
    assert.equal(symCheck.ok, false);
    assert.equal(symCheck.status, 'symlink_rejected');

    const symSpawn = maybeSpawnBackgroundUpdateCheck({
      env,
      allowInTest: true,
      spawn: () => {
        throw new Error('spawn MUST NOT run when state file is symlink');
      },
    });
    assert.equal(symSpawn.spawned, false);
    assert.equal(symSpawn.reason, 'symlink_rejected');

    // (e) Directory symlink at $CREW_CONFIG_DIR/auto-update is refused fail-closed
    fs.unlinkSync(statePath);
    fs.rmdirSync(autoUpdateDir);
    const outsideDir = path.join(tmp, 'outside-dir');
    fs.mkdirSync(outsideDir, { recursive: true });
    fs.symlinkSync(outsideDir, autoUpdateDir);
    assert.throws(() => writeAutoUpdateState({ enabled: true }, { env }), /Refusing symlink/i);
    assert.equal(readAutoUpdateState({ env }).lastCheckStatus, 'symlink_rejected');
    assert.equal(tryAcquireUpdateLock(lockPath, cfgDir, t0), null);

    // (f) Prototype-pollution harness names are safely rejected as non-CLI
    assert.equal(isRunningInCliHarness(env, '__proto__').isCliHarness, false);
    assert.equal(isRunningInCliHarness(env, 'constructor').isCliHarness, false);
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test('5. HTTPS-only URL guard, dirty worktree protection, hardened git flags, and standalone tag-version verification', async () => {
  const tmp = makeTempDir('edgelord-auto-upd-git-');
  const cfgDir = path.join(tmp, 'crew-cfg');
  const repo = path.join(tmp, 'repo');
  const env = createCleanEnv(cfgDir, { CODEX_THREAD_ID: 'thr-2' });

  try {
    // (a) Non-HTTPS and credentialed URLs are rejected before any network call
    await assert.rejects(() => fetchJsonHttps('http://api.github.com/repos/openasocket/EdgeLord/releases/latest'), /non-HTTPS/i);
    await assert.rejects(() => fetchJsonHttps('file:///etc/passwd'), /non-HTTPS/i);
    await assert.rejects(() => fetchJsonHttps('https://user:pass@api.github.com/repos/openasocket/EdgeLord/releases/latest'), /credentialed/i);
    await assert.rejects(() => fetchJsonHttps('not a url'), /Invalid URL/i);

    // (b) Dirty local git worktree refuses automatic overwrite and reports update_available
    fs.mkdirSync(repo, { recursive: true });
    execFileSync('git', ['init', '-b', 'main'], { cwd: repo, stdio: 'ignore' });
    execFileSync('git', ['config', 'user.email', 'test@example.com'], { cwd: repo, stdio: 'ignore' });
    execFileSync('git', ['config', 'user.name', 'Test'], { cwd: repo, stdio: 'ignore' });
    execFileSync('git', ['remote', 'add', 'origin', 'https://github.com/openasocket/EdgeLord.git'], { cwd: repo, stdio: 'ignore' });
    fs.writeFileSync(path.join(repo, 'package.json'), JSON.stringify({ name: 'edgelord', version: '0.2.3' }), 'utf8');
    execFileSync('git', ['add', 'package.json'], { cwd: repo, stdio: 'ignore' });
    execFileSync('git', ['commit', '-m', 'init'], { cwd: repo, stdio: 'ignore' });
    fs.writeFileSync(path.join(repo, 'uncommitted.txt'), 'wip\n', 'utf8');

    const dirtyApply = applyEdgelordUpdate({ latestVersion: '0.2.4', rootDir: repo, env, harness: 'codex' });
    assert.equal(dirtyApply.ok, false);
    assert.equal(dirtyApply.skippedDirtyWorktree, true);
    assert.match(dirtyApply.error, /uncommitted changes/i);

    const dirtyCheck = await checkAndMaybeAutoUpdate({
      env,
      rootDir: repo,
      force: true,
      fetchLatest: async () => ({ ok: true, version: '0.2.4', source: 'mock' }),
    });
    assert.equal(dirtyCheck.ok, true);
    assert.equal(dirtyCheck.updated, false);
    assert.equal(dirtyCheck.updateAvailable, true);
    assert.equal(dirtyCheck.status, 'update_available');

    // (c) Hardened git flags include required safety overrides
    assert.ok(HARDENED_GIT_FLAGS.includes('core.hooksPath=/dev/null'));
    assert.ok(HARDENED_GIT_FLAGS.includes('core.symlinks=false'));
    assert.ok(HARDENED_GIT_FLAGS.includes('protocol.file.allow=never'));
    assert.ok(HARDENED_GIT_FLAGS.includes('core.fsmonitor=false'));

    // (d) Standalone install rejects invalid/prerelease/injection target versions
    const standaloneDir = path.join(tmp, 'standalone');
    fs.mkdirSync(standaloneDir, { recursive: true });
    fs.writeFileSync(path.join(standaloneDir, 'package.json'), JSON.stringify({ name: 'edgelord', version: '0.2.3' }), 'utf8');
    assert.equal(applyEdgelordUpdate({ latestVersion: '0.2.4; id', rootDir: standaloneDir, env }).ok, false);
    assert.equal(applyEdgelordUpdate({ latestVersion: '0.2.4-rc.1', rootDir: standaloneDir, env }).ok, false);

    // (e) Standalone clone checks manifest version match and rejects mismatched tag vs package.json/crew-persona.json
    const mismatchDir = path.join(tmp, 'mismatch');
    fs.mkdirSync(mismatchDir, { recursive: true });
    fs.writeFileSync(path.join(mismatchDir, 'package.json'), JSON.stringify({ name: 'edgelord', version: '0.2.3' }), 'utf8');
    fs.writeFileSync(path.join(mismatchDir, 'crew-persona.json'), JSON.stringify({ id: 'edgelord', version: '0.2.3' }), 'utf8');
    assert.equal(verifyClonedManifestVersion(mismatchDir, '0.2.4').ok, false);

    const personaMismatchDir = path.join(tmp, 'persona-mismatch');
    fs.mkdirSync(personaMismatchDir, { recursive: true });
    fs.writeFileSync(path.join(personaMismatchDir, 'package.json'), JSON.stringify({ name: 'edgelord', version: '0.2.4' }), 'utf8');
    fs.writeFileSync(path.join(personaMismatchDir, 'crew-persona.json'), JSON.stringify({ id: 'edgelord', version: '0.2.3' }), 'utf8');
    assert.equal(verifyClonedManifestVersion(personaMismatchDir, '0.2.4').ok, false);

    // (f) Standalone clone succeeds when tag matches both manifests and invokes install-all with harness
    const gitCalls = [];
    const installCalls = [];
    const cloneOk = applyEdgelordUpdate({
      latestVersion: '0.2.4',
      rootDir: standaloneDir,
      env,
      harness: 'claude',
      gitRunner: (args) => {
        gitCalls.push(args);
        const destDir = args[args.length - 1];
        fs.mkdirSync(path.join(destDir, 'scripts'), { recursive: true });
        fs.writeFileSync(path.join(destDir, 'package.json'), JSON.stringify({ name: 'edgelord', version: '0.2.4' }), 'utf8');
        fs.writeFileSync(path.join(destDir, 'crew-persona.json'), JSON.stringify({ id: 'edgelord', version: '0.2.4' }), 'utf8');
        fs.writeFileSync(path.join(destDir, 'scripts', 'install-all.js'), '// stub\n', 'utf8');
        return { ok: true, status: 0, stdout: '', stderr: '' };
      },
      installRunner: (scriptPath, opts) => {
        installCalls.push({ scriptPath, harness: opts.harness });
        return { ok: true, status: 0, stdout: '', stderr: '' };
      },
    });
    assert.equal(cloneOk.ok, true);
    assert.equal(cloneOk.method, 'release-clone-install');
    assert.equal(cloneOk.installedVersion, '0.2.4');
    assert.equal(gitCalls.length, 1);
    assert.deepEqual(gitCalls[0].slice(0, 6), ['clone', '--depth', '1', '--branch', 'v0.2.4', '--']);
    assert.equal(installCalls.length, 1);
    assert.equal(installCalls[0].harness, 'claude');
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test('6. maybeSpawnBackgroundUpdateCheck obeys test-context, fast-path, detached unref, and zero-stdout SessionStart + CLI wiring', async () => {
  const tmp = makeTempDir('edgelord-auto-upd-wire-');
  const cfgDir = path.join(tmp, 'crew-cfg');
  const repo = path.join(tmp, 'workspace');
  fs.mkdirSync(repo, { recursive: true });

  try {
    const t0 = Date.parse('2026-12-12T00:00:00.000Z');
    const agyEnv = createCleanEnv(cfgDir, { ANTIGRAVITY_CLI: '1' });

    // (a) Default test context (`NODE_TEST_CONTEXT` set by node --test) blocks background spawn
    const blockedInTest = maybeSpawnBackgroundUpdateCheck({
      env: agyEnv,
      nowMs: t0,
      spawn: () => {
        throw new Error('spawn MUST NOT fire under NODE_TEST_CONTEXT without allowInTest');
      },
    });
    assert.equal(blockedInTest.spawned, false);
    assert.equal(blockedInTest.reason, 'test_context');

    // (b) When allowed, spawns detached unref'd background worker with stdio: ignore and shell: false
    const spawnedCalls = [];
    let unrefCalled = false;
    const mockSpawn = (cmd, args, opts) => {
      spawnedCalls.push({ cmd, args, opts });
      return {
        unref() {
          unrefCalled = true;
        },
      };
    };

    const first = maybeSpawnBackgroundUpdateCheck({
      env: agyEnv,
      nowMs: t0,
      allowInTest: true,
      spawn: mockSpawn,
    });
    assert.equal(first.spawned, true);
    assert.equal(first.harness, 'antigravity');
    assert.equal(unrefCalled, true);
    assert.equal(spawnedCalls.length, 1);
    assert.equal(spawnedCalls[0].args[0], WORKER_SCRIPT_PATH);
    assert.deepEqual(spawnedCalls[0].args.slice(1), ['check', '--background', '--harness', 'antigravity']);
    assert.equal(spawnedCalls[0].opts.detached, true);
    assert.equal(spawnedCalls[0].opts.stdio, 'ignore');
    assert.equal(spawnedCalls[0].opts.shell, false);

    // (c) Within 24h window -> fast-path skips spawning
    writeAutoUpdateState(
      { enabled: true, intervalHours: 24, lastCheckedAt: new Date(t0).toISOString(), lastCheckStatus: 'up_to_date' },
      { env: agyEnv }
    );
    const tooSoon = maybeSpawnBackgroundUpdateCheck({
      env: agyEnv,
      nowMs: t0 + 18 * 60 * 60 * 1000,
      allowInTest: true,
      spawn: mockSpawn,
    });
    assert.equal(tooSoon.spawned, false);
    assert.equal(tooSoon.reason, 'not_due');
    assert.equal(spawnedCalls.length, 1);

    // (d) Crew Desktop (`CREW_APP=1`) NEVER spawns even after 48h
    const desktopSpawn = maybeSpawnBackgroundUpdateCheck({
      env: createCleanEnv(cfgDir, { CREW_APP: '1' }),
      nowMs: t0 + 48 * 60 * 60 * 1000,
      allowInTest: true,
      spawn: mockSpawn,
    });
    assert.equal(desktopSpawn.spawned, false);
    assert.equal(desktopSpawn.reason, 'non_cli_harness');

    // (e) Enclave NEVER spawns
    const enclaveSpawn = maybeSpawnBackgroundUpdateCheck({
      env: createCleanEnv(cfgDir, { ANTIGRAVITY_CLI: '1', CREW_ENCLAVE: '1' }),
      nowMs: t0 + 48 * 60 * 60 * 1000,
      allowInTest: true,
      spawn: mockSpawn,
    });
    assert.equal(enclaveSpawn.spawned, false);
    assert.equal(enclaveSpawn.reason, 'enclave');

    // (f) SessionStart hook emits EXACT 0 stdout bytes in standby mode
    const ssEnv = createCleanEnv(cfgDir, {
      HOME: tmp,
      USERPROFILE: tmp,
      XDG_CONFIG_HOME: path.join(tmp, '.config'),
      EDGELORD_STATE_DIR: path.join(tmp, 'state'),
      CLAUDECODE: '1',
    });
    const ssRes = spawnSync(process.execPath, [SESSION_START_PATH], {
      input: JSON.stringify({ session_id: 'auto-upd-standby', cwd: repo }),
      env: ssEnv,
      encoding: 'utf8',
      timeout: 5000,
    });
    assert.equal(ssRes.status, 0);
    assert.equal(ssRes.stdout, '', 'SessionStart standby must emit exact 0 stdout bytes');

    // (g) CLI `engine/cli.js update status|config|check` obeys <= 8 KiB budget and strict flag validation
    const cliEnv = createCleanEnv(cfgDir, { CLAUDECODE: '1' });
    const stRes = await runCli(['update', 'status', '--json'], { cwd: REPO_ROOT, env: cliEnv });
    assert.equal(stRes.exitCode, 0);
    assert.ok(Buffer.byteLength(stRes.stdout, 'utf8') <= MAX_AUTO_UPDATE_CLI_BYTES);
    const stJson = JSON.parse(stRes.stdout);
    assert.equal(stJson.persona, 'edgelord');
    assert.equal(stJson.intervalHours, 24);
    assert.equal(stJson.isCliHarness, true);

    const disableRes = await runCli(['update', 'config', '--disable', '--json'], { cwd: REPO_ROOT, env: cliEnv });
    assert.equal(disableRes.exitCode, 0);
    assert.equal(JSON.parse(disableRes.stdout).enabled, false);

    const cfg48Res = await runCli(['update', 'config', '--enable', '--interval-hours', '48', '--json'], {
      cwd: REPO_ROOT,
      env: cliEnv,
    });
    assert.equal(cfg48Res.exitCode, 0);
    assert.equal(JSON.parse(cfg48Res.stdout).enabled, true);
    assert.equal(JSON.parse(cfg48Res.stdout).intervalHours, 48);

    // Conflicting config flags exit 2
    const conflictRes = await runCli(['update', 'config', '--enable', '--disable', '--json'], {
      cwd: REPO_ROOT,
      env: cliEnv,
    });
    assert.equal(conflictRes.exitCode, 2);

    // Out-of-range interval exits 2
    const badIntervalRes = await runCli(['update', 'config', '--interval-hours', '0', '--json'], {
      cwd: REPO_ROOT,
      env: cliEnv,
    });
    assert.equal(badIntervalRes.exitCode, 2);

    // Enclave check via CLI emits skipped_enclave without touching network
    const enclaveCli = await runCli(['update', 'check', '--force', '--json'], {
      cwd: REPO_ROOT,
      env: createCleanEnv(cfgDir, { CLAUDECODE: '1', CREW_ENCLAVE: '1' }),
    });
    assert.equal(enclaveCli.exitCode, 0);
    assert.equal(JSON.parse(enclaveCli.stdout).status, 'skipped_enclave');

    // Background CLI check emits exact 0 stdout bytes
    const bgCli = await runCli(['update', 'check', '--background'], {
      cwd: REPO_ROOT,
      env: createCleanEnv(cfgDir, { CLAUDECODE: '1', CREW_ENCLAVE: '1' }),
    });
    assert.equal(bgCli.exitCode, 0);
    assert.equal(bgCli.stdout, '', 'update check --background must emit 0 stdout bytes');

    // Deferred CLI check with CrewFlashMob present returns deferred_to_flashmob
    writeFlashmobPresence(cfgDir);
    const deferCli = await runCli(['update', 'check', '--force', '--json'], { cwd: REPO_ROOT, env: cliEnv });
    assert.equal(deferCli.exitCode, 0);
    assert.equal(JSON.parse(deferCli.stdout).status, 'deferred_to_flashmob');

    // Direct worker script invocation in --background emits exact 0 stdout bytes
    const workerBg = spawnSync(
      process.execPath,
      [WORKER_SCRIPT_PATH, 'check', '--background', '--harness', 'claude'],
      {
        env: cliEnv,
        encoding: 'utf8',
        timeout: 5000,
      }
    );
    assert.equal(workerBg.status, 0);
    assert.equal(workerBg.stdout, '');
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});
