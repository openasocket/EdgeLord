'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('crypto');
const fs = require('fs');
const os = require('os');
const path = require('path');
const zlib = require('zlib');
const { spawnSync } = require('child_process');

const {
  TOOL_CATALOG,
  SUPPORTED_TOOLS,
  MIN_CREW_GRAPH_VERSION,
  CREW_GRAPH_RELEASE_BASE_URL,
  ToolInstallerError,
  parseSemver,
  compareSemver,
  evaluateCrewGraphVersion,
  verifyPathNoSymlinkLstat,
  parseSha256Sums,
  verifyBufferSha256,
  parseArgs,
  runInstallTools,
  runCli,
} = require('../scripts/install-tools');
const { MAX_SUMMARY_BYTES } = require('../engine/chaos-runner');
const { findSensitiveViolation } = require('../hooks/campaign');
const { findSecret, findSourceDlpViolation } = require('../hooks/guard');

const ROOT = path.join(__dirname, '..');
const INSTALL_TOOLS_PATH = path.join(ROOT, 'scripts', 'install-tools.js');

function makeTmpDir(prefix = 'edgelord-install-tools-') {
  return fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), prefix)));
}

function writeExecutableScript(dir, name, jsBody) {
  fs.mkdirSync(dir, { recursive: true });
  const scriptPath = path.join(dir, `${name}.stub.js`);
  fs.writeFileSync(scriptPath, `'use strict';\n${jsBody}\n`, 'utf8');
  const isWin = process.platform === 'win32';
  const wrapperPath = path.join(dir, isWin ? `${name}.cmd` : name);
  const wrapperBody = isWin
    ? `@echo off\r\n"${process.execPath}" "${scriptPath}" %*\r\n`
    : `#!/bin/sh\nexec "${process.execPath}" "${scriptPath}" "$@"\n`;
  fs.writeFileSync(wrapperPath, wrapperBody, { encoding: 'utf8', mode: 0o755 });
  if (!isWin) fs.chmodSync(wrapperPath, 0o755);
  return wrapperPath;
}

function runInstallerSubprocess(args, options = {}) {
  return spawnSync(process.execPath, [INSTALL_TOOLS_PATH, ...args], {
    cwd: options.cwd || ROOT,
    env: options.env || { PATH: process.env.PATH || '', HOME: options.cwd || ROOT, TMPDIR: os.tmpdir() },
    encoding: 'utf8',
    timeout: 15000,
    maxBuffer: 1024 * 1024,
  });
}

test('1. scripts/install-tools.js enforces zero curl|sh, shell: false, and lstatSync fail-closed invariants statically', () => {
  const source = fs.readFileSync(INSTALL_TOOLS_PATH, 'utf8');

  // Zero remote script piping or shell invocation anywhere in installer code.
  assert.equal(/\bcurl\b[^|\n]*\|\s*(?:ba|z|da|k)?sh\b/i.test(source), false, 'must never contain curl|sh');
  assert.equal(/\bwget\b[^|\n]*\|\s*(?:ba|z|da|k)?sh\b/i.test(source), false, 'must never contain wget|sh');
  assert.equal(/shell\s*:\s*true/.test(source), false, 'must never set shell: true');
  assert.equal(/\bexecSync\s*\(/.test(source), false, 'must never use execSync');
  assert.equal(/\bexec\s*\(/.test(source), false, 'must never use child_process.exec');
  assert.ok(/shell\s*:\s*false/.test(source), 'must explicitly pass shell: false');
  assert.ok(/fs\.lstatSync\s*\(/.test(source), 'must use fs.lstatSync for fail-closed symlink checks');

  // Every catalog strategy must use a clean package manager with zero shell pipes or metacharacters.
  assert.deepEqual(SUPPORTED_TOOLS, ['schemathesis', 'toxiproxy', 'k6', 'vegeta', 'cargo-fuzz', 'crew-graph']);
  assert.equal(new RegExp('openasocket/' + 'rustygraphify', 'i').test(source), false, 'must never reference private rustygraphify repo URL');
  assert.equal(TOOL_CATALOG['crew-graph'].homepage, 'https://github.com/openasocket/crew-graph');
  assert.equal(CREW_GRAPH_RELEASE_BASE_URL, 'https://github.com/openasocket/crew-graph/releases/latest/download');
  assert.deepEqual(TOOL_CATALOG['crew-graph'].strategies.darwin[0].args, [
    'install',
    '--git',
    'https://github.com/openasocket/crew-graph.git',
    '--locked',
    'crew-graph',
  ]);
  for (const spec of Object.values(TOOL_CATALOG)) {
    for (const stratList of Object.values(spec.strategies)) {
      for (const strat of stratList) {
        assert.match(strat.manager, /^[a-z0-9-]+$/);
        assert.notEqual(strat.manager, 'sh');
        assert.notEqual(strat.manager, 'bash');
        assert.notEqual(strat.manager, 'curl');
        assert.notEqual(strat.manager, 'wget');
        assert.ok(Array.isArray(strat.args) && strat.args.length >= 2);
        for (const arg of strat.args) {
          assert.equal(/[|;&`$()]/.test(arg), false, `unsafe shell metacharacter in arg: ${arg}`);
        }
      }
    }
  }
});

test('2. --dry-run --json previews direct package-manager commands, writes nothing, executes nothing, and stays <= 8 KiB', () => {
  const tmp = makeTmpDir('edgelord-it-dry-');
  const stubBin = path.join(tmp, 'bin');
  const markerPath = path.join(tmp, 'must-not-run.log');
  const dryOutPath = path.join(tmp, 'dry-report.json');

  try {
    // Stub brew so if installer ever tried to execute it during --dry-run, markerPath would appear.
    writeExecutableScript(
      stubBin,
      'brew',
      `const fs = require('fs'); fs.appendFileSync(${JSON.stringify(markerPath)}, JSON.stringify(process.argv.slice(2)) + '\\n'); process.exit(0);`
    );

    const res = runInstallerSubprocess(
      ['--tools', 'k6,vegeta,schemathesis', '--dry-run', '--out', dryOutPath, '--json'],
      { cwd: tmp, env: { PATH: stubBin, HOME: tmp, TMPDIR: os.tmpdir() } }
    );
    assert.equal(res.status, 0, res.stderr);
    assert.equal(res.stderr, '');
    assert.ok(Buffer.byteLength(res.stdout, 'utf8') <= MAX_SUMMARY_BYTES);

    const parsed = JSON.parse(res.stdout);
    assert.equal(parsed.status, 'dry-run');
    assert.equal(parsed.dryRun, true);
    assert.equal(parsed.shell, false);
    assert.equal(parsed.results.length, 3);
    for (const item of parsed.results) {
      assert.equal(item.status, 'dry-run');
      assert.equal(item.shell, false);
      assert.ok(typeof item.plannedCommand === 'string' && item.plannedCommand.length > 0);
      assert.ok(Array.isArray(item.plannedArgs) && item.plannedArgs.length > 0);
    }

    assert.equal(fs.existsSync(markerPath), false, '--dry-run must never execute package managers');
    assert.equal(fs.existsSync(dryOutPath), false, '--dry-run must not write --out file');
    assert.equal(findSensitiveViolation(res.stdout, parsed), null);
    assert.equal(findSecret(res.stdout, 'full'), null);
    assert.equal(findSourceDlpViolation(res.stdout), null);
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test('3. --enclave and CREW_ENCLAVE=1 block live installs fail-closed while permitting offline --check/--dry-run with zero network I/O', () => {
  const tmp = makeTmpDir('edgelord-it-enclave-');
  const stubBin = path.join(tmp, 'bin');
  const markerPath = path.join(tmp, 'enclave-must-not-run.log');

  try {
    writeExecutableScript(
      stubBin,
      'brew',
      `const fs = require('fs'); fs.appendFileSync(${JSON.stringify(markerPath)}, 'CALLED\\n'); process.exit(0);`
    );

    // 3a. Explicit --enclave blocks live install (exit 3).
    const cliEnclave = runInstallerSubprocess(['--tools', 'k6', '--enclave', '--json'], {
      cwd: tmp,
      env: { PATH: stubBin, HOME: tmp, TMPDIR: os.tmpdir() },
    });
    assert.equal(cliEnclave.status, 3, `expected exit 3 in enclave mode, got ${cliEnclave.status}`);
    assert.ok(Buffer.byteLength(cliEnclave.stdout, 'utf8') <= MAX_SUMMARY_BYTES);
    const encJson = JSON.parse(cliEnclave.stdout);
    assert.equal(encJson.status, 'enclave-blocked');
    assert.equal(encJson.enclave, true);
    assert.equal(encJson.results[0].status, 'enclave-blocked');
    assert.equal(fs.existsSync(markerPath), false, 'enclave mode must never invoke package managers');

    // 3b. CREW_ENCLAVE=1 env var also blocks live install automatically.
    const envEnclave = runInstallTools({
      tools: ['toxiproxy'],
      cwd: tmp,
      env: { PATH: stubBin, CREW_ENCLAVE: '1' },
    });
    assert.equal(envEnclave.exitCode, 3);
    assert.equal(envEnclave.status, 'enclave-blocked');
    assert.equal(envEnclave.enclave, true);

    // 3c. Offline --enclave --dry-run and --enclave --check succeed with zero network I/O (preload network trap).
    const netTrapPath = path.join(tmp, 'net-trap.cjs');
    fs.writeFileSync(
      netTrapPath,
      `'use strict';
const net = require('net'), tls = require('tls'), http = require('http'), https = require('https'), dns = require('dns');
const boom = (m) => { throw new Error('FORBIDDEN_NET:' + m); };
net.connect = () => boom('net.connect');
net.createConnection = () => boom('net.createConnection');
tls.connect = () => boom('tls.connect');
http.request = () => boom('http.request');
https.request = () => boom('https.request');
dns.lookup = () => boom('dns.lookup');
if (typeof globalThis.fetch === 'function') globalThis.fetch = () => boom('fetch');
`,
      'utf8'
    );

    for (const flag of ['--dry-run', '--check']) {
      const offlineRun = spawnSync(
        process.execPath,
        ['-r', netTrapPath, INSTALL_TOOLS_PATH, '--enclave', flag, '--json'],
        {
          cwd: tmp,
          env: { PATH: stubBin, HOME: tmp, TMPDIR: os.tmpdir() },
          encoding: 'utf8',
          timeout: 15000,
        }
      );
      assert.equal(offlineRun.status, 0, `${flag} failed under network trap: ${offlineRun.stderr}`);
      assert.ok(Buffer.byteLength(offlineRun.stdout, 'utf8') <= MAX_SUMMARY_BYTES);
      const parsed = JSON.parse(offlineRun.stdout);
      assert.equal(parsed.enclave, true);
    }
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test('4. lstatSync fail-closed symlink rejection, protected paths, strict CLI validation, and shell: false execution with scrubbed env', () => {
  const tmp = makeTmpDir('edgelord-it-sec-');
  const realDir = path.join(tmp, 'real-bin');
  const symBinDir = path.join(tmp, 'sym-bin');
  const protectedFile = path.join(tmp, 'protected.txt');
  fs.mkdirSync(realDir, { recursive: true });
  fs.writeFileSync(protectedFile, 'UNTOUCHED\n', 'utf8');
  fs.symlinkSync(realDir, symBinDir);

  try {
    // 4a. Symlinked --bin-dir fails closed via lstatSync.
    assert.throws(
      () => verifyPathNoSymlinkLstat(symBinDir, { label: '--bin-dir', cwd: tmp, mustExist: true, expectDir: true }),
      (err) => err instanceof ToolInstallerError && err.code === 'SYMLINK_REJECTED'
    );
    const cliSymBin = runInstallerSubprocess(['--bin-dir', symBinDir, '--check', '--json'], { cwd: tmp });
    assert.equal(cliSymBin.status, 2);
    assert.equal(JSON.parse(cliSymBin.stderr).code, 'SYMLINK_REJECTED');

    // 4b. Symlinked binary INSIDE --bin-dir fails closed via lstatSync.
    const outsideExec = writeExecutableScript(path.join(tmp, 'outside'), 'k6', "process.stdout.write('k6 v0.50.0\\n');");
    const symExecName = process.platform === 'win32' ? 'k6.cmd' : 'k6';
    fs.symlinkSync(outsideExec, path.join(realDir, symExecName));
    const cliSymExec = runInstallerSubprocess(['--tools', 'k6', '--bin-dir', realDir, '--check', '--json'], { cwd: tmp });
    assert.equal(cliSymExec.status, 2);
    assert.equal(JSON.parse(cliSymExec.stderr).code, 'SYMLINK_REJECTED');
    fs.unlinkSync(path.join(realDir, symExecName));

    // 4c. Symlinked --out and protected --out (.edgelord.json / .env / .ai-audit/x.json) fail closed without modifying target.
    const symOut = path.join(tmp, 'sym-out.json');
    fs.symlinkSync(protectedFile, symOut);
    for (const badOut of [symOut, path.join(tmp, '.edgelord.json'), path.join(tmp, '.env'), path.join(tmp, '.ai-audit', 'x.json')]) {
      const res = runInstallerSubprocess(['--check', '--out', badOut, '--json'], { cwd: tmp });
      assert.equal(res.status, 2, `expected exit 2 for --out ${badOut}`);
      assert.ok(Buffer.byteLength(res.stderr, 'utf8') <= MAX_SUMMARY_BYTES);
    }
    assert.equal(fs.readFileSync(protectedFile, 'utf8'), 'UNTOUCHED\n');

    // 4d. Hostile tool names & unknown flags exit 2 fail-closed.
    for (const badArgs of [
      ['--tools', 'k6;id'],
      ['--tools', '__proto__'],
      ['--tools', '../evil'],
      ['--tools', 'unknown-tool'],
      ['--unknown-flag'],
      ['--tools'],
    ]) {
      const res = runCli(badArgs, { cwd: tmp });
      assert.equal(res.exitCode, 2, `expected exit 2 for ${badArgs.join(' ')}`);
      assert.equal(res.stdout, '');
      assert.ok(Buffer.byteLength(res.stderr, 'utf8') <= MAX_SUMMARY_BYTES);
    }

    // 4e. Live install via stubbed package manager executes with shell: false and scrubbed child env.
    const mgrBin = path.join(tmp, 'mgr-bin');
    const traceFile = path.join(tmp, 'mgr-trace.json');
    const k6Path = path.join(mgrBin, process.platform === 'win32' ? 'k6.cmd' : 'k6');
    const k6StubJs = path.join(mgrBin, 'k6.stub.js');

    // Stub brew/winget to "install" a stub k6 binary and record received argv + env leaks.
    const mgrName = process.platform === 'win32' ? 'winget' : 'brew';
    writeExecutableScript(
      mgrBin,
      mgrName,
      `
const fs = require('fs');
const leaked = ['NODE_OPTIONS','LD_PRELOAD','DYLD_INSERT_LIBRARIES','BASH_ENV','GIT_SSH_COMMAND','HTTP_PROXY'].filter((k) => Object.prototype.hasOwnProperty.call(process.env, k));
fs.writeFileSync(${JSON.stringify(traceFile)}, JSON.stringify({ argv: process.argv.slice(2), leaked }), 'utf8');
fs.writeFileSync(${JSON.stringify(k6StubJs)}, "'use strict'; console.log('k6 v0.52.0');", 'utf8');
const isWin = process.platform === 'win32';
const body = isWin ? '@echo off\\r\\n"' + process.execPath + '" ' + ${JSON.stringify(k6StubJs)} + ' %*\\r\\n' : '#!/bin/sh\\nexec "' + process.execPath + '" ' + ${JSON.stringify(k6StubJs)} + ' "$@"\\n';
fs.writeFileSync(${JSON.stringify(k6Path)}, body, { encoding: 'utf8', mode: 0o755 });
if (!isWin) fs.chmodSync(${JSON.stringify(k6Path)}, 0o755);
process.exit(0);
`
    );

    const outReport = path.join(tmp, 'install-report.json');
    const liveRes = runInstallTools({
      tools: ['k6'],
      cwd: tmp,
      outPath: outReport,
      env: {
        PATH: mgrBin,
        HOME: tmp,
        NODE_OPTIONS: '--require /tmp/hijack.js',
        LD_PRELOAD: '/tmp/hijack.so',
        DYLD_INSERT_LIBRARIES: '/tmp/hijack.dylib',
        BASH_ENV: '/tmp/hijack.sh',
        GIT_SSH_COMMAND: 'sh -c evil',
        HTTP_PROXY: 'http://evil.proxy:8080',
      },
    });
    assert.equal(liveRes.exitCode, 0);
    assert.equal(liveRes.status, 'ok');
    assert.equal(liveRes.installedCount, 1);
    assert.equal(liveRes.results[0].installed, true);
    assert.match(liveRes.results[0].version, /k6 v0\.52\.0/);
    assert.equal(fs.existsSync(outReport), true);

    const trace = JSON.parse(fs.readFileSync(traceFile, 'utf8'));
    assert.deepEqual(trace.leaked, [], `hostile env vars leaked into installer subprocess: ${trace.leaked.join(',')}`);
    assert.ok(trace.argv.includes('install'));
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

function buildSingleFileTarGz(fileName, contentBuf) {
  const header = Buffer.alloc(512, 0);
  header.write(fileName, 0, Math.min(100, fileName.length), 'utf8');
  header.write('0000755\0', 100, 8, 'ascii');
  header.write('0000000\0', 108, 8, 'ascii');
  header.write('0000000\0', 116, 8, 'ascii');
  const sizeOct = contentBuf.length.toString(8).padStart(11, '0') + '\0';
  header.write(sizeOct, 124, 12, 'ascii');
  header.write('00000000000\0', 136, 12, 'ascii');
  header.fill(0x20, 148, 156);
  header[156] = 0x30; // '0' regular file
  header.write('ustar\0', 257, 6, 'ascii');
  header.write('00', 263, 2, 'ascii');
  let sum = 0;
  for (let i = 0; i < 512; i += 1) sum += header[i];
  header.write(sum.toString(8).padStart(6, '0') + '\0 ', 148, 8, 'ascii');

  const padLen = (512 - (contentBuf.length % 512)) % 512;
  const tar = Buffer.concat([header, contentBuf, Buffer.alloc(padLen, 0), Buffer.alloc(1024, 0)]);
  return zlib.gzipSync(tar);
}

test('5. Option A crew-graph: solo SHA-256 prebuilt install, checksum fail-closed, and crew-flashmob ownership deferral', () => {
  const tmp = makeTmpDir('edgelord-it-crewgraph-');
  const binDir = path.join(tmp, 'bin');
  const crewDir = path.join(tmp, 'crew-cfg');
  fs.mkdirSync(binDir, { recursive: true });
  fs.mkdirSync(crewDir, { recursive: true });

  try {
    const soloEnv = {
      PATH: '',
      HOME: tmp,
      USERPROFILE: tmp,
      CREW_CONFIG_DIR: crewDir,
      TMPDIR: os.tmpdir(),
    };

    // 5a. Solo --dry-run plans prebuilt GitHub Release asset + cargo fallback from openasocket/crew-graph
    const dryRes = runInstallTools({
      tools: ['crew-graph'],
      dryRun: true,
      cwd: tmp,
      env: soloEnv,
      platform: 'darwin',
      arch: 'arm64',
    });
    assert.equal(dryRes.exitCode, 0);
    assert.equal(dryRes.results[0].status, 'dry-run');
    assert.equal(dryRes.results[0].plannedPrebuiltAsset, 'crew-graph-aarch64-apple-darwin.tar.gz');
    assert.equal(
      dryRes.results[0].plannedReleaseUrl,
      'https://github.com/openasocket/crew-graph/releases/latest/download/crew-graph-aarch64-apple-darwin.tar.gz'
    );
    assert.equal(dryRes.results[0].plannedCommand, 'cargo');
    assert.ok(dryRes.results[0].plannedArgs.includes('https://github.com/openasocket/crew-graph.git'));

    // 5b. SHA-256 mismatch fails closed without writing binary
    const fakeBinBody = Buffer.from('#!/bin/sh\necho "crew-graph 0.1.0"\n', 'utf8');
    const archiveBuf = buildSingleFileTarGz('crew-graph', fakeBinBody);
    const validSha = crypto.createHash('sha256').update(archiveBuf).digest('hex');
    const wrongSha = '0'.repeat(64);
    assert.equal(parseSha256Sums(`${validSha}  crew-graph-aarch64-apple-darwin.tar.gz\n`, 'crew-graph-aarch64-apple-darwin.tar.gz'), validSha);
    assert.equal(verifyBufferSha256(archiveBuf, validSha).ok, true);
    assert.equal(verifyBufferSha256(archiveBuf, wrongSha).ok, false);

    const mismatchRes = runInstallTools({
      tools: ['crew-graph'],
      cwd: tmp,
      env: soloEnv,
      binDir,
      platform: 'darwin',
      arch: 'arm64',
      fetchPrebuiltRelease: (target) => ({
        ok: true,
        sumsText: `${wrongSha}  ${target.asset}\n`,
        archiveBuffer: archiveBuf,
      }),
    });
    assert.equal(mismatchRes.exitCode, 1);
    assert.equal(mismatchRes.results[0].status, 'checksum-mismatch');
    assert.equal(fs.existsSync(path.join(binDir, 'crew-graph')), false, 'tampered archive must never be written');

    // 5c. Matching SHA-256 extracts & installs crew-graph atomically into --bin-dir
    if (process.platform !== 'win32') {
      const okRes = runInstallTools({
        tools: ['crew-graph'],
        cwd: tmp,
        env: soloEnv,
        binDir,
        platform: process.platform,
        arch: process.arch,
        fetchPrebuiltRelease: (target) => ({
          ok: true,
          sumsText: `${validSha}  ${target.asset}\n`,
          archiveBuffer: archiveBuf,
        }),
      });
      assert.equal(okRes.exitCode, 0);
      assert.equal(okRes.results[0].status, 'installed');
      assert.equal(okRes.results[0].manager, 'github-release-sha256');
      assert.equal(okRes.results[0].sha256, validSha);
      assert.equal(fs.existsSync(path.join(binDir, 'crew-graph')), true);
      fs.unlinkSync(path.join(binDir, 'crew-graph'));
    }

    // 5d. CrewFlashMob ownership deferral via $CREW_CONFIG_DIR/graph-owner.json
    fs.writeFileSync(
      path.join(crewDir, 'graph-owner.json'),
      JSON.stringify({ schemaVersion: 1, owner: 'crew-flashmob', version: '0.5.0' }) + '\n'
    );
    let fetchCalled = false;
    const deferRes = runInstallTools({
      tools: ['crew-graph'],
      cwd: tmp,
      env: soloEnv,
      binDir,
      platform: 'darwin',
      arch: 'arm64',
      fetchPrebuiltRelease: () => {
        fetchCalled = true;
        return { ok: false, error: 'should not be called' };
      },
    });
    assert.equal(deferRes.exitCode, 0);
    assert.equal(deferRes.failedCount, 0);
    assert.equal(fetchCalled, false, 'must not download or overwrite crew-graph when crew-flashmob owns it');
    assert.equal(deferRes.results[0].status, 'managed-by-crew-flashmob');
    assert.equal(deferRes.results[0].managedBy, 'crew-flashmob');
    assert.match(deferRes.results[0].reason, /crew-flashmob/);
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test('6. Offline MIN_CREW_GRAPH_VERSION=0.4.0 check, --upgrade / crew-flashmob graph upgrade hint, and --enclave hard-block', () => {
  assert.equal(MIN_CREW_GRAPH_VERSION, '0.4.0');
  assert.equal(TOOL_CATALOG['crew-graph'].minVersion, '0.4.0');
  assert.equal(parseSemver('crew-graph 0.3.2'), '0.3.2');
  assert.equal(compareSemver('0.3.9', '0.4.0'), -1);
  assert.equal(compareSemver('0.4.0', '0.4.0'), 0);
  assert.equal(compareSemver('0.5.1', '0.4.0'), 1);
  assert.deepEqual(evaluateCrewGraphVersion('crew-graph 0.3.2'), {
    installedVersion: '0.3.2',
    minVersion: '0.4.0',
    outdated: true,
  });
  assert.deepEqual(evaluateCrewGraphVersion('crew-graph 0.4.0'), {
    installedVersion: '0.4.0',
    minVersion: '0.4.0',
    outdated: false,
  });
  assert.equal(parseArgs(['--tools', 'crew-graph', '--upgrade']).upgrade, true);

  const tmp = makeTmpDir('edgelord-it-cg-ver-');
  const stubBin = path.join(tmp, 'bin');
  const crewDir = path.join(tmp, 'crew-cfg');
  fs.mkdirSync(stubBin, { recursive: true });
  fs.mkdirSync(crewDir, { recursive: true });

  try {
    // 6a. Outdated offline crew-graph (0.3.2 < 0.4.0) emits outdated: true + solo --upgrade hint
    writeExecutableScript(stubBin, 'crew-graph', 'console.log("crew-graph 0.3.2"); process.exit(0);');
    const env = {
      PATH: stubBin,
      HOME: tmp,
      USERPROFILE: tmp,
      CREW_CONFIG_DIR: crewDir,
      TMPDIR: os.tmpdir(),
    };

    const checkOld = runInstallTools({ tools: ['crew-graph'], checkOnly: true, cwd: tmp, env, platform: 'darwin', arch: 'arm64' });
    assert.equal(checkOld.exitCode, 0);
    assert.equal(checkOld.results[0].installed, true);
    assert.equal(checkOld.results[0].installedVersion, '0.3.2');
    assert.equal(checkOld.results[0].minVersion, '0.4.0');
    assert.equal(checkOld.results[0].outdated, true);
    assert.match(checkOld.results[0].upgradeHint, /--upgrade/);

    // 6b. Solo --upgrade --dry-run previews upgrade action with cargo --force and zero execution
    const dryUpgrade = runInstallTools({ tools: ['crew-graph'], upgrade: true, dryRun: true, cwd: tmp, env, platform: 'darwin', arch: 'arm64' });
    assert.equal(dryUpgrade.exitCode, 0);
    assert.equal(dryUpgrade.results[0].status, 'dry-run');
    assert.equal(dryUpgrade.results[0].action, 'upgrade');
    assert.equal(dryUpgrade.results[0].outdated, true);
    assert.ok(dryUpgrade.results[0].plannedArgs.includes('--force'));

    // 6c. Live --upgrade under --enclave hard-blocks fail-closed (exit 3)
    const enclaveUpgrade = runCli(['--tools', 'crew-graph', '--upgrade', '--enclave', '--json'], { cwd: tmp, env });
    assert.equal(enclaveUpgrade.exitCode, 3);
    const parsedEnclave = JSON.parse(enclaveUpgrade.stdout);
    assert.equal(parsedEnclave.status, 'enclave-blocked');
    assert.equal(parsedEnclave.upgrade, true);

    // 6d. CrewFlashMob ownership surfaces `crew-flashmob graph upgrade` hint when outdated
    fs.writeFileSync(
      path.join(crewDir, 'graph-owner.json'),
      JSON.stringify({ schemaVersion: 1, owner: 'crew-flashmob', version: '0.8.9' }) + '\n'
    );
    const flashmobOld = runInstallTools({ tools: ['crew-graph'], checkOnly: true, cwd: tmp, env, platform: 'darwin', arch: 'arm64' });
    assert.equal(flashmobOld.exitCode, 0);
    assert.equal(flashmobOld.results[0].status, 'managed-by-crew-flashmob');
    assert.equal(flashmobOld.results[0].outdated, true);
    assert.equal(flashmobOld.results[0].upgradeHint, 'crew-flashmob graph upgrade');
    assert.match(flashmobOld.results[0].reason, /crew-flashmob graph upgrade/);

    // 6e. Up-to-date crew-graph (0.4.0) clears outdated flag and omits upgradeHint
    fs.unlinkSync(path.join(crewDir, 'graph-owner.json'));
    writeExecutableScript(stubBin, 'crew-graph', 'console.log("crew-graph 0.4.0"); process.exit(0);');
    const checkCurrent = runInstallTools({ tools: ['crew-graph'], checkOnly: true, cwd: tmp, env, platform: 'darwin', arch: 'arm64' });
    assert.equal(checkCurrent.exitCode, 0);
    assert.equal(checkCurrent.results[0].installedVersion, '0.4.0');
    assert.equal(checkCurrent.results[0].minVersion, '0.4.0');
    assert.equal(checkCurrent.results[0].outdated, false);
    assert.equal(checkCurrent.results[0].upgradeHint, undefined);
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});
