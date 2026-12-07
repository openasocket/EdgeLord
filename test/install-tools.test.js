'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('fs');
const os = require('os');
const path = require('path');
const { spawnSync } = require('child_process');

const {
  TOOL_CATALOG,
  SUPPORTED_TOOLS,
  ToolInstallerError,
  verifyPathNoSymlinkLstat,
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
  assert.deepEqual(SUPPORTED_TOOLS, ['schemathesis', 'toxiproxy', 'k6', 'vegeta', 'cargo-fuzz']);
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
