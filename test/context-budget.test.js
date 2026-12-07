'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('crypto');
const fs = require('fs');
const os = require('os');
const path = require('path');
const { spawnSync } = require('child_process');

const { MAX_SUMMARY_BYTES, SUBCOMMAND_NAMES } = require('../engine/cli');
const { SUPPORTED_DATASET_IDS } = require('../engine/datasets');
const { SUPPORTED_TOOLS } = require('../scripts/install-tools');
const { registerPersonaPresence } = require('../scripts/install-all');
const { findSensitiveViolation } = require('../hooks/campaign');
const { findSecret, findSourceDlpViolation } = require('../hooks/guard');

const ROOT = path.join(__dirname, '..');
const CLI_PATH = path.join(ROOT, 'engine', 'cli.js');
const STATIC_AUDIT_PATH = path.join(ROOT, 'engine', 'static-gate-audit.js');
const INSTALL_TOOLS_PATH = path.join(ROOT, 'scripts', 'install-tools.js');
const BUDGET_BYTES = 8192;

function makeTmpDir(prefix = 'edgelord-budget-') {
  return fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), prefix)));
}

function runNode(scriptPath, args, opts = {}) {
  return spawnSync(process.execPath, [scriptPath, ...args], {
    cwd: opts.cwd || ROOT,
    env: opts.env || {
      PATH: process.env.PATH || '',
      HOME: opts.cwd || ROOT,
      TMPDIR: os.tmpdir(),
      CREW_CONFIG_DIR: opts.crewConfigDir || path.join(opts.cwd || ROOT, '.crew-cfg'),
    },
    encoding: 'utf8',
    timeout: 30000,
    maxBuffer: 2 * 1024 * 1024,
  });
}

test('1. crew-persona.json tooling metadata matches CLI/installer/datasets and is stripped from Rust drop-in registry', () => {
  const manifest = JSON.parse(fs.readFileSync(path.join(ROOT, 'crew-persona.json'), 'utf8'));
  const pkg = JSON.parse(fs.readFileSync(path.join(ROOT, 'package.json'), 'utf8'));

  assert.ok(manifest.tooling && typeof manifest.tooling === 'object', 'crew-persona.json must declare tooling metadata');
  assert.equal(manifest.tooling.schemaVersion, 1);
  assert.equal(manifest.tooling.cli, 'engine/cli.js');
  assert.equal(manifest.tooling.bin, 'edgelord-chaos');
  assert.equal(manifest.tooling.toolInstaller, 'scripts/install-tools.js');
  assert.equal(manifest.tooling.maxOutputBytes, BUDGET_BYTES);
  assert.equal(manifest.tooling.enclaveSafe, true);
  assert.deepEqual(manifest.tooling.subcommands, [...SUBCOMMAND_NAMES]);
  assert.deepEqual(manifest.tooling.optionalTools, [...SUPPORTED_TOOLS]);
  assert.deepEqual(manifest.tooling.datasets, [...SUPPORTED_DATASET_IDS]);

  assert.equal(pkg.bin['edgelord-chaos'], './engine/cli.js');
  assert.equal(pkg.scripts['install:tools'], 'node scripts/install-tools.js');
  assert.ok(pkg.files.includes('scripts/install-tools.js'), 'package.json files allowlist must include scripts/install-tools.js');

  // Drop-in registry descriptor strips both installerTargets and tooling for Rust #[serde(deny_unknown_fields)].
  const tmp = makeTmpDir('edgelord-dropin-tooling-');
  try {
    const crewDir = path.join(tmp, 'crew');
    const reg = registerPersonaPresence({ env: { CREW_CONFIG_DIR: crewDir, HOME: tmp } });
    const dropIn = JSON.parse(fs.readFileSync(reg.targetFile, 'utf8'));
    assert.equal('installerTargets' in dropIn, false, 'drop-in descriptor must strip installerTargets');
    assert.equal('tooling' in dropIn, false, 'drop-in descriptor must strip tooling');
    assert.equal(dropIn.id, 'edgelord');
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test('2. skills and AGENTS.md include concise engine/installer CLI pointers and obey strict context budgets', () => {
  const skillChecks = [
    { rel: 'AGENTS.md', expectedTokens: ['engine/cli.js', 'scripts/install-tools.js'] },
    { rel: 'skills/edgelord/SKILL.md', expectedTokens: ['engine/cli.js', 'scripts/install-tools.js'] },
    { rel: 'skills/edgelord-fuzz/SKILL.md', expectedTokens: ['engine/cli.js fuzz', 'engine/cli.js openapi', 'engine/cli.js datasets', 'scripts/install-tools.js'] },
    { rel: 'skills/edgelord-chaos/SKILL.md', expectedTokens: ['engine/cli.js race', 'engine/cli.js crash-sim', 'engine/cli.js toxiproxy', 'engine/cli.js load', 'scripts/install-tools.js'] },
    { rel: 'skills/edgelord-redteam/SKILL.md', expectedTokens: ['engine/cli.js audit-diff', 'engine/cli.js sarif-intake', 'engine/cli.js datasets'] },
  ];

  for (const check of skillChecks) {
    const abs = path.join(ROOT, check.rel);
    const content = fs.readFileSync(abs, 'utf8');
    const bytes = Buffer.byteLength(content, 'utf8');
    assert.ok(bytes <= BUDGET_BYTES, `${check.rel} exceeded <= ${BUDGET_BYTES} B budget (${bytes} B)`);
    for (const token of check.expectedTokens) {
      assert.ok(content.includes(token), `${check.rel} missing CLI pointer: ${token}`);
    }
  }

  // Solo standby session-start emits 0 bytes; active solo session-start stays <= 1100 tokens.
  const tmp = makeTmpDir('edgelord-ss-budget-');
  try {
    const emptyHome = path.join(tmp, 'home');
    const repo = path.join(tmp, 'repo');
    fs.mkdirSync(emptyHome, { recursive: true });
    fs.mkdirSync(repo, { recursive: true });
    const baseEnv = {
      PATH: process.env.PATH || '',
      HOME: emptyHome,
      USERPROFILE: emptyHome,
      XDG_CONFIG_HOME: path.join(emptyHome, '.config'),
      CREW_CONFIG_DIR: path.join(tmp, 'crew'),
      EDGELORD_STATE_DIR: path.join(tmp, 'state'),
    };
    const standby = spawnSync(process.execPath, [path.join(ROOT, 'hooks', 'session-start.js')], {
      input: JSON.stringify({ session_id: 'budget-standby', cwd: repo }),
      env: baseEnv,
      encoding: 'utf8',
      timeout: 5000,
    });
    assert.equal(standby.status, 0);
    assert.equal(Buffer.byteLength(standby.stdout, 'utf8'), 0, 'standalone standby must emit 0 bytes');

    const active = spawnSync(process.execPath, [path.join(ROOT, 'hooks', 'session-start.js')], {
      input: JSON.stringify({ session_id: 'budget-active', cwd: repo }),
      env: { ...baseEnv, CREW_SOLO_PERSONA: 'edgelord' },
      encoding: 'utf8',
      timeout: 5000,
    });
    assert.equal(active.status, 0);
    const tokens = Math.ceil(Buffer.byteLength(active.stdout, 'utf8') / 4);
    assert.ok(tokens <= 1100, `active solo SessionStart exceeded 1100-token budget: ${tokens}`);
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test('3. every CLI subcommand, static-gate-audit, and install-tools strictly enforces <= 8192 UTF-8 byte JSON budgets even on bloated inputs', () => {
  const tmp = makeTmpDir('edgelord-cli-budget-');
  const crewDir = path.join(tmp, 'crew');
  const workDir = path.join(tmp, 'work');
  fs.mkdirSync(crewDir, { recursive: true });
  fs.mkdirSync(path.join(workDir, 'src'), { recursive: true });

  try {
    // Prepare bloated dataset (> 40 KiB), bloated SARIF (> 60 KiB), bloated dirty source file, and OpenAPI schema.
    const dsDir = path.join(crewDir, 'datasets', 'adversarial-seclists-blns');
    const verDir = path.join(dsDir, '2026.12.07');
    fs.mkdirSync(verDir, { recursive: true });
    const bulkRecs = Array.from({ length: 160 }, (_, i) => ({
      id: `blns-big-${i}`,
      slice: 'blns',
      vector: `payload-${i}-${'🔥'.repeat(50)}-${'A'.repeat(120)}`,
    }));
    const dsBuf = Buffer.from(JSON.stringify({ records: bulkRecs }) + '\n', 'utf8');
    fs.writeFileSync(path.join(verDir, 'bundle.json'), dsBuf);
    fs.writeFileSync(
      path.join(dsDir, 'current.json'),
      JSON.stringify({
        schemaVersion: 1,
        id: 'adversarial-seclists-blns',
        version: '2026.12.07',
        bundleFile: 'bundle.json',
        sha256: crypto.createHash('sha256').update(dsBuf).digest('hex'),
        bytes: dsBuf.length,
      }),
      'utf8'
    );

    const bulkSarifPath = path.join(workDir, 'bloated.sarif.json');
    const bulkResults = Array.from({ length: 220 }, (_, i) => ({
      ruleId: `TF-BULK-${String(i).padStart(3, '0')}`,
      level: 'warning',
      message: { text: `Finding ${i}: ${'verbose-finding-detail-'.repeat(8)}` },
      locations: [{ physicalLocation: { artifactLocation: { uri: `src/mod${i}.js` }, region: { startLine: i + 1 } } }],
      properties: { verification: i < 25 ? 'sast-confirmed' : 'static-only', severity: i < 25 ? 'high' : 'low', cwe: 'CWE-79' },
    }));
    fs.writeFileSync(
      bulkSarifPath,
      JSON.stringify({ version: '2.1.0', runs: [{ tool: { driver: { name: 'TinFoil', rules: [] } }, results: bulkResults }] }),
      'utf8'
    );

    // Dirty JS file with 60 findings to test audit-diff truncation under <= 8 KiB.
    const dirtyFile = path.join(workDir, 'src', 'bloated-dirty.js');
    const dirtyLines = ["'use strict';"];
    const domPartA = 'el.';
    const domPartB = 'inner' + 'HTML = userInput;';
    for (let i = 0; i < 60; i += 1) {
      dirtyLines.push(`function sink${i}(el, userInput) { ${domPartA}${domPartB} /* ${'x'.repeat(100)} */ }`);
    }
    fs.writeFileSync(dirtyFile, dirtyLines.join('\n') + '\n', 'utf8');

    // Vulnerable fuzz target returning many faults to test fuzz summary truncation.
    const noisyTarget = path.join(workDir, 'noisy-target.js');
    fs.writeFileSync(noisyTarget, "'use strict';\nmodule.exports = () => ({ allowed: true });\n", 'utf8');

    const schemaPath = path.join(workDir, 'openapi.json');
    fs.writeFileSync(schemaPath, JSON.stringify({ openapi: '3.0.3', info: { title: 'T', version: '1' }, paths: {} }), 'utf8');

    const env = {
      PATH: process.env.PATH || '',
      HOME: workDir,
      TMPDIR: os.tmpdir(),
      CREW_CONFIG_DIR: crewDir,
    };

    const cases = [
      { label: 'cli fuzz (bloated faults)', script: CLI_PATH, args: ['fuzz', '--target', noisyTarget, '--no-shrink', '--seed', '42', '--json'], allowedExits: [0, 1] },
      { label: 'cli race', script: CLI_PATH, args: ['race', '--concurrency', '6', '--retries', '2', '--json'], allowedExits: [0] },
      { label: 'cli crash-sim', script: CLI_PATH, args: ['crash-sim', '--json'], allowedExits: [0] },
      { label: 'cli openapi --dry-run', script: CLI_PATH, args: ['openapi', '--schema', schemaPath, '--base-url', 'http://127.0.0.1:8080', '--dry-run', '--json'], allowedExits: [0] },
      { label: 'cli toxiproxy --dry-run', script: CLI_PATH, args: ['toxiproxy', '--toxic', 'latency', '--dry-run', '--json'], allowedExits: [0] },
      { label: 'cli load --dry-run', script: CLI_PATH, args: ['load', '--tool', 'k6', '--url', 'http://127.0.0.1:8080/health', '--dry-run', '--json'], allowedExits: [0] },
      { label: 'cli datasets status', script: CLI_PATH, args: ['datasets', 'status', '--json'], allowedExits: [0] },
      { label: 'cli datasets query (bloated)', script: CLI_PATH, args: ['datasets', 'query', '--dataset', 'adversarial-seclists-blns', '--slice', 'blns', '--limit', '100', '--json'], allowedExits: [0] },
      { label: 'cli sarif-intake (bloated)', script: CLI_PATH, args: ['sarif-intake', bulkSarifPath, '--json'], allowedExits: [0, 1] },
      { label: 'cli audit-diff (bloated)', script: CLI_PATH, args: ['audit-diff', '--files', 'src/bloated-dirty.js', '--json'], allowedExits: [1] },
      { label: 'standalone static-gate-audit (bloated)', script: STATIC_AUDIT_PATH, args: ['--files', 'src/bloated-dirty.js', '--json'], allowedExits: [1] },
      { label: 'install-tools --dry-run --json', script: INSTALL_TOOLS_PATH, args: ['--dry-run', '--json'], allowedExits: [0] },
      { label: 'install-tools --enclave --json', script: INSTALL_TOOLS_PATH, args: ['--enclave', '--json'], allowedExits: [3] },
      { label: 'cli usage error (huge unknown flag)', script: CLI_PATH, args: ['fuzz', `--${'x'.repeat(2000)}`, '--json'], allowedExits: [2], expectStderr: true },
    ];

    for (const tc of cases) {
      const res = runNode(tc.script, tc.args, { cwd: workDir, env });
      assert.ok(
        tc.allowedExits.includes(res.status),
        `${tc.label} unexpected exit ${res.status} (stderr=${res.stderr})`
      );
      const stream = tc.expectStderr ? res.stderr : res.stdout;
      const bytes = Buffer.byteLength(stream, 'utf8');
      assert.ok(bytes > 0 && bytes <= BUDGET_BYTES, `${tc.label} output ${bytes} B exceeded <= ${BUDGET_BYTES} B budget`);
      assert.equal(bytes <= MAX_SUMMARY_BYTES, true);
      const parsed = JSON.parse(stream);
      assert.ok(parsed && typeof parsed === 'object');
      assert.equal(findSecret(stream, 'full'), null, `${tc.label} leaked secret`);
      assert.equal(findSourceDlpViolation(stream), null, `${tc.label} leaked DLP`);
      if (!tc.label.includes('--dry-run')) {
        assert.equal(findSensitiveViolation(stream, parsed), null, `${tc.label} leaked sensitive pattern`);
      }
    }
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});
