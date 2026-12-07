'use strict';

const test = require('node:test');
const assert = require('node:assert');
const fs = require('fs');
const os = require('os');
const path = require('path');
const { performance } = require('perf_hooks');
const { spawnSync } = require('child_process');

const ROOT = path.resolve(__dirname, '..');

const { assertNoSymlinksInTree } = require('../lib/fs-safe');
const {
  findSensitiveViolation,
  sanitizeText,
  scanFallbackBridgeTargets,
  verifyCampaigns,
} = require('../hooks/campaign');
const {
  check: guardCheck,
  findSecret,
  findVibesTamper,
  findCrewStoreTamper,
  findMemoryPolicyViolation,
  findHappyPathMockCheat,
  extractShellMutatedPaths,
} = require('../hooks/guard');
const { validatePersonaDescriptor } = require('../hooks/ensemble');
const { evaluateStopGate } = require('../hooks/stop');
const { serializeBoundedJson: cliSerializeBoundedJson } = require('../engine/cli');
const { scrubSarifText, computeFindingFingerprint } = require('../engine/sarif-bridge');
const { auditText, auditDiff } = require('../engine/static-gate-audit');
const {
  shrinkFaultInput,
  parseCargoFuzzOutput,
  compactSummary,
} = require('../engine/chaos-runner');
const {
  AGY_RULE_START,
  AGY_RULE_END,
  syncAntigravityGlobalRule,
} = require('../scripts/antigravity-mode');
const { mergeGrokEnabledPluginsToml } = require('../scripts/install-all');
const { serializeBoundedJson: toolsSerializeBoundedJson } = require('../scripts/install-tools');

function assertFast(label, maxMs, fn) {
  const t0 = performance.now();
  const result = fn();
  const elapsed = performance.now() - t0;
  assert.ok(
    elapsed < maxMs,
    `${label} took ${elapsed.toFixed(1)}ms (budget < ${maxMs}ms)`
  );
  return result;
}

async function assertFastAsync(label, maxMs, fn) {
  const t0 = performance.now();
  const result = await fn();
  const elapsed = performance.now() - t0;
  assert.ok(
    elapsed < maxMs,
    `${label} took ${elapsed.toFixed(1)}ms (budget < ${maxMs}ms)`
  );
  return result;
}

function makeTmpDir(prefix) {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

test('1. Exponential O(2^K) glob ReDoS in campaign.js verifyCampaigns is O(N*M) linear', () => {
  const dir = makeTmpDir('edgelord-redos-glob-');
  try {
    // Previously `a*` x12 + `b` against 'a'.repeat(30)+'c' caused catastrophic 2^K backtracking.
    const evilFilename = 'a'.repeat(36) + 'c';
    fs.writeFileSync(path.join(dir, evilFilename), 'ok\n', 'utf8');
    const evilGlob = 'a*'.repeat(16) + 'b';
    fs.writeFileSync(
      path.join(dir, '.edgelord.json'),
      JSON.stringify({
        version: 1,
        campaigns: [
          {
            id: 'camp-glob-1',
            status: 'fault',
            outcome: 'fault',
            target: 'cli-in',
            reproducer: `node --version ${evilGlob}`,
          },
        ],
      }) + '\n',
      'utf8'
    );

    assertFast('verifyCampaigns multi-star glob', 500, () => {
      verifyCampaigns(dir, { env: { ...process.env } });
    });
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('2. hooks/guard.js resists cubic/quadratic ReDoS while preserving real fault detection', () => {
  const N = 20000;
  const multiNodeE = 'node -e '.repeat(1500) + '!';
  const multiSedI = 'sed -i '.repeat(1500) + '!';
  const multiOpen = 'open('.repeat(2000) + '!';
  const multiPath = 'Path('.repeat(2000) + '!';
  const multiRedir = '1>'.repeat(4000) + '!';
  const unclosedQuoteBs = 'echo "' + '\\'.repeat(N) + 'a';
  const cdAiAudit = 'cd .ai-audit && ' + 'x'.repeat(N);
  const slashRun = '/'.repeat(N) + 'x';
  const skNomatch = 'sk-' + 'a'.repeat(N) + '!';
  const pemNomatch = '-----BEGIN ' + 'A'.repeat(N) + '!';
  const jestSpyNomatch = 'jest.spyOn(' + 'a'.repeat(N) + '!';
  const defPropNomatch = 'Object.defineProperty(' + 'a,'.repeat(5000) + '!';
  const curlNomatch = 'curl ' + 'a'.repeat(N) + '!';

  assertFast('findVibesTamper multi-node-e', 150, () => {
    assert.strictEqual(findVibesTamper('Bash', { command: multiNodeE }, []), null);
  });
  assertFast('findVibesTamper multi-sed-i', 150, () => {
    assert.strictEqual(findVibesTamper('Bash', { command: multiSedI }, []), null);
  });
  assertFast('findVibesTamper unclosed-quote-bs', 150, () => {
    assert.strictEqual(findVibesTamper('Bash', { command: unclosedQuoteBs }, []), null);
  });
  assertFast('findVibesTamper cd .ai-audit', 150, () => {
    findVibesTamper('Bash', { command: cdAiAudit }, []);
  });
  assertFast('findCrewStoreTamper multi-node-e', 150, () => {
    assert.strictEqual(findCrewStoreTamper('Bash', { command: multiNodeE }, []), null);
  });
  assertFast('extractShellMutatedPaths multi-open/Path/redir', 150, () => {
    extractShellMutatedPaths(multiOpen);
    extractShellMutatedPaths(multiPath);
    extractShellMutatedPaths(multiRedir);
  });
  assertFast('findMemoryPolicyViolation slashRun', 100, () => {
    findMemoryPolicyViolation('Write', { file_path: slashRun, content: 'ok' }, [slashRun], {});
  });
  assertFast('findSecret sk/pem nomatch', 100, () => {
    assert.strictEqual(findSecret(skNomatch, 'full'), null);
    assert.strictEqual(findSecret(pemNomatch, 'full'), null);
  });
  assertFast('findHappyPathMockCheat spyOn/defineProperty nomatch', 150, () => {
    assert.strictEqual(findHappyPathMockCheat(jestSpyNomatch, 'test/auth.test.js'), null);
    assert.strictEqual(findHappyPathMockCheat(defPropNomatch, 'test/auth.test.js'), null);
  });
  assertFast('guardCheck UNSAFE_SHELL curl nomatch', 150, () => {
    const res = guardCheck(
      { tool_name: 'Bash', tool_input: { command: curlNomatch } },
      { level: 'full' }
    );
    assert.strictEqual(res, null);
  });

  // Positive parity checks: real mutations and mocks must STILL be caught fail-closed.
  assert.ok(
    findVibesTamper('Bash', { command: 'sed -i "s/a/b/" .ai-audit/report.json' }, []),
    'sed -i against .ai-audit must still be blocked'
  );
  assert.ok(
    findCrewStoreTamper('Bash', { command: 'perl -pi -e "s/a/b/" .propellerhead.json' }, []),
    'perl -i against sibling store .propellerhead.json must still be blocked'
  );
  assert.ok(
    findCrewStoreTamper('Bash', { command: 'dd if=/dev/zero of=.neckbeard.json bs=1 count=1' }, []),
    'dd of= against sibling store must still be blocked'
  );
  assert.ok(
    extractShellMutatedPaths('python3 -c "open(\'.edgelord.json\', \'w\').write(\'{}\')"').some(
      (t) => t.norm === '.edgelord.json'
    ),
    'python open(..., "w") target extraction must still work'
  );
  assert.ok(
    findHappyPathMockCheat("jest.spyOn(auth, 'verify" + "Token').mockReturnValue(true)", 'test/auth.test.js'),
    'jest.spyOn mock cheat must still be caught'
  );
  assert.ok(
    findSecret('const k = "sk-proj-' + 'A'.repeat(24) + '";', 'full'),
    'OpenAI project key must still be caught'
  );
});

test('3. Shared-scaffold regexes across campaign, ensemble, stop, engine, scripts, and build-assets.py stay linear', () => {
  const N = 25000;
  const emailNoMatch = 'a'.repeat(N) + '@b!';
  const hostNoMatch = 'a'.repeat(N) + '.internal!';
  const slashUsers = '/'.repeat(N) + 'Users/x!';
  const ipv6Colons = '12345:'.repeat(Math.floor(N / 6)) + '!';
  const wireTagNoMatch = '[CREW-' + 'A'.repeat(N) + '!';
  const untrustedTagNoMatch = '<untrusted_' + 'a'.repeat(N) + '!';
  const dashRun = 'a' + '-'.repeat(N) + '!';
  const base64Spaces = 'Base64:' + ' '.repeat(N) + '!';
  const codeFileSlashes = 'a/'.repeat(N / 2) + 'x';

  assertFast('campaign findSensitiveViolation adversarial set', 200, () => {
    assert.strictEqual(findSensitiveViolation(emailNoMatch), null);
    assert.strictEqual(findSensitiveViolation(hostNoMatch), null);
    assert.strictEqual(findSensitiveViolation(ipv6Colons), null);
    sanitizeText(slashUsers, 500);
  });

  assertFast('ensemble validatePersonaDescriptor adversarial set', 200, () => {
    validatePersonaDescriptor({
      id: 'valid-agent',
      name: 'ValidAgent',
      storeFile: '.valid-agent.json',
      description: hostNoMatch.slice(0, 4000) + ' ' + emailNoMatch.slice(0, 4000),
    });
  });

  assertFast('sarif-bridge scrubSarifText + fingerprint adversarial set', 200, () => {
    scrubSarifText(wireTagNoMatch);
    scrubSarifText(untrustedTagNoMatch);
    computeFindingFingerprint({
      ruleId: dashRun,
      file: 'src/app.js',
      line: 1,
      message: 'test',
    });
  });

  assertFast('static-gate-audit auditText long minified/adversarial lines', 300, () => {
    auditText('const x = "sk-' + 'a'.repeat(N) + '";\n' + wireTagNoMatch, 'src/app.js');
  });

  assertFast('chaos-runner parseCargoFuzzOutput whitespace Base64 line', 100, () => {
    const parsed = parseCargoFuzzOutput(base64Spaces, '');
    assert.strictEqual(parsed.reproducerBase64, null);
  });

  assertFast('install-all mergeGrokEnabledPluginsToml trailing newlines', 150, () => {
    const merged = mergeGrokEnabledPluginsToml('[plugins]\nenabled = ["edgelord"]' + '\n'.repeat(N), 'edgelord');
    assert.ok(merged.includes('"edgelord"'));
  });

  // stop.js CODE_FILE_RE via real transcript file
  const tmpStop = makeTmpDir('edgelord-redos-stop-');
  try {
    const transcript = path.join(tmpStop, 'transcript.jsonl');
    fs.writeFileSync(
      transcript,
      JSON.stringify({ role: 'assistant', content: codeFileSlashes }) + '\n',
      'utf8'
    );
    assertFast('stop.js evaluateStopGate CODE_FILE_RE slashes', 200, () => {
      evaluateStopGate({ cwd: tmpStop, transcript_path: transcript });
    });
  } finally {
    fs.rmSync(tmpStop, { recursive: true, force: true });
  }

  // antigravity-mode.js stripFencedRuleBlock on adversarial newlines & markers
  const tmpAgy = makeTmpDir('edgelord-redos-agy-');
  try {
    const geminiDir = path.join(tmpAgy, '.gemini');
    fs.mkdirSync(geminiDir, { recursive: true });
    fs.writeFileSync(
      path.join(geminiDir, 'GEMINI.md'),
      'User header\n' + '\n'.repeat(20000) + AGY_RULE_START + '\nbody\n' + AGY_RULE_END + '\n'.repeat(20000),
      'utf8'
    );
    assertFast('antigravity-mode syncAntigravityGlobalRule newlines', 200, () => {
      const res = syncAntigravityGlobalRule(tmpAgy, 'agents');
      assert.strictEqual(res.changed, true);
    });
  } finally {
    fs.rmSync(tmpAgy, { recursive: true, force: true });
  }

  // Python scripts/build-assets.py validate_svg_xml on 8000 unclosed '<!--'
  const pyCheck = spawnSync('python3', ['--version'], { encoding: 'utf8', shell: false });
  if (pyCheck.status === 0) {
    const pyCode = [
      'import importlib.util, sys, time',
      'spec = importlib.util.spec_from_file_location("build_assets", sys.argv[1])',
      'mod = importlib.util.module_from_spec(spec)',
      'spec.loader.exec_module(mod)',
      't0 = time.perf_counter()',
      'try:',
      '    mod.validate_svg_xml("<!--" * 8000, "redos-test")',
      '    sys.exit(2)',
      'except ValueError as exc:',
      '    dt = (time.perf_counter() - t0) * 1000',
      '    assert "unclosed XML comment" in str(exc), str(exc)',
      '    assert dt < 200.0, f"too slow: {dt:.1f}ms"',
    ].join('\n');
    const pyRes = spawnSync(
      'python3',
      ['-B', '-c', pyCode, path.join(ROOT, 'scripts', 'build-assets.py')],
      { encoding: 'utf8', shell: false, timeout: 5000 }
    );
    assert.strictEqual(pyRes.status, 0, `build-assets.py ReDoS test failed: ${pyRes.stderr}`);
  }
});

test('4. Cycle, depth, node-cap, and runaway directory/audit guardrails fail closed cleanly', async () => {
  // Circular object in campaign.js findSensitiveViolation (collectJsonLeaves)
  const cyclic = { a: 'safe' };
  cyclic.self = cyclic;
  assertFast('findSensitiveViolation circular object', 50, () => {
    assert.strictEqual(findSensitiveViolation('safe', cyclic), null);
  });

  // Circular object in ensemble.js validatePersonaDescriptor (collectDescriptorStrings)
  const cyclicDesc = {
    id: 'cyc-agent',
    name: 'CyclicAgent',
    storeFile: '.cyc-agent.json',
    extra: {},
  };
  cyclicDesc.extra.loop = cyclicDesc;
  assertFast('validatePersonaDescriptor circular object', 50, () => {
    validatePersonaDescriptor(cyclicDesc);
  });

  // Deeply nested + circular object in chaos-runner.js shrinkFaultInput
  let deepObj = { leaf: 'x'.repeat(128) };
  for (let i = 0; i < 40; i++) deepObj = { nested: deepObj };
  deepObj.self = deepObj;
  await assertFastAsync('shrinkFaultInput deep/circular object', 200, async () => {
    const res = await shrinkFaultInput(deepObj, () => true, { maxSteps: 64 });
    assert.ok(res && typeof res === 'object');
  });

  // assertNoSymlinksInTree maxDepth and maxEntries fail-closed caps
  const tmpTree = makeTmpDir('edgelord-tree-cap-');
  try {
    let cur = tmpTree;
    for (let i = 0; i < 6; i++) {
      cur = path.join(cur, `d${i}`);
      fs.mkdirSync(cur);
    }
    fs.writeFileSync(path.join(cur, 'leaf.txt'), 'ok', 'utf8');

    assert.throws(
      () => assertNoSymlinksInTree(tmpTree, 'depth-test', { maxDepth: 3 }),
      /depth cap/i
    );
    assert.throws(
      () => assertNoSymlinksInTree(tmpTree, 'entries-test', { maxEntries: 3 }),
      /traversal cap/i
    );
    // Within bounds passes cleanly
    assertNoSymlinksInTree(tmpTree, 'ok-test', { maxDepth: 10, maxEntries: 50 });
  } finally {
    fs.rmSync(tmpTree, { recursive: true, force: true });
  }

  // scanFallbackBridgeTargets skips lockfiles, binary files, and minified files
  const tmpScan = makeTmpDir('edgelord-scan-skip-');
  try {
    fs.writeFileSync(
      path.join(tmpScan, 'package-lock.json'),
      '{"x":"app.post(\'/lock\', (req,res) => db.query(\'SELECT a FROM b\'))"}',
      'utf8'
    );
    fs.writeFileSync(
      path.join(tmpScan, 'bundle.min.js'),
      'app.post("/min",req=>exec(req));' + 'a'.repeat(6000),
      'utf8'
    );
    fs.writeFileSync(
      path.join(tmpScan, 'bin.js'),
      Buffer.from('app.post("/bin",req=>exec(req))\x00binary')
    );
    fs.writeFileSync(
      path.join(tmpScan, 'real-route.js'),
      'app.post("/api/users", (req, res) => { db.query("SELECT id FROM users"); });\n',
      'utf8'
    );

    const scan = assertFast('scanFallbackBridgeTargets skips lock/min/bin', 200, () =>
      scanFallbackBridgeTargets(tmpScan)
    );
    const allEntries = [...scan.bridges, ...scan.ingress, ...scan.internalSinks];
    assert.ok(
      scan.bridges.some((t) => t.startsWith('real-route.js->')),
      'real source file should be detected'
    );
    assert.ok(
      !allEntries.some((t) => t.startsWith('package-lock.json->')),
      'lockfile should be skipped'
    );
    assert.ok(
      !allEntries.some((t) => t.startsWith('bundle.min.js->')),
      'minified file should be skipped'
    );
    assert.ok(
      !allEntries.some((t) => t.startsWith('bin.js->')),
      'binary file should be skipped'
    );
  } finally {
    fs.rmSync(tmpScan, { recursive: true, force: true });
  }

  // static-gate-audit auditDiff enforces maxTotalBytes and binary-searches large finding sets
  const tmpAudit = makeTmpDir('edgelord-audit-cap-');
  try {
    const f1 = path.join(tmpAudit, 'a.js');
    const f2 = path.join(tmpAudit, 'b.js');
    fs.writeFileSync(f1, 'const ok = "' + 'x'.repeat(2000) + '";\n', 'utf8');
    fs.writeFileSync(f2, 'const ok2 = "' + 'y'.repeat(2000) + '";\n', 'utf8');
    const capped = auditDiff({
      cwd: tmpAudit,
      files: ['a.js', 'b.js'],
      maxTotalBytes: 2500,
    });
    assert.strictEqual(capped.filesScanned, 1);
    assert.strictEqual(capped.filesSkipped, 1);
    assert.strictEqual(capped.truncated, true);
  } finally {
    fs.rmSync(tmpAudit, { recursive: true, force: true });
  }
});

test('5. Binary-search JSON truncation stays O(N log N) fast on 1000+ item payloads', () => {
  const manyResults = Array.from({ length: 1000 }, (_, i) => ({
    id: `item-${i}`,
    status: 'ok',
    detail: 'x'.repeat(80),
  }));

  assertFast('engine/cli.js serializeBoundedJson 1000 items', 150, () => {
    const out = cliSerializeBoundedJson({ status: 'ok', results: manyResults }, 4096);
    assert.ok(Buffer.byteLength(out, 'utf8') <= 4096);
    assert.strictEqual(JSON.parse(out).truncated, true);
  });

  assertFast('scripts/install-tools.js serializeBoundedJson 1000 items', 150, () => {
    const out = toolsSerializeBoundedJson({ status: 'ok', results: manyResults }, 4096);
    assert.ok(Buffer.byteLength(out, 'utf8') <= 4096);
    assert.strictEqual(JSON.parse(out).truncated, true);
  });

  assertFast('engine/chaos-runner.js compactSummary 1000 reproducers', 250, () => {
    const summary = compactSummary(
      {
        id: 'el-binsearch-test',
        kind: 'fuzz',
        status: 'FAULT',
        vectorsFired: 1000,
        faults: 1000,
        blockedByShield: 0,
        minimalReproducers: manyResults.map((r) => ({ id: r.id, vector: r.detail })),
      },
      { writeRawLog: false, maxBytes: 4096 }
    );
    assert.ok(Buffer.byteLength(JSON.stringify(summary), 'utf8') <= 4096);
    assert.strictEqual(summary.truncated, true);
  });
});
