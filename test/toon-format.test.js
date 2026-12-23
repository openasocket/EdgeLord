'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('crypto');
const fs = require('fs');
const os = require('os');
const path = require('path');
const { spawnSync } = require('child_process');

const {
  MAX_TOON_OUTPUT_BYTES,
  DEFAULT_FEED_TOON_MAX_BYTES,
  MAX_TOON_DEPTH,
  VALID_OUTPUT_FORMATS,
  VALID_TOON_DELIMITERS,
  ToonFormatError,
  isNumericLikeStringLinear,
  isUniformPrimitiveObjectArray,
  encodeToon,
  capToonPayload,
  estimateToonSavings,
  parseOutputFormatFlag,
  resolveOutputFormat,
} = require('../engine/toon-format');
const { auditDiff, serializeAuditSummaryToon, parseCliArgs: parseStaticAuditCliArgs } = require('../engine/static-gate-audit');
const { compactSummary, serializeSummaryToon, runPayloadFuzz } = require('../engine/chaos-runner');
const { ingestSarifToInbox, serializeSarifSummaryToon } = require('../engine/sarif-bridge');
const { runCli, MAX_SUMMARY_BYTES } = require('../engine/cli');
const { findSensitiveViolation } = require('../hooks/campaign');
const { findSecret, findSourceDlpViolation } = require('../hooks/guard');

const ROOT = path.join(__dirname, '..');
const CLI_PATH = path.join(ROOT, 'engine', 'cli.js');
const STATIC_AUDIT_PATH = path.join(ROOT, 'engine', 'static-gate-audit.js');

function makeTmpDir(prefix = 'edgelord-toon-') {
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

function parseToonArrayHeaderCount(toonText, keyName) {
  const re = new RegExp(`^\\s*${keyName}\\[(\\d+)\\](?:\\{[^}]+\\})?:`, 'm');
  const m = toonText.match(re);
  return m ? Number(m[1]) : null;
}

test('1. engine/toon-format.js contract parity: primitives, BigInt, quoting, isNumericLikeStringLinear, tabular vs list fallback', () => {
  assert.equal(MAX_TOON_OUTPUT_BYTES, 8192);
  assert.equal(DEFAULT_FEED_TOON_MAX_BYTES, 4096);
  assert.equal(MAX_TOON_DEPTH, 16);
  assert.deepEqual(VALID_OUTPUT_FORMATS, ['json', 'toon']);
  assert.deepEqual(VALID_TOON_DELIMITERS, [',', '\t', '|']);

  // Primitives & normalization
  assert.equal(encodeToon(null), 'null');
  assert.equal(encodeToon(undefined), 'null');
  assert.equal(encodeToon(true), 'true');
  assert.equal(encodeToon(false), 'false');
  assert.equal(encodeToon(-0), '0');
  assert.equal(encodeToon(NaN), 'null');
  assert.equal(encodeToon(Infinity), 'null');
  assert.equal(encodeToon(-Infinity), 'null');
  assert.equal(encodeToon(42n), '42');
  assert.equal(encodeToon(9007199254740993n), '"9007199254740993"');
  assert.equal(encodeToon({}), '');
  assert.equal(encodeToon([]), '[0]:');
  assert.equal(encodeToon(new Date('2026-12-23T00:00:00.000Z')), '"2026-12-23T00:00:00.000Z"');

  // isNumericLikeStringLinear exact zero-drift parity
  for (const numLike of ['0', '42', '01', '0x1f', '0x10', '0o755', '0b1010', '3.14', '-3.14', '+1', '.5', '1e-6', '100_000', '2026-12-23']) {
    assert.equal(isNumericLikeStringLinear(numLike), true, `expected numeric-like: ${numLike}`);
    assert.equal(encodeToon(numLike), `"${numLike}"`, `expected quoted scalar: ${numLike}`);
  }
  for (const unquoted of ['F-01', 'src/auth.js', 'v1.2.0', 'BULLETPROOF', 'dom-xss']) {
    assert.equal(isNumericLikeStringLinear(unquoted), false, `expected non-numeric: ${unquoted}`);
    assert.equal(encodeToon(unquoted), unquoted, `expected unquoted scalar: ${unquoted}`);
  }

  // Reserved literals, leading/trailing spaces, delimiter/colon/bracket/dash/hash/escapes
  for (const reserved of ['true', 'false', 'null', 'NaN', 'Infinity', '-Infinity', '+Infinity', '', ' lead', 'trail ', '-dash', '#hash']) {
    assert.equal(encodeToon(reserved), JSON.stringify(reserved));
  }
  assert.equal(encodeToon('a,b'), '"a,b"');
  assert.equal(encodeToon('a:b'), '"a:b"');
  assert.equal(encodeToon('line1\nline2\t"q"\\'), '"line1\\nline2\\t\\"q\\"\\\\"');

  // Uniform primitive-object array collapsing (with column order locked to arr[0])
  const uniform = [
    { id: 'F-01', file: 'src/auth.js', line: 42, sev: 'high' },
    { sev: 'med', line: 108, file: 'src/db.js', id: 'F-02' },
  ];
  assert.deepEqual(isUniformPrimitiveObjectArray(uniform), {
    uniform: true,
    columns: ['id', 'file', 'line', 'sev'],
  });
  assert.equal(
    encodeToon({ items: uniform }),
    [
      'items[2]{id,file,line,sev}:',
      '  F-01,src/auth.js,42,high',
      '  F-02,src/db.js,108,med',
    ].join('\n')
  );

  // Alternate delimiters declare marker in [N<delim>] header
  assert.equal(
    encodeToon({ items: uniform }, { delimiter: '|' }),
    [
      'items[2|]{id|file|line|sev}:',
      '  F-01|src/auth.js|42|high',
      '  F-02|src/db.js|108|med',
    ].join('\n')
  );

  // Lossless YAML-style list fallback for heterogeneous or nested arrays
  const mixed = {
    events: [
      { id: 'E-01', kind: 'pushback', paths: ['lib/a.js', 'lib/b.js'] },
      { id: 'E-02', kind: 'note', detail: { round: 2 } },
    ],
  };
  assert.deepEqual(isUniformPrimitiveObjectArray(mixed.events), { uniform: false, columns: [] });
  assert.equal(
    encodeToon(mixed),
    [
      'events[2]:',
      '  - id: E-01',
      '    kind: pushback',
      '    paths[2]: lib/a.js,lib/b.js',
      '  - id: E-02',
      '    kind: note',
      '    detail:',
      '      round: 2',
    ].join('\n')
  );
});

test('2. hostile security invariants: control bytes, lone surrogates, two-pass HTML comment neutralization on keys & values, proto keys, cycles vs DAGs, MAX_TOON_DEPTH=16, O(N) performance', () => {
  // Control bytes & lone surrogates stripped/replaced; valid emoji preserved
  const rawDirty = `ok\x00\x01\x07\x1f\x7f\ud800🔥\udfffend`;
  const encodedDirty = encodeToon(rawDirty);
  assert.equal(encodedDirty.includes('\x00'), false);
  assert.equal(encodedDirty.includes('\x7f'), false);
  assert.equal(encodedDirty.includes('🔥'), true);
  assert.equal(encodedDirty.includes('\ufffd'), true);

  // Two-pass HTML comment neutralization on BOTH keys and values (including overlapping markers)
  const openTag = '<!' + '--';
  const closeTag = '--' + '>';
  const hostileBoard = {};
  hostileBoard[`${openTag}spoof${closeTag}`] = `hello ${openTag}---> ${openTag}----> ${closeTag}${openTag}`;
  const boardToon = encodeToon(hostileBoard);
  assert.equal(boardToon.includes(openTag), false, `raw HTML comment open leaked: ${boardToon}`);
  assert.equal(boardToon.includes(closeTag), false, `raw HTML comment close leaked: ${boardToon}`);
  assert.equal(boardToon.includes('<!- -'), true);
  assert.equal(boardToon.includes('- ->'), true);

  // Forbidden prototype keys omitted cleanly
  const withProto = JSON.parse('{"__proto__":{"polluted":true},"constructor":"bad","prototype":"bad","safe":"ok"}');
  assert.equal(encodeToon(withProto), 'safe: ok');
  assert.equal(Object.prototype.hasOwnProperty.call(Object.prototype, 'polluted'), false);

  // Shared non-cyclic DAG object allowed; true circular reference rejected fail-closed
  const shared = { tag: 'reused', count: 2 };
  const dagToon = encodeToon({ a: shared, b: shared });
  assert.equal(dagToon, 'a:\n  tag: reused\n  count: 2\nb:\n  tag: reused\n  count: 2');

  const cyc = { name: 'loop' };
  cyc.self = cyc;
  assert.throws(() => encodeToon(cyc), (err) => err instanceof ToonFormatError && err.code === 'CIRCULAR_REFERENCE');

  // MAX_TOON_DEPTH = 16 fail-closed
  let deep16 = { v: 'ok' };
  for (let i = 0; i < 14; i += 1) deep16 = { n: deep16 };
  assert.ok(encodeToon(deep16).includes('v: ok'));

  let deep18 = { v: 'too-deep' };
  for (let i = 0; i < 17; i += 1) deep18 = { n: deep18 };
  assert.throws(() => encodeToon(deep18), (err) => err instanceof ToonFormatError && err.code === 'MAX_DEPTH_EXCEEDED');

  // Invalid options & format flags fail closed
  assert.throws(() => encodeToon({}, { delimiter: ';' }), (err) => err.code === 'INVALID_DELIMITER');
  assert.throws(() => encodeToon({}, { maxDepth: 17 }), (err) => err.code === 'MAX_DEPTH_EXCEEDED');
  assert.throws(() => capToonPayload({ a: 1 }, 32), (err) => err.code === 'INVALID_MAX_BYTES');
  assert.throws(() => parseOutputFormatFlag('yaml'), (err) => err.code === 'INVALID_OUTPUT_FORMAT');
  assert.throws(() => parseOutputFormatFlag(''), (err) => err.code === 'INVALID_OUTPUT_FORMAT');
  assert.throws(
    () => resolveOutputFormat({ format: 'toon', json: true }),
    (err) => err.code === 'CONFLICTING_FORMAT_FLAGS'
  );
  assert.throws(
    () => resolveOutputFormat({ toon: true, json: true }),
    (err) => err.code === 'CONFLICTING_FORMAT_FLAGS'
  );
  assert.throws(
    () => resolveOutputFormat({ format: 'json', toon: true }),
    (err) => err.code === 'CONFLICTING_FORMAT_FLAGS'
  );
  assert.equal(resolveOutputFormat({ format: 'toon' }), 'toon');
  assert.equal(resolveOutputFormat({ toon: true }), 'toon');
  assert.equal(resolveOutputFormat({ json: true }), 'json');
  assert.equal(resolveOutputFormat({}), 'json');

  // Linear O(N) performance on 100 KB adversarial string (zero backtracking ReDoS)
  const huge = '+' + '9'.repeat(50000) + 'a'.repeat(50000) + '!';
  const t0 = performance.now();
  const out = encodeToon({ huge });
  const elapsedMs = performance.now() - t0;
  assert.ok(out.length > 100000);
  assert.ok(elapsedMs < 200, `encodeToon took ${elapsedMs.toFixed(1)}ms on 100 KB string`);
});

test('3. capToonPayload 3-stage structural capping never slices mid-line, updates [N] counts, and preserves caller input', () => {
  // Stage A: array trimming with accurate [N] header and omittedRows
  const rows = Array.from({ length: 200 }, (_, i) => ({
    id: `F-${String(i).padStart(3, '0')}`,
    file: `src/module_${i}.js`,
    line: i + 1,
    rule: 'dynamic-innerhtml-sink',
    snippet: `sink_payload_${i}`,
  }));
  const payload = { kind: 'static-gate-audit', status: 'FAULT', findings: rows };
  const snapshotBefore = JSON.stringify(payload);

  const capped = capToonPayload(payload, 8191);
  assert.equal(JSON.stringify(payload), snapshotBefore, 'capToonPayload must not mutate caller input');
  assert.ok(Buffer.byteLength(capped, 'utf8') <= 8191);
  assert.ok(Buffer.byteLength(`${capped}\n`, 'utf8') <= 8192);
  assert.match(capped, /^truncated: true$/m);
  assert.match(capped, /^omittedRows: \d+$/m);

  const headerMatch = capped.match(/^findings\[(\d+)\]\{id,file,line,rule,snippet\}:$/m);
  assert.ok(headerMatch, 'capped TOON must preserve tabular header');
  const declaredRows = Number(headerMatch[1]);
  const linesAfterHeader = capped.slice(capped.indexOf(headerMatch[0]) + headerMatch[0].length + 1).split('\n');
  let actualRowLines = 0;
  for (const line of linesAfterHeader) {
    if (line.startsWith('  ')) actualRowLines += 1;
    else break;
  }
  assert.equal(actualRowLines, declaredRows, 'declared [N] count must match emitted tabular rows exactly');

  // Stage B: oversized scalar string clamping on UTF-8 codepoint boundary
  const bigStrPayload = { id: 'str-cap', status: 'FAULT', note: '🔥'.repeat(3000) };
  const cappedStr = capToonPayload(bigStrPayload, 512);
  assert.ok(Buffer.byteLength(cappedStr, 'utf8') <= 512);
  assert.match(cappedStr, /\.\.\."?$/m);

  // Stage C: minimal fallback envelope under tight budget
  const tinyCap = capToonPayload({ id: 'tiny', status: 'FAULT', a: 'x'.repeat(200), b: 'y'.repeat(200) }, 64);
  assert.ok(Buffer.byteLength(tinyCap, 'utf8') <= 64);
  assert.match(tinyCap, /^truncated: true$/m);
});

test('4. empirical $0.00 savings proof (>= 30% savedPct) and strictly denser rows under 8192 B on real EdgeLord fixtures', async () => {
  const tmp = makeTmpDir('edgelord-toon-savings-');
  const crewDir = path.join(tmp, 'crew');
  const workDir = path.join(tmp, 'work');
  fs.mkdirSync(crewDir, { recursive: true });
  fs.mkdirSync(path.join(workDir, 'src'), { recursive: true });

  try {
    // 4a. Real static-gate-audit fixture (90 uniform findings across 2 files)
    const dirtyLines = ["'use strict';"];
    const sinkA = 'el.';
    const sinkB = 'inner' + 'HTML = raw;';
    for (let i = 0; i < 45; i += 1) {
      dirtyLines.push(`${sinkA}${sinkB}`);
    }
    fs.writeFileSync(path.join(workDir, 'src', 'viewA.js'), dirtyLines.join('\n') + '\n', 'utf8');
    fs.writeFileSync(path.join(workDir, 'src', 'viewB.js'), dirtyLines.join('\n') + '\n', 'utf8');

    const auditOutJson = path.join(workDir, 'audit-out.json');
    const auditJsonSummary = auditDiff({ files: 'src/viewA.js,src/viewB.js', cwd: workDir, out: auditOutJson });
    const auditToonSummary = auditDiff({ files: 'src/viewA.js,src/viewB.js', cwd: workDir, format: 'toon' });

    const auditSavings = estimateToonSavings(auditToonSummary);
    assert.ok(
      auditSavings.savedPct >= 30,
      `static-gate-audit savedPct (${auditSavings.savedPct}%) must be >= 30% (json=${auditSavings.jsonBytes} B, toon=${auditSavings.toonBytes} B)`
    );

    const auditToonStdout = serializeAuditSummaryToon(auditToonSummary, MAX_TOON_OUTPUT_BYTES);
    assert.ok(Buffer.byteLength(auditToonStdout, 'utf8') <= MAX_TOON_OUTPUT_BYTES);
    const auditToonRows = parseToonArrayHeaderCount(auditToonStdout, 'findings');
    assert.ok(
      auditToonRows > auditJsonSummary.findings.length,
      `TOON must fit strictly more audit findings under 8 KiB than JSON (toon=${auditToonRows} vs json=${auditJsonSummary.findings.length})`
    );
    // On-disk --out artifact stays pure JSON
    const diskAudit = JSON.parse(fs.readFileSync(auditOutJson, 'utf8'));
    assert.equal(diskAudit.findings.length, 90);

    // 4b. Real SARIF v2.1.0 fixture (120 TinFoil findings)
    const sarifPath = path.join(workDir, 'tinfoil-bulk.sarif.json');
    const sarifResults = Array.from({ length: 120 }, (_, i) => ({
      ruleId: `TF-XSS-${String(i).padStart(3, '0')}`,
      level: i < 20 ? 'error' : 'warning',
      message: { text: `Unsanitized sink on route handler ${i}` },
      locations: [{ physicalLocation: { artifactLocation: { uri: `src/handler_${i}.js` }, region: { startLine: i + 10 } } }],
      properties: {
        verification: i < 20 ? 'sast-confirmed' : 'static-only',
        severity: i < 20 ? 'high' : 'medium',
        cwe: 'CWE-79',
      },
    }));
    fs.writeFileSync(
      sarifPath,
      JSON.stringify({ version: '2.1.0', runs: [{ tool: { driver: { name: 'TinFoil', rules: [] } }, results: sarifResults }] }),
      'utf8'
    );

    const sarifOutJson = path.join(workDir, 'sarif-out.json');
    const sarifJsonSummary = ingestSarifToInbox(sarifPath, {
      cwd: workDir,
      env: { CREW_CONFIG_DIR: crewDir },
      emitReproducers: false,
      out: sarifOutJson,
    });
    const sarifToonSummary = ingestSarifToInbox(sarifPath, {
      cwd: workDir,
      env: { CREW_CONFIG_DIR: crewDir },
      emitReproducers: false,
      format: 'toon',
    });

    const sarifSavings = estimateToonSavings(sarifToonSummary);
    assert.ok(
      sarifSavings.savedPct >= 30,
      `sarif-intake savedPct (${sarifSavings.savedPct}%) must be >= 30% (json=${sarifSavings.jsonBytes} B, toon=${sarifSavings.toonBytes} B)`
    );

    const sarifToonStdout = serializeSarifSummaryToon(sarifToonSummary, MAX_TOON_OUTPUT_BYTES);
    assert.ok(Buffer.byteLength(sarifToonStdout, 'utf8') <= MAX_TOON_OUTPUT_BYTES);
    const sarifToonRows = parseToonArrayHeaderCount(sarifToonStdout, 'findings');
    assert.ok(
      sarifToonRows > sarifJsonSummary.findings.length,
      `TOON must fit strictly more SARIF findings under 8 KiB than JSON (toon=${sarifToonRows} vs json=${sarifJsonSummary.findings.length})`
    );
    // On-disk SARIF triage --out file remains pure JSON
    const diskSarifOut = JSON.parse(fs.readFileSync(sarifOutJson, 'utf8'));
    assert.equal(diskSarifOut.findings.length, 120);

    // 4c. Real chaos-runner fuzz fixture (40 uniform fault reproducers)
    const fuzzReport = await runPayloadFuzz({
      targetFn: () => ({ allowed: true }),
      categories: 'all',
      seed: 42,
      shrink: false,
      cwd: workDir,
    });
    const fuzzJsonSummary = compactSummary(fuzzReport, { cwd: workDir, writeRawLog: false });
    const fuzzToonSummary = compactSummary(fuzzReport, { cwd: workDir, writeRawLog: false, format: 'toon' });
    const fuzzSavings = estimateToonSavings(fuzzToonSummary);
    assert.ok(
      fuzzSavings.savedPct >= 30,
      `chaos-runner fuzz savedPct (${fuzzSavings.savedPct}%) must be >= 30% (json=${fuzzSavings.jsonBytes} B, toon=${fuzzSavings.toonBytes} B)`
    );
    const fuzzToonStdout = serializeSummaryToon(fuzzToonSummary, MAX_TOON_OUTPUT_BYTES);
    assert.ok(Buffer.byteLength(fuzzToonStdout, 'utf8') <= MAX_TOON_OUTPUT_BYTES);
    const fuzzToonRows = parseToonArrayHeaderCount(fuzzToonStdout, 'minimalReproducers');
    assert.ok(
      fuzzToonRows > fuzzJsonSummary.minimalReproducers.length,
      `TOON must fit strictly more fuzz reproducers under 8 KiB than JSON (toon=${fuzzToonRows} vs json=${fuzzJsonSummary.minimalReproducers.length})`
    );
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test('5. CLI integration across engine/cli.js and engine/static-gate-audit.js: --format toon, --toon, fail-closed conflicts, OPSEC & 8 KiB cap, pure JSON on disk', () => {
  const tmp = makeTmpDir('edgelord-toon-cli-');
  const crewDir = path.join(tmp, 'crew');
  const workDir = path.join(tmp, 'work');
  fs.mkdirSync(crewDir, { recursive: true });
  fs.mkdirSync(path.join(workDir, 'src'), { recursive: true });

  try {
    // Seed offline dataset bundle
    const dsDir = path.join(crewDir, 'datasets', 'adversarial-seclists-blns');
    const verDir = path.join(dsDir, '2026.12.23');
    fs.mkdirSync(verDir, { recursive: true });
    const bulkRecs = Array.from({ length: 100 }, (_, i) => ({
      id: `blns-${String(i).padStart(3, '0')}`,
      slice: 'blns',
      vector: `vector-payload-${i}-boundary-check`,
    }));
    const dsBuf = Buffer.from(JSON.stringify({ records: bulkRecs }) + '\n', 'utf8');
    fs.writeFileSync(path.join(verDir, 'bundle.json'), dsBuf);
    fs.writeFileSync(
      path.join(dsDir, 'current.json'),
      JSON.stringify({
        schemaVersion: 1,
        id: 'adversarial-seclists-blns',
        version: '2026.12.23',
        bundleFile: 'bundle.json',
        sha256: crypto.createHash('sha256').update(dsBuf).digest('hex'),
        bytes: dsBuf.length,
      }),
      'utf8'
    );

    // Seed dirty file, noisy fuzz target, and SARIF report
    const dirtyFile = path.join(workDir, 'src', 'dirty.js');
    const sinkA = 'el.';
    const sinkB = 'inner' + 'HTML = raw;';
    const lines = ["'use strict';"];
    for (let i = 0; i < 65; i += 1) {
      lines.push(`function f${i}(el, raw) { ${sinkA}${sinkB} }`);
    }
    fs.writeFileSync(dirtyFile, lines.join('\n') + '\n', 'utf8');

    const noisyTarget = path.join(workDir, 'noisy.js');
    fs.writeFileSync(noisyTarget, "'use strict';\nmodule.exports = () => ({ allowed: true });\n", 'utf8');

    const sarifPath = path.join(workDir, 'sample.sarif.json');
    const sarifResults = Array.from({ length: 90 }, (_, i) => ({
      ruleId: `TF-R-${String(i).padStart(3, '0')}`,
      level: 'warning',
      message: { text: `Finding ${i} boundary violation` },
      locations: [{ physicalLocation: { artifactLocation: { uri: `src/f${i}.js` }, region: { startLine: i + 1 } } }],
      properties: { verification: i < 10 ? 'sast-confirmed' : 'static-only', severity: 'medium', cwe: 'CWE-79' },
    }));
    fs.writeFileSync(
      sarifPath,
      JSON.stringify({ version: '2.1.0', runs: [{ tool: { driver: { name: 'TinFoil', rules: [] } }, results: sarifResults }] }),
      'utf8'
    );

    const env = {
      PATH: process.env.PATH || '',
      HOME: workDir,
      TMPDIR: os.tmpdir(),
      CREW_CONFIG_DIR: crewDir,
    };

    // Valid --format toon and --toon runs across CLI surfaces
    const auditOutPath = path.join(workDir, 'cli-audit.json');
    const sarifOutPath = path.join(workDir, 'cli-sarif.json');
    const fuzzOutPath = path.join(workDir, 'cli-fuzz.json');

    const validRuns = [
      { label: 'cli audit-diff --format toon', script: CLI_PATH, args: ['audit-diff', '--files', 'src/dirty.js', '--out', auditOutPath, '--format', 'toon'], exits: [1], arrayKey: 'findings' },
      { label: 'cli audit-diff --toon', script: CLI_PATH, args: ['audit-diff', '--files', 'src/dirty.js', '--toon'], exits: [1], arrayKey: 'findings' },
      { label: 'cli sarif-intake --format=toon', script: CLI_PATH, args: ['sarif-intake', sarifPath, '--out', sarifOutPath, '--format=toon'], exits: [1], arrayKey: 'findings' },
      { label: 'cli fuzz --format toon', script: CLI_PATH, args: ['fuzz', '--target', noisyTarget, '--no-shrink', '--seed', '42', '--out', fuzzOutPath, '--format', 'toon'], exits: [1], arrayKey: 'minimalReproducers' },
      { label: 'cli datasets query --format toon', script: CLI_PATH, args: ['datasets', 'query', '--dataset', 'adversarial-seclists-blns', '--slice', 'blns', '--limit', '100', '--format', 'toon'], exits: [0], arrayKey: 'records' },
      { label: 'cli crash-sim --toon', script: CLI_PATH, args: ['crash-sim', '--seed', '123', '--toon'], exits: [0], arrayKey: null },
      { label: 'standalone static-gate-audit --format toon', script: STATIC_AUDIT_PATH, args: ['--files', 'src/dirty.js', '--format', 'toon'], exits: [1], arrayKey: 'findings' },
      { label: 'standalone static-gate-audit --toon', script: STATIC_AUDIT_PATH, args: ['--files', 'src/dirty.js', '--toon'], exits: [1], arrayKey: 'findings' },
    ];

    for (const tc of validRuns) {
      const res = runNode(tc.script, tc.args, { cwd: workDir, env });
      assert.ok(tc.exits.includes(res.status), `${tc.label} exit=${res.status}, stderr=${res.stderr}`);
      assert.equal(res.stderr, '', `${tc.label} unexpected stderr`);
      const bytes = Buffer.byteLength(res.stdout, 'utf8');
      assert.ok(bytes > 0 && bytes <= MAX_SUMMARY_BYTES, `${tc.label} exceeded 8 KiB: ${bytes} B`);
      assert.equal(res.stdout.endsWith('\n'), true, `${tc.label} must end with trailing LF`);
      // Must be TOON (not JSON)
      assert.equal(res.stdout.trimStart().startsWith('{'), false, `${tc.label} emitted JSON instead of TOON`);
      if (tc.arrayKey) {
        const count = parseToonArrayHeaderCount(res.stdout, tc.arrayKey);
        assert.ok(Number.isInteger(count) && count >= 2, `${tc.label} missing tabular ${tc.arrayKey}[N] header`);
      }
      assert.equal(findSecret(res.stdout, 'full'), null, `${tc.label} leaked secret`);
      assert.equal(findSourceDlpViolation(res.stdout), null, `${tc.label} leaked DLP`);
      assert.equal(findSensitiveViolation(res.stdout), null, `${tc.label} leaked sensitive pattern`);
    }

    // Verify all on-disk artifacts written during --format toon runs remain 100% pure JSON
    assert.equal(JSON.parse(fs.readFileSync(auditOutPath, 'utf8')).kind, 'static-gate-audit');
    assert.equal(JSON.parse(fs.readFileSync(sarifOutPath, 'utf8')).kind, 'sarif-intake');
    assert.equal(JSON.parse(fs.readFileSync(fuzzOutPath, 'utf8')).kind, 'payload-fuzz');

    // Verify datasets query --format toon fits strictly more records under 8 KiB than --json
    const dsJson = runNode(CLI_PATH, ['datasets', 'query', '--dataset', 'adversarial-seclists-blns', '--slice', 'blns', '--limit', '100', '--json'], { cwd: workDir, env });
    const dsToon = runNode(CLI_PATH, ['datasets', 'query', '--dataset', 'adversarial-seclists-blns', '--slice', 'blns', '--limit', '100', '--format', 'toon'], { cwd: workDir, env });
    assert.equal(dsJson.status, 0);
    assert.equal(dsToon.status, 0);
    const dsJsonObj = JSON.parse(dsJson.stdout);
    const dsToonCount = parseToonArrayHeaderCount(dsToon.stdout, 'records');
    assert.ok(dsToonCount >= dsJsonObj.records.length, `datasets TOON rows (${dsToonCount}) should be >= JSON rows (${dsJsonObj.records.length})`);

    // Fail-closed rejection of unknown --format values and contradictory flags on BOTH CLIs
    const invalidCliCalls = [
      { script: CLI_PATH, args: ['audit-diff', '--files', 'src/dirty.js', '--format', 'yaml'] },
      { script: CLI_PATH, args: ['audit-diff', '--files', 'src/dirty.js', '--format=bogus'] },
      { script: CLI_PATH, args: ['audit-diff', '--files', 'src/dirty.js', '--format', ''] },
      { script: CLI_PATH, args: ['audit-diff', '--files', 'src/dirty.js', '--json', '--format', 'toon'] },
      { script: CLI_PATH, args: ['audit-diff', '--files', 'src/dirty.js', '--json', '--toon'] },
      { script: CLI_PATH, args: ['audit-diff', '--files', 'src/dirty.js', '--toon', '--format', 'json'] },
      { script: CLI_PATH, args: ['fuzz', '--json', '--toon'] },
      { script: CLI_PATH, args: ['sarif-intake', sarifPath, '--json', '--format=toon'] },
      { script: STATIC_AUDIT_PATH, args: ['--files', 'src/dirty.js', '--format', 'csv'] },
      { script: STATIC_AUDIT_PATH, args: ['--files', 'src/dirty.js', '--json', '--format', 'toon'] },
      { script: STATIC_AUDIT_PATH, args: ['--files', 'src/dirty.js', '--json', '--toon'] },
      { script: STATIC_AUDIT_PATH, args: ['--files', 'src/dirty.js', '--toon', '--format', 'json'] },
    ];

    for (const tc of invalidCliCalls) {
      const res = runNode(tc.script, tc.args, { cwd: workDir, env });
      assert.equal(res.status, 2, `expected exit 2 for ${path.basename(tc.script)} ${tc.args.join(' ')}, got ${res.status}`);
      assert.equal(res.stdout, '', `rejected invocation must not write stdout: ${tc.args.join(' ')}`);
      const errJson = JSON.parse(res.stderr);
      assert.ok(errJson.status === 'error' || errJson.status === 'ERROR');
    }

    // Direct in-process unit probes on parseCliArgs & runCli
    assert.equal(parseStaticAuditCliArgs(['--files', 'a.js', '--format', 'toon']).outputFormat, 'toon');
    assert.equal(parseStaticAuditCliArgs(['--files', 'a.js', '--toon']).outputFormat, 'toon');
    assert.equal(parseStaticAuditCliArgs(['--files', 'a.js', '--json']).outputFormat, 'json');
    assert.throws(() => parseStaticAuditCliArgs(['--files', 'a.js', '--json', '--toon']), /Conflicting flags/);
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test('6. runCli in-process contract check: --format json and default stay 100% backward compatible', async () => {
  const tmp = makeTmpDir('edgelord-toon-inproc-');
  try {
    const resDefault = await runCli(['crash-sim', '--seed', '99'], { cwd: tmp });
    const resJson = await runCli(['crash-sim', '--seed', '99', '--format', 'json'], { cwd: tmp });
    const resToon = await runCli(['crash-sim', '--seed', '99', '--format', 'toon'], { cwd: tmp });
    const resConflict = await runCli(['crash-sim', '--seed', '99', '--json', '--format', 'toon'], { cwd: tmp });

    assert.equal(resDefault.exitCode, 0);
    assert.equal(resJson.exitCode, 0);
    assert.equal(resToon.exitCode, 0);
    assert.equal(resConflict.exitCode, 2);

    const parsedDefault = JSON.parse(resDefault.stdout);
    const parsedJson = JSON.parse(resJson.stdout);
    assert.equal(parsedDefault.status, 'BULLETPROOF');
    assert.equal(parsedJson.status, 'BULLETPROOF');
    assert.equal(resToon.stdout.trimStart().startsWith('{'), false);
    assert.match(resToon.stdout, /^status: BULLETPROOF$/m);
    assert.ok(Buffer.byteLength(resToon.stdout, 'utf8') <= MAX_SUMMARY_BYTES);
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});
