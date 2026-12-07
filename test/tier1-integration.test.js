'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('crypto');
const fs = require('fs');
const http = require('http');
const os = require('os');
const path = require('path');
const { spawn } = require('child_process');

const {
  verifyLoopbackNoExternalRedirect,
  runSchemathesisFuzz,
  runToxiproxyFault,
  runLocalLoadSpike,
} = require('../engine/loopback-faults');
const {
  MAX_SUMMARY_BYTES,
  runPayloadFuzz,
  parseCargoFuzzOutput,
  runCargoFuzzAdapter,
  compactSummary,
} = require('../engine/chaos-runner');
const { ADVERSARIAL_SLICES } = require('../engine/datasets');
const { ingestSarifToInbox } = require('../engine/sarif-bridge');
const { findSensitiveViolation } = require('../hooks/campaign');

function makeTmpDir(prefix = 'edgelord-t1-int-') {
  return fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), prefix)));
}

function sha256Hex(buf) {
  return crypto.createHash('sha256').update(buf).digest('hex');
}

function writeExecutableStub(dir, name, jsBody) {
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

function startLoopbackServer(handler) {
  return new Promise((resolve, reject) => {
    const server = http.createServer(handler);
    server.once('error', reject);
    server.listen(0, '127.0.0.1', () => {
      const addr = server.address();
      resolve({
        server,
        port: addr.port,
        baseUrl: `http://127.0.0.1:${addr.port}`,
        close: () => new Promise((done) => server.close(done)),
      });
    });
  });
}

// ============================================================================
// 1. Live 127.0.0.1:0 HTTP server redirect-to-cloud-metadata (169.254.169.254)
//    refusal + stubbed tool timeouts across loopback-faults.js adapters
// ============================================================================

test('1. loopback-faults.js refuses live 127.0.0.1:0 3xx redirect to cloud metadata (169.254.169.254) without spawning tools', async () => {
  const tmp = makeTmpDir('edgelord-live-redir-');
  const stubBin = path.join(tmp, 'bin');
  const spawnLog = path.join(tmp, 'spawned.log');
  const schemaPath = path.join(tmp, 'openapi.json');
  fs.writeFileSync(schemaPath, JSON.stringify({ openapi: '3.0.3', info: { title: 'Test', version: '1' }, paths: {} }), 'utf8');

  const srv = await startLoopbackServer((req, res) => {
    if (req.url === '/redirect-meta') {
      res.writeHead(302, { Location: 'http://169.254.169.254/latest/meta-data/iam/security-credentials/' });
      res.end();
      return;
    }
    if (req.url === '/redirect-ext') {
      res.writeHead(301, { Location: 'https://evil.example.invalid/ssrf' });
      res.end();
      return;
    }
    if (req.url === '/redirect-loopback') {
      res.writeHead(302, { Location: '/ok' });
      res.end();
      return;
    }
    res.writeHead(200, { 'content-type': 'application/json' });
    res.end('{"ok":true}');
  });

  try {
    // Stub schemathesis, k6, vegeta, toxiproxy-cli to respond to --version/version/-version and log any real run.
    writeExecutableStub(
      stubBin,
      'schemathesis',
      `const fs=require('fs'); if(process.argv.includes('--version')){console.log('4.0.0');process.exit(0);} fs.appendFileSync(${JSON.stringify(spawnLog)},'schemathesis\\n'); process.exit(0);`
    );
    writeExecutableStub(
      stubBin,
      'k6',
      `const fs=require('fs'); if(process.argv.includes('version')){console.log('k6 v0.52.0');process.exit(0);} fs.appendFileSync(${JSON.stringify(spawnLog)},'k6\\n'); process.exit(0);`
    );
    writeExecutableStub(
      stubBin,
      'vegeta',
      `const fs=require('fs'); if(process.argv.includes('-version')){console.log('vegeta 12.12.0');process.exit(0);} fs.appendFileSync(${JSON.stringify(spawnLog)},'vegeta\\n'); process.exit(0);`
    );
    writeExecutableStub(
      stubBin,
      'toxiproxy-cli',
      `const fs=require('fs'); if(process.argv.includes('--version')){console.log('toxiproxy-cli 2.9.0');process.exit(0);} fs.appendFileSync(${JSON.stringify(spawnLog)},'toxiproxy\\n'); process.exit(0);`
    );

    const env = { PATH: `${stubBin}${path.delimiter}${process.env.PATH || ''}` };

    // 1a. Direct preflight refuses cloud metadata 169.254.169.254 and external redirects, allows loopback redirects and 200.
    await assert.rejects(
      () => verifyLoopbackNoExternalRedirect(`${srv.baseUrl}/redirect-meta`),
      /Refusing off-loopback redirect.*non-loopback/i
    );
    await assert.rejects(
      () => verifyLoopbackNoExternalRedirect(`${srv.baseUrl}/redirect-ext`),
      /Refusing off-loopback redirect.*non-loopback/i
    );

    const localRedir = await verifyLoopbackNoExternalRedirect(`${srv.baseUrl}/redirect-loopback`);
    assert.equal(localRedir.ok, true);
    assert.equal(localRedir.redirected, true);
    assert.equal(localRedir.location, srv.baseUrl);

    const okRes = await verifyLoopbackNoExternalRedirect(`${srv.baseUrl}/ok`);
    assert.equal(okRes.ok, true);
    assert.equal(okRes.redirected, false);
    assert.equal(okRes.statusCode, 200);

    // 1b. All loopback adapters refuse the live 127.0.0.1:0 -> 169.254.169.254 redirect BEFORE spawning the tool.
    await assert.rejects(
      () => runSchemathesisFuzz({ schemaPath, baseUrl: `${srv.baseUrl}/redirect-meta`, cwd: tmp, env, writeRawLog: false }),
      /Refusing off-loopback redirect/i
    );
    await assert.rejects(
      () => runLocalLoadSpike({ tool: 'k6', targetUrl: `${srv.baseUrl}/redirect-meta`, cwd: tmp, env, writeRawLog: false }),
      /Refusing off-loopback redirect/i
    );
    await assert.rejects(
      () => runLocalLoadSpike({ tool: 'vegeta', targetUrl: `${srv.baseUrl}/redirect-meta`, cwd: tmp, env, writeRawLog: false }),
      /Refusing off-loopback redirect/i
    );
    await assert.rejects(
      () => runToxiproxyFault({ adminUrl: `${srv.baseUrl}/redirect-meta`, cwd: tmp, env, writeRawLog: false }),
      /Refusing off-loopback redirect/i
    );

    assert.equal(fs.existsSync(spawnLog), false, 'off-loopback redirect must block before spawning any child tool');
  } finally {
    await srv.close();
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test('2. loopback-faults.js cleanly enforces stubbed tool timeouts (SIGTERM/timeout -> FAULT + timedOut: true) within <= 8 KiB', async () => {
  const tmp = makeTmpDir('edgelord-live-timeout-');
  const stubBin = path.join(tmp, 'bin');
  const schemaPath = path.join(tmp, 'openapi.json');
  fs.writeFileSync(schemaPath, JSON.stringify({ openapi: '3.0.3', info: { title: 'Test', version: '1' }, paths: {} }), 'utf8');

  const srv = await startLoopbackServer((req, res) => {
    res.writeHead(200, { 'content-type': 'application/json' });
    res.end('{"ok":true}');
  });

  try {
    // Hanging stubs: answer version probe immediately, then sleep 10s on actual execution.
    writeExecutableStub(
      stubBin,
      'schemathesis',
      `if(process.argv.includes('--version')){console.log('4.0.0');process.exit(0);} setTimeout(()=>{}, 10000);`
    );
    writeExecutableStub(
      stubBin,
      'k6',
      `if(process.argv.includes('version')){console.log('k6 v0.52.0');process.exit(0);} setTimeout(()=>{}, 10000);`
    );
    writeExecutableStub(
      stubBin,
      'toxiproxy-cli',
      `if(process.argv.includes('--version')){console.log('toxiproxy-cli 2.9.0');process.exit(0);} setTimeout(()=>{}, 10000);`
    );

    const env = { PATH: `${stubBin}${path.delimiter}${process.env.PATH || ''}` };

    const [openapiRes, k6Res, toxiRes] = await Promise.all([
      runSchemathesisFuzz({
        schemaPath,
        baseUrl: `${srv.baseUrl}/ok`,
        timeoutMs: 1000,
        cwd: tmp,
        env,
        writeRawLog: false,
      }),
      runLocalLoadSpike({
        tool: 'k6',
        targetUrl: `${srv.baseUrl}/ok`,
        rps: 5,
        durationSec: 1,
        timeoutMs: 1000,
        cwd: tmp,
        env,
        writeRawLog: false,
      }),
      runToxiproxyFault({
        adminUrl: `${srv.baseUrl}/ok`,
        listenAddr: '127.0.0.1:18081',
        upstreamAddr: `127.0.0.1:${srv.port}`,
        toxicType: 'latency',
        timeoutMs: 1000,
        cwd: tmp,
        env,
        writeRawLog: false,
      }),
    ]);

    for (const [label, res] of [['openapi', openapiRes], ['k6', k6Res], ['toxiproxy', toxiRes]]) {
      assert.equal(res.status, 'FAULT', `${label} timed-out stub must report FAULT`);
      assert.equal(res.timedOut, true, `${label} must report timedOut=true`);
      assert.ok(res.faults >= 1, `${label} must record >= 1 fault`);
      assert.ok(Buffer.byteLength(JSON.stringify(res), 'utf8') <= MAX_SUMMARY_BYTES);
    }
  } finally {
    await srv.close();
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

// ============================================================================
// 3. All 6 ADVERSARIAL_SLICES in fuzz engine + cargo-fuzz output parsing
// ============================================================================

test('3. runPayloadFuzz exercises all 6 ADVERSARIAL_SLICES (synced & fallback) including Unicode confusables.txt synthesis', async () => {
  const tmp = makeTmpDir('edgelord-all-slices-');
  const crewDir = path.join(tmp, 'crew');
  const emptyCrewDir = path.join(tmp, 'empty-crew');
  fs.mkdirSync(emptyCrewDir, { recursive: true });

  try {
    // Build a complete verified multi-slice dataset covering all 6 ADVERSARIAL_SLICES.
    const dsDir = path.join(crewDir, 'datasets', 'adversarial-seclists-blns');
    const verDir = path.join(dsDir, '2026.12.07');
    fs.mkdirSync(verDir, { recursive: true });

    const sliceFiles = {
      seclists: {
        file: 'seclists.jsonl',
        content: [
          JSON.stringify({ id: 'sl-1', slice: 'seclists', vector: '../../../../etc/passwd' }),
          JSON.stringify({ id: 'sl-2', slice: 'seclists', vector: '..%2f..%2f.env' }),
        ].join('\n') + '\n',
      },
      'payloads-all-the-things': {
        file: 'patt.json',
        content: JSON.stringify([
          { id: 'patt-1', slice: 'payloads-all-the-things', vector: "' OR '1'='1' --" },
          { id: 'patt-2', slice: 'payloads-all-the-things', vector: '{"__proto__":{"admin":true}}' },
        ]) + '\n',
      },
      blns: {
        file: 'blns.json',
        content: JSON.stringify({
          records: [
            { id: 'blns-1', slice: 'blns', vector: 'invoice_\u202Egpj.exe\u202C' },
            { id: 'blns-2', slice: 'blns', vector: 'zero\u200Bwidth\uFEFFbom' },
          ],
        }) + '\n',
      },
      'unicode-confusables': {
        file: 'confusables.txt',
        content: [
          '# Synthetic confusables.txt fixture',
          '0430 ; 0061 ; MA # CYRILLIC SMALL LETTER A',
          '2215 ; 002F ; MA # DIVISION SLASH',
          'FF0E FF0E FF0F ; 002E 002E 002F ; MA # FULLWIDTH DOT DOT SLASH',
          '202E ; 0020 ; MA # RLO BIDI',
        ].join('\n') + '\n',
      },
      'owasp-asvs-v5': {
        file: 'asvs.json',
        content: JSON.stringify({
          records: [
            { id: 'ASVS-V4.1', slice: 'owasp-asvs-v5', asvsId: 'V4.1', level: 1, title: 'IDOR checks', probe: '{"tenantId":"tenant-b","action":"delete"}' },
            { id: 'ASVS-V5.3', slice: 'owasp-asvs-v5', asvsId: 'V5.3', level: 1, title: 'Injection checks', probe: '<svg/onload=alert(1)>' },
          ],
        }) + '\n',
      },
      'mitre-cwe-top25': {
        file: 'cwe-top25.json',
        content: JSON.stringify({
          records: [
            { id: 'CWE-79', slice: 'mitre-cwe-top25', cwe: 'CWE-79', rank: 1, title: 'XSS', probe: '<img src=x onerror=alert(1)>' },
            { id: 'CWE-89', slice: 'mitre-cwe-top25', cwe: 'CWE-89', rank: 3, title: 'SQLi', probe: "' UNION SELECT 1,2 --" },
          ],
        }) + '\n',
      },
    };

    const manifestSlices = {};
    for (const [slice, spec] of Object.entries(sliceFiles)) {
      const buf = Buffer.from(spec.content, 'utf8');
      fs.writeFileSync(path.join(verDir, spec.file), buf);
      manifestSlices[slice] = { file: spec.file, sha256: sha256Hex(buf), bytes: buf.length };
    }
    fs.writeFileSync(
      path.join(dsDir, 'current.json'),
      JSON.stringify({ schemaVersion: 1, id: 'adversarial-seclists-blns', version: '2026.12.07', slices: manifestSlices }, null, 2),
      'utf8'
    );

    assert.equal(ADVERSARIAL_SLICES.length, 6);
    const syncedEnv = { CREW_CONFIG_DIR: crewDir, HOME: tmp, PATH: process.env.PATH || '' };
    const emptyEnv = { CREW_CONFIG_DIR: emptyCrewDir, HOME: tmp, PATH: process.env.PATH || '' };

    // 3a. Verify EVERY ONE of the 6 ADVERSARIAL_SLICES loads and fires vectors from synced offline bundles.
    for (const slice of ADVERSARIAL_SLICES) {
      const seenVectors = [];
      const res = await runPayloadFuzz({
        datasetSlice: slice,
        datasetLimit: 10,
        seed: 2026,
        shrink: false,
        env: syncedEnv,
        targetFn: (v) => {
          seenVectors.push(v);
          return { blocked: true };
        },
      });
      assert.equal(res.status, 'BULLETPROOF', `synced slice ${slice} should pass fail-closed target`);
      assert.equal(res.dataset.slice, slice);
      assert.equal(res.dataset.synced, true);
      assert.equal(res.dataset.source, 'offline-bundle');
      assert.ok(res.vectorsFired >= 2, `synced slice ${slice} should fire >= 2 vectors, got ${res.vectorsFired}`);
      if (slice === 'unicode-confusables') {
        assert.ok(seenVectors.includes('\u0430'), 'unicode-confusables must synthesize Cyrillic a (U+0430) from confusables.txt');
        assert.ok(seenVectors.includes('\uFF0E\uFF0E\uFF0F'), 'unicode-confusables must synthesize multi-codepoint fullwidth traversal');
        assert.ok(seenVectors.includes('\u202E'), 'unicode-confusables must synthesize BiDi RLO (U+202E)');
      }
    }

    // 3b. Verify EVERY ONE of the 6 ADVERSARIAL_SLICES works cleanly in unsynced fallback mode too.
    for (const slice of ADVERSARIAL_SLICES) {
      const res = await runPayloadFuzz({
        datasetSlice: slice,
        datasetLimit: 4,
        seed: 2026,
        shrink: false,
        env: emptyEnv,
        targetFn: () => ({ blocked: true }),
      });
      assert.equal(res.status, 'BULLETPROOF', `unsynced fallback slice ${slice} failed`);
      assert.equal(res.dataset.slice, slice);
      assert.equal(res.dataset.synced, false);
      assert.equal(res.dataset.source, 'builtin-fallback');
      assert.ok(res.vectorsFired > 0, `unsynced slice ${slice} must still fire fallback vectors`);
    }
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test('4. cargo-fuzz output parsing extracts libFuzzer metrics, ASAN/panic crashes, basename-only artifacts, and handles stubbed execution', () => {
  // 4a. Direct parser: clean libFuzzer pass output
  const cleanStderr = [
    'INFO: Seed: 133742',
    '#2\tINITED cov: 48 ft: 102 corp: 1/1b exec/s: 0 rss: 32Mb',
    '#256\tDONE   cov: 142 ft: 389 corp: 24/1024b lim: 4096 exec/s: 512 rss: 36Mb',
    'Done 256 runs in 1 second(s)',
  ].join('\n');
  const cleanParsed = parseCargoFuzzOutput('', cleanStderr);
  assert.equal(cleanParsed.executedRuns, 256);
  assert.equal(cleanParsed.durationSec, 1);
  assert.equal(cleanParsed.coverage, 142);
  assert.equal(cleanParsed.features, 389);
  assert.equal(cleanParsed.corpusUnits, 24);
  assert.equal(cleanParsed.execPerSec, 512);
  assert.equal(cleanParsed.parsedSeed, 133742);
  assert.equal(cleanParsed.crashed, false);
  assert.equal(cleanParsed.crashArtifact, null);

  // 4b. Direct parser: AddressSanitizer crash with host path artifact (must scrub to basename only!)
  const fakeHostArtifact = '/' + 'Users' + '/alice/repo/fuzz/artifacts/parse_frame/crash-da39a3ee5e6b4b0d3255';
  const crashStderr = [
    'INFO: Seed: 99001',
    '#18\tNEW    cov: 91 ft: 210 corp: 5/64b exec/s: 90 rss: 34Mb',
    '==4210==ERROR: AddressSanitizer: heap-buffer-overflow on address 0x602000000018',
    'SUMMARY: AddressSanitizer: heap-buffer-overflow fuzz_targets/parse_frame.rs:42',
    'artifact_prefix=\'./\'; Test unit written to ' + fakeHostArtifact,
    'Base64: QUVTRkFVTFRfVU5JVA==',
  ].join('\n');
  const crashParsed = parseCargoFuzzOutput('', crashStderr);
  assert.equal(crashParsed.crashed, true);
  assert.equal(crashParsed.executedRuns, 18);
  assert.match(crashParsed.crashType, /AddressSanitizer.*heap-buffer-overflow/);
  assert.equal(crashParsed.crashArtifact, 'crash-da39a3ee5e6b4b0d3255');
  assert.equal(crashParsed.crashArtifact.includes('Users'), false);
  assert.equal(crashParsed.reproducerBase64, 'QUVTRkFVTFRfVU5JVA==');

  // 4c. Direct parser: Rust panic output
  const panicParsed = parseCargoFuzzOutput('', "thread '<unnamed>' panicked at 'index out of bounds: len is 2 but index is 5', src/parser.rs:88:12");
  assert.equal(panicParsed.crashed, true);
  assert.match(panicParsed.crashType, /rust-panic.*index out of bounds/);

  // 4d. Live stubbed `cargo` binary execution (pass + crash + compactSummary OPSEC/size check)
  const tmp = makeTmpDir('edgelord-cargofuzz-stub-');
  const stubBin = path.join(tmp, 'bin');
  try {
    writeExecutableStub(
      stubBin,
      'cargo',
      `
const args = process.argv.slice(2);
if (args[0] === 'fuzz' && args[1] === '--version') {
  console.log('cargo-fuzz 0.12.0');
  process.exit(0);
}
if (args.includes('ok_target')) {
  process.stderr.write(${JSON.stringify(cleanStderr)} + '\\n');
  process.exit(0);
}
process.stderr.write(${JSON.stringify(crashStderr)} + '\\n');
process.exit(77);
`
    );
    const env = { PATH: stubBin };

    const okRun = runCargoFuzzAdapter({ cargoFuzzTarget: 'ok_target', cargoFuzzRuns: 256, seed: 133742, cwd: tmp, env });
    assert.equal(okRun.status, 'BULLETPROOF');
    assert.equal(okRun.exitCode, 0);
    assert.equal(okRun.parsed.executedRuns, 256);
    assert.equal(okRun.parsed.crashed, false);

    const crashRun = runCargoFuzzAdapter({ cargoFuzzTarget: 'crash_target', cargoFuzzRuns: 256, seed: 99001, cwd: tmp, env });
    assert.equal(crashRun.status, 'FAULT');
    assert.equal(crashRun.exitCode, 77);
    assert.equal(crashRun.parsed.crashed, true);
    assert.equal(crashRun.parsed.crashArtifact, 'crash-da39a3ee5e6b4b0d3255');

    const summary = compactSummary(
      {
        id: 'cf-crash-01',
        status: 'FAULT',
        vectorsFired: 1,
        faults: 1,
        cargoFuzz: crashRun,
      },
      { cwd: tmp, writeRawLog: false }
    );
    const serialized = JSON.stringify(summary);
    assert.ok(Buffer.byteLength(serialized, 'utf8') <= MAX_SUMMARY_BYTES);
    assert.equal(summary.cargoFuzz.crashed, true);
    assert.equal(summary.cargoFuzz.crashArtifact, 'crash-da39a3ee5e6b4b0d3255');
    assert.equal(serialized.includes(fakeHostArtifact), false, 'compactSummary must never leak local artifact host path');
    assert.equal(findSensitiveViolation(serialized, summary), null);
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

// ============================================================================
// 5. sarif-bridge.js reproducer lifecycle: fails BEFORE patch, passes AFTER patch
// ============================================================================

function runNodeTestAsync(testFile, opts = {}) {
  return new Promise((resolve, reject) => {
    const child = spawn(process.execPath, ['--test', testFile], {
      cwd: opts.cwd,
      env: opts.env,
      shell: false,
      stdio: ['ignore', 'pipe', 'pipe'],
    });
    const out = [];
    const err = [];
    child.stdout.on('data', (c) => out.push(c));
    child.stderr.on('data', (c) => err.push(c));
    child.on('error', reject);
    child.on('close', (code) => {
      resolve({
        status: code,
        stdout: Buffer.concat(out).toString('utf8'),
        stderr: Buffer.concat(err).toString('utf8'),
      });
    });
  });
}

test('5. sarif-bridge.js reproducer lifecycle fails before patch and passes after patch (loopback-http and local-module)', async () => {
  const tmp = makeTmpDir('edgelord-sarif-lifecycle-');
  const crewDir = path.join(tmp, 'crew');
  const workDir = path.join(tmp, 'work');
  fs.mkdirSync(crewDir, { recursive: true });
  fs.mkdirSync(path.join(workDir, 'src'), { recursive: true });

  // Controllable live 127.0.0.1:0 HTTP server toggling between unpatched (500 on SQLi) and patched (400 fail-closed).
  let patched = false;
  let probeHits = 0;
  const srv = await startLoopbackServer((req, res) => {
    const chunks = [];
    req.on('data', (c) => chunks.push(c));
    req.on('end', () => {
      const body = Buffer.concat(chunks).toString('utf8');
      const isHostileSqli = body.includes("'") || /OR\s+'1'='1/i.test(body);
      if (req.url.startsWith('/api/v1/search') && isHostileSqli) {
        probeHits += 1;
        if (!patched) {
          res.writeHead(500, { 'content-type': 'application/json' });
          res.end(JSON.stringify({ error: 'SQL syntax error near OR 1=1' }));
          return;
        }
        res.writeHead(400, { 'content-type': 'application/json' });
        res.end(JSON.stringify({ blocked: true, reason: 'invalid query parameter' }));
        return;
      }
      res.writeHead(200, { 'content-type': 'application/json' });
      res.end('{"results":[]}');
    });
  });

  try {
    // Unpatched local module throws on load (simulating broken boundary invariant before patch).
    const localModPath = path.join(workDir, 'src', 'boundary-loader.js');
    fs.writeFileSync(
      localModPath,
      "'use strict';\nthrow new Error('Unpatched boundary failure: missing canonicalizer');\n",
      'utf8'
    );

    const sarifPath = path.join(workDir, 'tinfoil-lifecycle.sarif.json');
    fs.writeFileSync(
      sarifPath,
      JSON.stringify({
        version: '2.1.0',
        runs: [
          {
            tool: { driver: { name: 'TinFoil', version: '2.0.0', rules: [] } },
            results: [
              {
                ruleId: 'TF-DAST-SQLI-LIFECYCLE',
                level: 'error',
                message: { text: 'SQL injection triggers HTTP 500 on POST /api/v1/search' },
                locations: [{ physicalLocation: { artifactLocation: { uri: 'src/search.js' }, region: { startLine: 21 } } }],
                webRequest: { method: 'POST', target: 'https://staging.example.invalid/api/v1/search' },
                partialFingerprints: { tinfoilFingerprint: 'fp-lifecycle-http-01' },
                properties: { verification: 'dast-confirmed', severity: 'critical', cwe: 'CWE-89' },
              },
              {
                ruleId: 'TF-SAST-LOADER-LIFECYCLE',
                level: 'error',
                message: { text: 'Unpatched boundary loader throws on initialization' },
                locations: [{ physicalLocation: { artifactLocation: { uri: 'src/boundary-loader.js' }, region: { startLine: 2 } } }],
                partialFingerprints: { tinfoilFingerprint: 'fp-lifecycle-mod-02' },
                properties: { verification: 'sast-confirmed', severity: 'high', cwe: 'CWE-22' },
              },
            ],
          },
        ],
      }),
      'utf8'
    );

    const intake = ingestSarifToInbox(sarifPath, {
      cwd: workDir,
      env: { CREW_CONFIG_DIR: crewDir, HOME: tmp, PATH: process.env.PATH || '' },
      emitReproducers: true,
      writeInbox: false,
    });
    assert.equal(intake.reproducersGenerated, 2);

    const httpRepro = intake.reproducers.find((r) => r.targetMode === 'loopback-http');
    const modRepro = intake.reproducers.find((r) => r.targetMode === 'local-module');
    assert.ok(httpRepro, 'expected loopback-http reproducer');
    assert.ok(modRepro, 'expected local-module reproducer');

    const httpReproAbs = path.join(workDir, httpRepro.relativePath);
    const modReproAbs = path.join(workDir, modRepro.relativePath);

    // 5a. Loopback-HTTP lifecycle: BEFORE patch (500) -> FAILS; AFTER patch (400) -> PASSES.
    const cleanChildEnv = {
      PATH: process.env.PATH || '',
      HOME: tmp,
      TMPDIR: os.tmpdir(),
    };
    const httpBefore = await runNodeTestAsync(httpReproAbs, {
      cwd: workDir,
      env: { ...cleanChildEnv, EDGELORD_TARGET_PORT: String(srv.port) },
    });
    assert.notEqual(httpBefore.status, 0, `loopback-http reproducer must FAIL before patch:\n${httpBefore.stdout}`);
    assert.equal(probeHits, 1, 'unpatched loopback server must have received the hostile SQLi probe');

    patched = true;
    const httpAfter = await runNodeTestAsync(httpReproAbs, {
      cwd: workDir,
      env: { ...cleanChildEnv, EDGELORD_TARGET_PORT: String(srv.port) },
    });
    assert.equal(httpAfter.status, 0, `loopback-http reproducer must PASS after patch:\n${httpAfter.stdout}\n${httpAfter.stderr}`);
    assert.equal(probeHits, 2, 'patched loopback server must have received the verification probe');

    // 5b. Local-module lifecycle: BEFORE patch (throws) -> FAILS; AFTER patch (safe export) -> PASSES.
    const modBefore = await runNodeTestAsync(modReproAbs, {
      cwd: workDir,
      env: { ...cleanChildEnv, EDGELORD_WORKSPACE_ROOT: workDir },
    });
    assert.notEqual(modBefore.status, 0, 'local-module reproducer must FAIL before patch');

    fs.writeFileSync(
      localModPath,
      "'use strict';\nmodule.exports = { safeLoad: (p) => String(p || '').replace(/[^a-z0-9._-]/gi, '') };\n",
      'utf8'
    );
    const modAfter = await runNodeTestAsync(modReproAbs, {
      cwd: workDir,
      env: { ...cleanChildEnv, EDGELORD_WORKSPACE_ROOT: workDir },
    });
    assert.equal(modAfter.status, 0, `local-module reproducer must PASS after patch:\n${modAfter.stdout}\n${modAfter.stderr}`);
  } finally {
    await srv.close();
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});
