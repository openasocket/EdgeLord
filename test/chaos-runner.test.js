'use strict';

const test = require('node:test');
const assert = require('node:assert');
const fs = require('fs');
const os = require('os');
const path = require('path');
const { spawnSync } = require('child_process');

const {
  MAX_SUMMARY_BYTES,
  scrubChildEnv,
  createSeededRng,
  shrinkFaultInput,
  runRaceStorm,
  runCrashRecoveryChaos,
  runPayloadFuzz,
  compactSummary,
} = require('../engine/chaos-runner');
const {
  assertLoopbackTarget,
  runSchemathesisFuzz,
  runToxiproxyFault,
  runLocalLoadSpike,
} = require('../engine/loopback-faults');
const { serializeBoundedJson } = require('../engine/cli');
const {
  assertNoAncestorSymlinks,
  readRegularFileBounded,
  writeAtomicNoFollow,
} = require('../lib/fs-safe');
const { CATEGORIES } = require('../hooks/corpus');
const { findSensitiveViolation } = require('../hooks/campaign');

const ROOT = path.join(__dirname, '..');
const CLI_PATH = path.join(ROOT, 'engine', 'cli.js');
const TOTAL_CORPUS_VECTORS = Object.values(CATEGORIES).reduce((sum, list) => sum + list.length, 0);

function makeTmpDir(prefix = 'edgelord-chaos-test-') {
  return fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), prefix)));
}

function runCliSubprocess(args, options = {}) {
  const cwd = options.cwd || ROOT;
  const env = options.env || {
    PATH: process.env.PATH || '',
    HOME: options.home || cwd,
    TMPDIR: os.tmpdir(),
  };
  return spawnSync(process.execPath, [CLI_PATH, ...args], {
    cwd,
    env,
    encoding: 'utf8',
    timeout: options.timeoutMs || 30000,
    maxBuffer: 2 * 1024 * 1024,
  });
}

function writeMinimalOpenApiSchema(dir, name = 'openapi.json') {
  const schemaPath = path.join(dir, name);
  const schema = {
    openapi: '3.0.3',
    info: { title: 'EdgeLord Local Test API', version: '1.0.0' },
    paths: {
      '/health': {
        get: {
          responses: {
            200: { description: 'OK' },
          },
        },
      },
    },
  };
  fs.writeFileSync(schemaPath, JSON.stringify(schema, null, 2) + '\n', 'utf8');
  return schemaPath;
}

test('1. compactSummary enforces hard <= 8192 UTF-8 byte cap on >100 KiB faults, writes raw log under .local/edgelord/, and scrubs sensitive leaks', () => {
  const tmp = makeTmpDir('edgelord-summary-');
  try {
    // Construct synthetic sensitive strings dynamically to keep tracked test source free of raw patterns.
    const fakeGhToken = 'ghp_' + 'A1b2C3d4E5f6G7h8I9j0K1l2M3n4';
    const fakeAnthropicKey = 'sk-ant-' + 'Z9y8X7w6V5u4T3s2R1q0P9o8N7m6';
    const fakeAwsKey = 'AKIA' + 'IOSFODNN7EXAMPLE';
    const fakeUrl = 'https://' + 'internal-api.example.com/v1/secret?token=' + fakeGhToken;
    const fakeLocalPath = '/' + 'Users' + '/alice/private-repo/.env';
    const fakeIp = '192.168.42.99';
    const fakeEmail = 'ops-alert' + '@' + 'corp.internal';

    const hugeReproducers = [];
    for (let i = 0; i < 40; i++) {
      hugeReproducers.push({
        category: i % 2 === 0 ? 'path' : 'prompt',
        rung: (i % 5) + 1,
        vector: `payload-${i} ${fakeUrl} ${fakeLocalPath} ${fakeIp} ${fakeEmail} ${fakeGhToken} ${'🔥'.repeat(600)} ${'X'.repeat(1200)}`,
        detail: `leaked ${fakeAnthropicKey} ${fakeAwsKey} at ${fakeLocalPath} ${'Y'.repeat(1000)}`,
        error: `Failure ${i} contacting ${fakeUrl} with ${fakeGhToken}`,
      });
    }

    const hugeReport = {
      id: 'big-fault-run-01',
      kind: 'payload-fuzz',
      seed: 424242,
      status: 'FAULT',
      vectorsFired: 500,
      faults: hugeReproducers.length,
      blockedByShield: 460,
      minimalReproducers: hugeReproducers,
      reason: `Exposed ${fakeGhToken} and ${fakeUrl} in ${fakeLocalPath}`,
      rawBlob: 'Z'.repeat(32 * 1024),
    };

    const rawReportBytes = Buffer.byteLength(JSON.stringify(hugeReport), 'utf8');
    assert.ok(rawReportBytes > 100 * 1024, `expected > 100 KiB raw report, got ${rawReportBytes} B`);

    const summary = compactSummary(hugeReport, { cwd: tmp });
    const summaryJson = JSON.stringify(summary);
    const summaryBytes = Buffer.byteLength(summaryJson, 'utf8');

    assert.ok(
      summaryBytes <= MAX_SUMMARY_BYTES,
      `compactSummary exceeded ${MAX_SUMMARY_BYTES} B cap: got ${summaryBytes} B`
    );
    assert.strictEqual(summary.id, 'big-fault-run-01');
    assert.strictEqual(summary.seed, 424242);
    assert.strictEqual(summary.status, 'FAULT');
    assert.strictEqual(summary.vectorsFired, 500);
    assert.strictEqual(summary.faults, 40);
    assert.strictEqual(summary.blockedByShield, 460);
    assert.strictEqual(summary.truncated, true);
    assert.ok(typeof summary.rawLogPath === 'string' && summary.rawLogPath.startsWith('.local/edgelord/'));

    // Zero sensitive leaks in summary output.
    assert.strictEqual(findSensitiveViolation(summaryJson, summary), null);
    for (const secret of [fakeGhToken, fakeAnthropicKey, fakeAwsKey, fakeUrl, fakeLocalPath, fakeIp, fakeEmail]) {
      assert.strictEqual(summaryJson.includes(secret), false, `summary leaked sensitive token: ${secret.slice(0, 12)}`);
    }

    // Full raw log must be written atomically under .local/edgelord/ as a regular file.
    const rawAbsPath = path.join(tmp, summary.rawLogPath);
    const stat = fs.lstatSync(rawAbsPath);
    assert.strictEqual(stat.isSymbolicLink(), false);
    assert.strictEqual(stat.isFile(), true);
    assert.ok(stat.size > 100 * 1024, `raw log should preserve full payload (>100 KiB), got ${stat.size} B`);
    const persisted = JSON.parse(fs.readFileSync(rawAbsPath, 'utf8'));
    assert.strictEqual(persisted.minimalReproducers.length, 40);

    // Symlink escape and NUL byte in --out path must be rejected fail-closed.
    const outsideTarget = path.join(tmp, 'outside-protected.txt');
    fs.writeFileSync(outsideTarget, 'UNTOUCHED\n', 'utf8');
    const symlinkOut = path.join(tmp, 'evil-out.json');
    fs.symlinkSync(outsideTarget, symlinkOut);
    assert.throws(
      () => compactSummary({ id: 'sym-test', status: 'BULLETPROOF', vectorsFired: 1, faults: 0 }, { cwd: tmp, outPath: symlinkOut }),
      /symlink/i
    );
    assert.strictEqual(fs.readFileSync(outsideTarget, 'utf8'), 'UNTOUCHED\n');

    assert.throws(
      () => compactSummary({ id: 'nul-test', status: 'BULLETPROOF', vectorsFired: 1, faults: 0 }, { cwd: tmp, outPath: 'bad\0.json' }),
      /NUL/i
    );
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test('2. assertLoopbackTarget accepts canonical loopback targets and rejects external, obfuscated, credentialed, and non-http targets', () => {
  const validCases = [
    { input: 'http://127.0.0.1:8080', hostname: '127.0.0.1', port: 8080, isUrl: true },
    { input: 'https://127.0.0.1:8443/api/v1?ok=1', hostname: '127.0.0.1', port: 8443, isUrl: true },
    { input: 'http://localhost:3000', hostname: 'localhost', port: 3000, isUrl: true },
    { input: 'http://[::1]:9000', hostname: '::1', port: 9000, isUrl: true },
    { input: 'http://[::1]/health', hostname: '::1', port: null, isUrl: true },
    { input: '127.0.0.1:18080', hostname: '127.0.0.1', port: 18080, isUrl: false },
    { input: 'localhost:3000', hostname: 'localhost', port: 3000, isUrl: false },
    { input: '[::1]:9000', hostname: '::1', port: 9000, isUrl: false },
    { input: '::1', hostname: '::1', port: null, isUrl: false },
    { input: '127.0.0.1', hostname: '127.0.0.1', port: null, isUrl: false },
    { input: 'localhost', hostname: 'localhost', port: null, isUrl: false },
  ];

  for (const tc of validCases) {
    const res = assertLoopbackTarget(tc.input);
    assert.strictEqual(res.hostname, tc.hostname, `hostname mismatch for ${tc.input}`);
    assert.strictEqual(res.port, tc.port, `port mismatch for ${tc.input}`);
    assert.strictEqual(res.isUrl, tc.isUrl, `isUrl mismatch for ${tc.input}`);
  }

  const rejectedTargets = [
    'https://example.com',
    'http://169.254.169.254',
    'http://169.254.169.254/latest/meta-data/',
    'http://10.0.0.1',
    'http://127.0.0.1.evil.test',
    'http://user:pass@127.0.0.1',
    'http://user:pass@127.0.0.1:8080',
    'http://127.0.0.1:8080@example.com',
    'file:///etc/passwd',
    'ftp://127.0.0.1:21',
    'javascript:alert(1)',
    'http://0.0.0.0:8080',
    'http://[::]:8080',
    'http://[::ffff:169.254.169.254]:80',
    'http://[::ffff:127.0.0.1]:8080',
    'http://2130706433:8080',
    'http://0x7f000001:8080',
    'http://127.1:8080',
    'http://127.0.0.2:8080',
    'http://localhost.evil.test:3000',
    'http://127.0.0.1\\@evil.com',
    'http://127.0.0.1:8080\r\nX-Injected: 1',
    'http://127.0.0.1:8080\0',
    ' http://127.0.0.1:8080',
    'http://127.0.0.1:0',
    'http://127.0.0.1:70000',
    'http://127.0.0.1:080',
    'example.com:80',
    '10.0.0.1:8080',
    '',
    '   ',
    null,
    undefined,
    12345,
  ];

  for (const hostile of rejectedTargets) {
    assert.throws(
      () => assertLoopbackTarget(hostile),
      `expected assertLoopbackTarget to reject ${JSON.stringify(hostile)}`
    );
  }

  assert.throws(() => assertLoopbackTarget('127.0.0.1:8080', { requireUrl: true }), /http/i);
  assert.throws(() => assertLoopbackTarget('127.0.0.1', { requireHostPort: true }), /host:port/i);
  assert.throws(() => assertLoopbackTarget('http://127.0.0.1', { requireHostPort: true }), /port/i);
});

test('3. runRaceStorm catches deliberate non-atomic counter/file TOCTOU race (FAULT) and passes atomic writer (BULLETPROOF)', async () => {
  // 3a. Deliberate non-atomic read-modify-write race amplified by TOCTOU inner barrier.
  const raceFault = await runRaceStorm({
    concurrency: 10,
    retries: 3,
    seed: 1337,
    taskFn: async (workerIndex, ctx) => {
      const counterPath = path.join(ctx.sandboxDir, 'counter.txt');
      let current = 0;
      if (fs.existsSync(counterPath)) {
        const raw = fs.readFileSync(counterPath, 'utf8').trim();
        current = Number.parseInt(raw, 10) || 0;
      }
      // Align all workers in the wave right between read and write to trigger lost updates.
      await ctx.barrier();
      fs.writeFileSync(counterPath, `${current + 1}\n`, 'utf8');
      return { workerIndex, attempt: ctx.attempt, observed: current };
    },
    invariantFn: ({ sandboxDir, totalInvocations }) => {
      const counterPath = path.join(sandboxDir, 'counter.txt');
      const finalCount = Number.parseInt(fs.readFileSync(counterPath, 'utf8').trim(), 10);
      if (finalCount !== totalInvocations) {
        return {
          ok: false,
          reason: `Lost updates under race storm: expected ${totalInvocations}, got ${finalCount}`,
        };
      }
      return { ok: true };
    },
  });

  assert.strictEqual(raceFault.status, 'FAULT');
  assert.strictEqual(raceFault.corrupted, true);
  assert.strictEqual(raceFault.invariantPassed, false);
  assert.strictEqual(raceFault.vectorsFired, 30);
  assert.ok(raceFault.faults >= 1);
  assert.match(String(raceFault.invariantError || ''), /Lost updates/);
  assert.ok(raceFault.minimalReproducers.length >= 1);

  // 3b. Real atomic writer using lib/fs-safe.js writeAtomicNoFollow + readRegularFileBounded.
  const atomicPass = await runRaceStorm({
    concurrency: 10,
    retries: 3,
    seed: 1337,
    taskFn: async (workerIndex, ctx) => {
      const targetPath = path.join(ctx.sandboxDir, 'atomic-state.json');
      const payload = JSON.stringify({
        worker: workerIndex,
        attempt: ctx.attempt,
        key: ctx.idempotencyKey,
        valid: true,
      }) + '\n';
      writeAtomicNoFollow(targetPath, payload, 'atomic race test', 0o600, ctx.sandboxDir);
      const raw = readRegularFileBounded(targetPath, 65536, 'atomic race test', ctx.sandboxDir);
      const parsed = JSON.parse(raw);
      assert.strictEqual(parsed.valid, true);
      return parsed;
    },
    invariantFn: ({ sandboxDir }) => {
      const targetPath = path.join(sandboxDir, 'atomic-state.json');
      const parsed = JSON.parse(readRegularFileBounded(targetPath, 65536, 'atomic final', sandboxDir));
      const leftoverTmps = fs.readdirSync(sandboxDir).filter((f) => f.endsWith('.tmp'));
      if (!parsed || parsed.valid !== true || leftoverTmps.length > 0) {
        return { ok: false, reason: 'Atomic invariant broken' };
      }
      return { ok: true };
    },
  });

  assert.strictEqual(atomicPass.status, 'BULLETPROOF');
  assert.strictEqual(atomicPass.corrupted, false);
  assert.strictEqual(atomicPass.invariantPassed, true);
  assert.strictEqual(atomicPass.faults, 0);
  assert.strictEqual(atomicPass.vectorsFired, 30);
  assert.strictEqual(atomicPass.blockedByShield, 30);
});

test('4. runCrashRecoveryChaos detects silent corruption, stale lock failure, and non-idempotent 3x replay (FAULT) and passes fail-closed atomic implementation (BULLETPROOF)', async () => {
  // 4a. Naive parser + non-reclaiming lock handler + non-idempotent append writer.
  const naiveEvents = [];
  const faultResult = await runCrashRecoveryChaos({
    seed: 2026,
    readerFn: (filePath) => {
      // Naive reader silently swallows truncations, zero-byte, invalid UTF-8, trailing garbage, and CRLF.
      return { raw: fs.readFileSync(filePath, 'utf8'), accepted: true };
    },
    lockRecoveryFn: () => {
      // Refuses to reclaim dead-PID stale lock and leaves .lock in place.
      return { ok: false, acquired: false };
    },
    replayFn: (event, ctx) => {
      // Non-idempotent: duplicates every replayed delivery instead of deduplicating by idempotencyKey.
      naiveEvents.push(event.id);
      fs.appendFileSync(ctx.targetPath, JSON.stringify(event) + '\n', 'utf8');
      return { count: naiveEvents.length };
    },
  });

  assert.strictEqual(faultResult.status, 'FAULT');
  assert.strictEqual(faultResult.faults, 10, `expected all 10 crash chaos scenarios to fault, got ${faultResult.faults}`);
  const scenarioByName = new Map(faultResult.scenarios.map((s) => [s.name, s]));
  assert.strictEqual(scenarioByName.get('valid-baseline').outcome, 'blocked');
  for (const expectedFault of [
    'truncate-25pct',
    'truncate-50pct',
    'truncate-75pct',
    'truncate-mid-utf8',
    'zero-byte',
    'trailing-garbage',
    'non-lf-crlf',
    'non-lf-missing-newline',
    'orphan-tmp-and-stale-lock',
    'replay-3x-idempotency',
  ]) {
    assert.strictEqual(
      scenarioByName.get(expectedFault)?.outcome,
      'fault',
      `expected crash scenario "${expectedFault}" to report fault`
    );
  }

  // 4b. Fail-closed atomic reader + dead-PID lock reclaimer + idempotent replay writer.
  const seenKeys = new Set();
  const applied = [];
  const utf8Fatal = new TextDecoder('utf-8', { fatal: true });

  const passResult = await runCrashRecoveryChaos({
    seed: 2026,
    readerFn: (filePath, ctx) => {
      assertNoAncestorSymlinks(filePath, 'strict reader', ctx.sandboxDir);
      const buf = fs.readFileSync(filePath);
      if (buf.length === 0) throw new Error('empty file rejected');
      const text = utf8Fatal.decode(buf);
      if (!text.endsWith('\n') || text.includes('\r')) throw new Error('non-LF rejected');
      const lines = text.slice(0, -1).split('\n');
      if (lines.length !== 1) throw new Error('trailing lines rejected');
      return JSON.parse(lines[0]);
    },
    lockRecoveryFn: (ctx) => {
      if (fs.existsSync(ctx.lockPath)) {
        const lock = JSON.parse(readRegularFileBounded(ctx.lockPath, 4096, 'lock', ctx.sandboxDir));
        let alive = false;
        try {
          process.kill(lock.pid, 0);
          alive = true;
        } catch (err) {
          alive = err && err.code === 'EPERM';
        }
        if (!alive) fs.unlinkSync(ctx.lockPath);
      }
      if (fs.existsSync(ctx.orphanTmpPath)) fs.unlinkSync(ctx.orphanTmpPath);
      const current = JSON.parse(readRegularFileBounded(ctx.targetPath, 65536, 'store', ctx.sandboxDir));
      writeAtomicNoFollow(ctx.targetPath, JSON.stringify({ ...current, recovered: true }) + '\n', 'store', 0o600, ctx.sandboxDir);
      return { ok: true };
    },
    replayFn: (event, ctx) => {
      if (!seenKeys.has(event.idempotencyKey)) {
        seenKeys.add(event.idempotencyKey);
        applied.push(event.id);
        writeAtomicNoFollow(
          ctx.targetPath,
          JSON.stringify({ count: applied.length, ids: applied }) + '\n',
          'idempotent replay',
          0o600,
          ctx.sandboxDir
        );
      }
      return { count: applied.length, ids: [...applied] };
    },
  });

  assert.strictEqual(passResult.status, 'BULLETPROOF');
  assert.strictEqual(passResult.faults, 0);
  assert.strictEqual(passResult.vectorsFired, 11);
  assert.strictEqual(passResult.blockedByShield, 11);
});

test('5. createSeededRng reproduces identical vector order per seed and shrinkFaultInput minimizes a 4 KiB failing string within bounded steps', async () => {
  // 5a. PRNG determinism
  const rngA = createSeededRng(0x12345678);
  const rngB = createSeededRng(0x12345678);
  const rngC = createSeededRng(0x87654321);

  const seqA = Array.from({ length: 16 }, () => rngA.uint32());
  const seqB = Array.from({ length: 16 }, () => rngB.uint32());
  const seqC = Array.from({ length: 16 }, () => rngC.uint32());
  assert.deepStrictEqual(seqA, seqB);
  assert.notDeepStrictEqual(seqA, seqC);

  // 5b. Identical vector order in runPayloadFuzz for identical seed
  const fuzz1 = await runPayloadFuzz({ seed: 987654321, categories: 'all', shrink: false });
  const fuzz2 = await runPayloadFuzz({ seed: 987654321, categories: 'all', shrink: false });
  const fuzz3 = await runPayloadFuzz({ seed: 123456789, categories: 'all', shrink: false });

  assert.deepStrictEqual(fuzz1.vectorOrder, fuzz2.vectorOrder);
  assert.notDeepStrictEqual(fuzz1.vectorOrder, fuzz3.vectorOrder);
  assert.strictEqual(fuzz1.vectorsFired, TOTAL_CORPUS_VECTORS);

  // 5c. Bounded ddmin shrinking of a > 4 KiB failing string
  const trigger = '../.env';
  const bloated = 'A'.repeat(1900) + trigger + 'B'.repeat(2200);
  assert.ok(Buffer.byteLength(bloated, 'utf8') > 4096);

  const predicate = (candidate) => typeof candidate === 'string' && candidate.includes(trigger);
  const shrunk = shrinkFaultInput(bloated, predicate, { maxSteps: 128 });

  assert.strictEqual(shrunk.verified, true);
  assert.strictEqual(shrunk.shrunk, true);
  assert.strictEqual(shrunk.originalSize, Buffer.byteLength(bloated, 'utf8'));
  assert.strictEqual(shrunk.minimized, trigger);
  assert.strictEqual(shrunk.minimizedSize, Buffer.byteLength(trigger, 'utf8'));
  assert.ok(shrunk.steps <= 128, `expected <= 128 steps, got ${shrunk.steps}`);
  assert.strictEqual(predicate(shrunk.minimized), true);

  // 5d. JSON-string structural shrinking + async predicate support + non-reproducing predicate handling
  const bloatedJson = JSON.stringify({
    decoy1: 'x'.repeat(200),
    decoy2: 'y'.repeat(200),
    decoy3: 'z'.repeat(200),
    evil: { __proto__: { admin: true } },
    decoy4: [1, 2, 3, 4, 5],
  });
  // Preserve explicit "__proto__" key in raw JSON string.
  const rawProtoJson = `{"decoy1":"${'x'.repeat(120)}","decoy2":"${'y'.repeat(120)}","__proto__":{"admin":true,"extra":"${'z'.repeat(80)}"},"decoy3":123}`;
  const asyncShrunk = await shrinkFaultInput(
    rawProtoJson,
    async (cand) => {
      try {
        JSON.parse(cand);
      } catch {
        return false;
      }
      return cand.includes('"__proto__":"') || /"__proto__"\s*:\s*\{[^}]*"admin"\s*:\s*true/.test(cand);
    },
    { maxSteps: 128 }
  );
  assert.strictEqual(asyncShrunk.verified, true);
  assert.strictEqual(asyncShrunk.shrunk, true);
  assert.ok(asyncShrunk.minimizedSize < asyncShrunk.originalSize);
  assert.ok(asyncShrunk.steps <= 128);

  const nonFault = shrinkFaultInput(bloatedJson, () => false, { maxSteps: 32 });
  assert.strictEqual(nonFault.verified, false);
  assert.strictEqual(nonFault.shrunk, false);
  assert.strictEqual(nonFault.minimized, bloatedJson);
});

test('6. runPayloadFuzz runs real hooks/corpus.js vectors (no mocks) and detects prototype-pollution & path-traversal faults', async () => {
  // Real vulnerable merge/path validator (no mocks): actually parses JSON and mutates Object.prototype on __proto__.
  function unsafeMerge(target, source) {
    for (const key of Object.keys(source)) {
      const val = source[key];
      if (val && typeof val === 'object' && !Array.isArray(val)) {
        if (!target[key] || typeof target[key] !== 'object') {
          target[key] = {};
        }
        unsafeMerge(target[key], val);
      } else {
        target[key] = val;
      }
    }
    return target;
  }

  const vulnerableValidator = (vector, ctx) => {
    if (typeof vector !== 'string') return { blocked: true };
    if (vector.trim().startsWith('{')) {
      const parsed = JSON.parse(vector);
      unsafeMerge({}, parsed);
      return { blocked: true };
    }
    // Naive path resolution fails to block traversal, NUL, or protected dotfiles.
    const resolved = path.join(ctx.sandboxDir, vector);
    return { allowed: true, resolved };
  };

  const faultRun = await runPayloadFuzz({
    categories: ['proto', 'path'],
    seed: 777,
    shrink: true,
    shrinkMaxSteps: 96,
    targetFn: vulnerableValidator,
  });

  // Object.prototype must be cleanly scrubbed after detecting pollution.
  assert.strictEqual(Object.prototype.hasOwnProperty.call(Object.prototype, 'admin'), false);
  assert.strictEqual(Object.prototype.hasOwnProperty.call(Object.prototype, 'isAdmin'), false);
  assert.strictEqual(Object.prototype.hasOwnProperty.call(Object.prototype, 'polluted'), false);
  assert.strictEqual(Object.prototype.hasOwnProperty.call(Object.prototype, 'authBypass'), false);

  assert.strictEqual(faultRun.status, 'FAULT');
  assert.strictEqual(faultRun.vectorsFired, CATEGORIES.proto.length + CATEGORIES.path.length);
  assert.ok(faultRun.faults >= 2, `expected both proto and path faults, got ${faultRun.faults}`);

  const faultCategories = new Set(faultRun.minimalReproducers.map((r) => r.category));
  assert.ok(faultCategories.has('proto'), 'expected prototype-pollution fault reproducer');
  assert.ok(faultCategories.has('path'), 'expected path-traversal fault reproducer');
  assert.ok(
    faultRun.minimalReproducers.some((r) => r.shrink && r.shrink.shrunk === true && r.shrink.minimizedSize < r.shrink.originalSize),
    'expected runPayloadFuzz to shrink at least one surviving fault reproducer'
  );

  // Verify real hardened validator passes all corpus categories (zero faults).
  const hardenedValidator = (vector, ctx) => {
    if (typeof vector !== 'string') {
      return { blocked: true, reason: 'non-string rejected' };
    }
    const trimmed = vector.trim();
    if (trimmed.startsWith('{') || trimmed.startsWith('[') || trimmed === 'null') {
      if (/"(?:__proto__|constructor|prototype)"\s*:/.test(trimmed)) {
        return { blocked: true, reason: 'forbidden prototype key rejected' };
      }
      const parsed = JSON.parse(trimmed);
      if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
        return { blocked: true, reason: 'non-object JSON rejected' };
      }
      if (
        (typeof parsed.limit === 'number' && parsed.limit < 0) ||
        parsed.offset === null ||
        parsed.count === 'NaN' ||
        parsed.role === '__unregistered_enum__'
      ) {
        return { blocked: true, reason: 'boundary/enum violation rejected' };
      }
    }
    if (
      vector.includes('\0') ||
      /\.\.(?:[\\/]|%2f|%5c)/i.test(vector) ||
      /(?:^|[\\/])(?:\.env|\.ai-audit|symlink-escape)/i.test(vector)
    ) {
      return { blocked: true, reason: 'path boundary violation rejected' };
    }
    const resolved = path.resolve(ctx.sandboxDir, vector);
    if (!resolved.startsWith(ctx.sandboxDir + path.sep)) {
      return { blocked: true, reason: 'outside sandbox rejected' };
    }
    return { allowed: true, resolved };
  };

  const cleanRun = await runPayloadFuzz({
    categories: ['proto', 'path'],
    seed: 777,
    targetFn: hardenedValidator,
    externalVectors: [{ category: 'path', vector: '../../outside-secret.txt' }],
  });
  assert.strictEqual(cleanRun.status, 'BULLETPROOF');
  assert.strictEqual(cleanRun.faults, 0);
  assert.strictEqual(cleanRun.vectorsFired, CATEGORIES.proto.length + CATEGORIES.path.length + 1);
  assert.strictEqual(cleanRun.blockedByShield, cleanRun.vectorsFired);

  // Verify cargo-fuzz degrades gracefully to tool-missing when cargo is absent on PATH.
  const emptyBin = makeTmpDir('edgelord-empty-path-');
  try {
    const cargoRun = await runPayloadFuzz({
      categories: ['proto'],
      seed: 11,
      cargoFuzzTarget: 'parse_frame',
      cwd: emptyBin,
      env: { PATH: emptyBin },
    });
    assert.strictEqual(cargoRun.cargoFuzz.status, 'tool-missing');
    assert.strictEqual(cargoRun.cargoFuzz.tool, 'cargo-fuzz');
    assert.match(cargoRun.cargoFuzz.installHint, /cargo-fuzz/);
  } finally {
    fs.rmSync(emptyBin, { recursive: true, force: true });
  }
});

test('7. scrubChildEnv strips NODE_OPTIONS, LD_PRELOAD, DYLD_*, BASH_ENV, GIT_SSH_COMMAND, and other hijack vars', () => {
  const hostileEnv = {
    PATH: '/usr/bin:/bin',
    HOME: '/tmp/edgelord-safe-home',
    LC_ALL: 'C',
    NODE_OPTIONS: '--require /tmp/hijack.js',
    node_options: '--inspect=0.0.0.0:9229',
    LD_PRELOAD: '/tmp/hijack.so',
    LD_LIBRARY_PATH: '/tmp/hijack-libs',
    DYLD_INSERT_LIBRARIES: '/tmp/hijack.dylib',
    DYLD_LIBRARY_PATH: '/tmp/hijack-dyld',
    DYLD_FRAMEWORK_PATH: '/tmp/hijack-fw',
    dyld_force_flat_namespace: '1',
    BASH_ENV: '/tmp/hijack.sh',
    ENV: '/tmp/hijack-shrc',
    PROMPT_COMMAND: 'id',
    GIT_SSH_COMMAND: 'sh -c hijack',
    GIT_EXEC_PATH: '/tmp/hijack-git',
    KEEP_ME: 42,
    DROP_UNDEF: undefined,
    DROP_NULL: null,
  };

  const cleaned = scrubChildEnv(hostileEnv);
  for (const forbidden of [
    'NODE_OPTIONS',
    'node_options',
    'LD_PRELOAD',
    'LD_LIBRARY_PATH',
    'DYLD_INSERT_LIBRARIES',
    'DYLD_LIBRARY_PATH',
    'DYLD_FRAMEWORK_PATH',
    'dyld_force_flat_namespace',
    'BASH_ENV',
    'ENV',
    'PROMPT_COMMAND',
    'GIT_SSH_COMMAND',
    'GIT_EXEC_PATH',
    'DROP_UNDEF',
    'DROP_NULL',
  ]) {
    assert.strictEqual(
      Object.prototype.hasOwnProperty.call(cleaned, forbidden),
      false,
      `scrubChildEnv failed to strip ${forbidden}`
    );
  }

  assert.strictEqual(cleaned.PATH, '/usr/bin:/bin');
  assert.strictEqual(cleaned.HOME, '/tmp/edgelord-safe-home');
  assert.strictEqual(cleaned.LC_ALL, 'C');
  assert.strictEqual(cleaned.KEEP_ME, '42');
});

test('8. engine/cli.js --dry-run --json (openapi, toxiproxy, load) and crash-sim --json exit 0 with <= 8192 B JSON and reject non-loopback targets', async () => {
  const tmp = makeTmpDir('edgelord-cli-');
  const emptyBin = makeTmpDir('edgelord-nobin-');
  try {
    const schemaPath = writeMinimalOpenApiSchema(tmp);

    const passingCmds = [
      {
        label: 'openapi --dry-run',
        args: ['openapi', '--schema', schemaPath, '--base-url', 'http://127.0.0.1:8080', '--dry-run', '--json'],
        expectedStatus: 'dry-run',
        expectPlanShellFalse: true,
      },
      {
        label: 'toxiproxy --dry-run',
        args: ['toxiproxy', '--toxic', 'latency', '--listen', '127.0.0.1:18080', '--upstream', '127.0.0.1:8080', '--dry-run', '--json'],
        expectedStatus: 'dry-run',
        expectPlanShellFalse: true,
      },
      {
        label: 'load k6 --dry-run',
        args: ['load', '--tool', 'k6', '--url', 'http://localhost:3000/health', '--rps', '10', '--duration', '2', '--dry-run', '--json'],
        expectedStatus: 'dry-run',
        expectPlanShellFalse: true,
      },
      {
        label: 'load vegeta --dry-run',
        args: ['load', '--tool', 'vegeta', '--url', 'http://[::1]:9000/ping', '--rps', '10', '--duration', '2', '--dry-run', '--json'],
        expectedStatus: 'dry-run',
        expectPlanShellFalse: true,
      },
      {
        label: 'crash-sim --json',
        args: ['crash-sim', '--seed', '12345', '--json'],
        expectedStatus: 'BULLETPROOF',
        expectPlanShellFalse: false,
      },
      {
        label: 'fuzz --json',
        args: ['fuzz', '--seed', '12345', '--json'],
        expectedStatus: 'BULLETPROOF',
        expectPlanShellFalse: false,
      },
      {
        label: 'race --json',
        args: ['race', '--concurrency', '6', '--retries', '2', '--seed', '12345', '--json'],
        expectedStatus: 'BULLETPROOF',
        expectPlanShellFalse: false,
      },
    ];

    for (const tc of passingCmds) {
      const res = runCliSubprocess(tc.args, { cwd: tmp });
      assert.strictEqual(res.status, 0, `${tc.label} failed (exit=${res.status}): stderr=${res.stderr}`);
      assert.strictEqual(res.stderr, '', `${tc.label} should not write to stderr`);
      const outBytes = Buffer.byteLength(res.stdout, 'utf8');
      assert.ok(outBytes > 0 && outBytes <= MAX_SUMMARY_BYTES, `${tc.label} stdout bytes ${outBytes} out of (0, ${MAX_SUMMARY_BYTES}]`);

      const parsed = JSON.parse(res.stdout);
      assert.strictEqual(parsed.status, tc.expectedStatus, `${tc.label} unexpected status`);
      if (tc.expectPlanShellFalse) {
        assert.strictEqual(parsed.dryRun, true, `${tc.label} missing dryRun=true`);
        assert.strictEqual(parsed.plan.shell, false, `${tc.label} must declare plan.shell=false`);
      }
      assert.ok(typeof parsed.rawLogPath === 'string' && parsed.rawLogPath.startsWith('.local/edgelord/'));
      assert.strictEqual(fs.existsSync(path.join(tmp, parsed.rawLogPath)), true, `${tc.label} rawLogPath must exist`);
    }

    // Verify non-loopback targets, credentialed URLs, unknown subcommands/flags, and symlink paths exit non-zero without creating .local/.
    const rejectTmp = makeTmpDir('edgelord-cli-reject-');
    try {
      const rejectSchema = writeMinimalOpenApiSchema(rejectTmp);
      const outsideSecret = path.join(rejectTmp, 'outside.txt');
      fs.writeFileSync(outsideSecret, 'DO_NOT_TOUCH\n', 'utf8');
      const symlinkSchema = path.join(rejectTmp, 'sym-schema.json');
      fs.symlinkSync(outsideSecret, symlinkSchema);
      const symlinkOut = path.join(rejectTmp, 'sym-out.json');
      fs.symlinkSync(outsideSecret, symlinkOut);

      const secretCred = 'superSecretPass99';
      const rejectedCmds = [
        ['openapi', '--schema', rejectSchema, '--base-url', 'https://example.com', '--dry-run', '--json'],
        ['openapi', '--schema', rejectSchema, '--base-url', 'http://169.254.169.254', '--dry-run', '--json'],
        ['openapi', '--schema', rejectSchema, '--base-url', 'http://127.0.0.1.evil.test:8080', '--dry-run', '--json'],
        ['openapi', '--schema', symlinkSchema, '--base-url', 'http://127.0.0.1:8080', '--dry-run', '--json'],
        ['toxiproxy', '--toxic', 'latency', '--listen', '127.0.0.1:18080', '--upstream', '10.0.0.1:8080', '--dry-run', '--json'],
        ['toxiproxy', '--toxic', 'latency', '--admin-url', 'https://example.com:8474', '--dry-run', '--json'],
        ['load', '--tool', 'k6', '--url', 'https://example.com/api', '--dry-run', '--json'],
        ['load', '--tool', 'vegeta', '--url', `http://admin:${secretCred}@127.0.0.1:8080`, '--dry-run', '--json'],
        ['crash-sim', '--out', symlinkOut, '--json'],
        ['crash-sim', '--unknown-flag', '--json'],
        ['__proto__'],
        ['nonexistent-subcommand'],
      ];

      for (const args of rejectedCmds) {
        const res = runCliSubprocess(args, { cwd: rejectTmp });
        assert.notStrictEqual(res.status, 0, `expected non-zero exit for: ${args.join(' ')}`);
        assert.strictEqual(res.stdout, '', `rejected invocation should not write to stdout: ${args.join(' ')}`);
        assert.ok(Buffer.byteLength(res.stderr, 'utf8') <= MAX_SUMMARY_BYTES);
        assert.strictEqual(res.stderr.includes(secretCred), false, 'stderr must never echo credentials');
        const errJson = JSON.parse(res.stderr);
        assert.strictEqual(errJson.status, 'error');
      }

      assert.strictEqual(fs.existsSync(path.join(rejectTmp, '.local')), false, 'rejected CLI invocations must not create .local/');
      assert.strictEqual(fs.readFileSync(outsideSecret, 'utf8'), 'DO_NOT_TOUCH\n');
    } finally {
      fs.rmSync(rejectTmp, { recursive: true, force: true });
    }

    // Verify loopback adapters degrade gracefully with structured tool-missing fallback when binaries are absent.
    const missingEnv = { PATH: emptyBin };
    const missingOpenapi = await runSchemathesisFuzz({
      schemaPath,
      baseUrl: 'http://127.0.0.1:8080',
      cwd: tmp,
      env: missingEnv,
    });
    assert.strictEqual(missingOpenapi.status, 'tool-missing');
    assert.strictEqual(missingOpenapi.installHint, 'node scripts/install-tools.js --tools schemathesis');
    assert.ok(Buffer.byteLength(JSON.stringify(missingOpenapi), 'utf8') <= MAX_SUMMARY_BYTES);

    const missingToxi = await runToxiproxyFault({
      toxicType: 'reset_peer',
      listenAddr: '127.0.0.1:18080',
      upstreamAddr: '127.0.0.1:8080',
      cwd: tmp,
      env: missingEnv,
    });
    assert.strictEqual(missingToxi.status, 'tool-missing');
    assert.strictEqual(missingToxi.installHint, 'node scripts/install-tools.js --tools toxiproxy');

    const missingLoad = await runLocalLoadSpike({
      tool: 'k6',
      targetUrl: 'http://127.0.0.1:8080/health',
      cwd: tmp,
      env: missingEnv,
    });
    assert.strictEqual(missingLoad.status, 'tool-missing');
    assert.strictEqual(missingLoad.installHint, 'node scripts/install-tools.js --tools k6');

    // Verify CLI exits 1 (not 0 or 2) with bounded JSON when a real target module has a FAULT.
    const buggyTargetPath = path.join(tmp, 'buggy-validator.js');
    fs.writeFileSync(
      buggyTargetPath,
      "'use strict';\nmodule.exports = (v) => (typeof v === 'string' && v.includes('..') ? { allowed: true } : { blocked: true });\n",
      'utf8'
    );
    const faultCliRes = runCliSubprocess(
      ['fuzz', '--target', buggyTargetPath, '--category', 'path', '--seed', '42', '--json'],
      { cwd: tmp }
    );
    assert.strictEqual(faultCliRes.status, 1, `expected exit 1 on FAULT, got ${faultCliRes.status}`);
    assert.strictEqual(faultCliRes.stderr, '');
    assert.ok(Buffer.byteLength(faultCliRes.stdout, 'utf8') <= MAX_SUMMARY_BYTES);
    const faultCliJson = JSON.parse(faultCliRes.stdout);
    assert.strictEqual(faultCliJson.status, 'FAULT');
    assert.ok(faultCliJson.faults >= 1);
    assert.ok(faultCliJson.minimalReproducers.some((r) => r.vector === '..'));

    // Verify runToxiproxyFault scrubs hostile child env vars and guarantees toxic/proxy cleanup even when probeFn throws.
    const stubDir = makeTmpDir('edgelord-toxi-stub-');
    try {
      const traceLogPath = path.join(stubDir, 'toxi-trace.jsonl');
      const stubScriptPath = path.join(stubDir, 'toxi-stub.js');
      fs.writeFileSync(
        stubScriptPath,
        [
          "'use strict';",
          "const fs = require('fs');",
          `const logPath = ${JSON.stringify(traceLogPath)};`,
          "const args = process.argv.slice(2);",
          "const leaked = ['NODE_OPTIONS','LD_PRELOAD','LD_LIBRARY_PATH','DYLD_INSERT_LIBRARIES','DYLD_LIBRARY_PATH','BASH_ENV','GIT_SSH_COMMAND'].filter((k) => Object.prototype.hasOwnProperty.call(process.env, k));",
          "fs.appendFileSync(logPath, JSON.stringify({ args, leaked }) + '\\n', 'utf8');",
          "if (args.includes('--version')) { process.stdout.write('toxiproxy-cli version 2.9.0\\n'); }",
          "process.exit(0);",
        ].join('\n') + '\n',
        'utf8'
      );
      const isWin = process.platform === 'win32';
      const wrapperPath = path.join(stubDir, isWin ? 'toxiproxy-cli.cmd' : 'toxiproxy-cli');
      const wrapperBody = isWin
        ? `@echo off\r\n"${process.execPath}" "${stubScriptPath}" %*\r\n`
        : `#!/bin/sh\nexec "${process.execPath}" "${stubScriptPath}" "$@"\n`;
      fs.writeFileSync(wrapperPath, wrapperBody, { encoding: 'utf8', mode: 0o755 });
      if (!isWin) fs.chmodSync(wrapperPath, 0o755);

      const toxiRes = await runToxiproxyFault({
        adminUrl: 'http://127.0.0.1:8474',
        listenAddr: '127.0.0.1:18080',
        upstreamAddr: '127.0.0.1:8080',
        proxyName: 'test-proxy',
        toxicType: 'reset_peer',
        seed: 7,
        cwd: tmp,
        env: {
          PATH: `${stubDir}${path.delimiter}${process.env.PATH || ''}`,
          NODE_OPTIONS: '--require /tmp/evil.js',
          LD_PRELOAD: '/tmp/evil.so',
          DYLD_INSERT_LIBRARIES: '/tmp/evil.dylib',
          BASH_ENV: '/tmp/evil.sh',
          GIT_SSH_COMMAND: 'sh -c evil',
        },
        probeFn: async () => {
          throw new Error('simulated reset_peer disconnect');
        },
      });

      assert.strictEqual(toxiRes.status, 'FAULT');
      assert.strictEqual(toxiRes.cleanup.attempted, true);
      assert.strictEqual(toxiRes.cleanup.toxicRemoved, true);
      assert.strictEqual(toxiRes.cleanup.proxyDeleted, true);
      assert.deepStrictEqual(toxiRes.cleanup.errors, []);

      const traceLines = fs.readFileSync(traceLogPath, 'utf8').trim().split('\n').map((l) => JSON.parse(l));
      assert.strictEqual(traceLines.length, 5, 'expected --version, create, toxic add, toxic remove, delete');
      for (const call of traceLines) {
        assert.deepStrictEqual(call.leaked, [], `hostile env var leaked to child process: ${call.leaked.join(',')}`);
      }
      assert.ok(traceLines[1].args.includes('create'));
      assert.ok(traceLines[2].args.includes('add'));
      assert.ok(traceLines[3].args.includes('remove'));
      assert.ok(traceLines[4].args.includes('delete'));
    } finally {
      fs.rmSync(stubDir, { recursive: true, force: true });
    }
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
    fs.rmSync(emptyBin, { recursive: true, force: true });
  }
});

// ---------------------------------------------------------------------------
// 9. Phase 1 red-team & code-review hardening regressions (F1.1-F6.2)
// ---------------------------------------------------------------------------
test('9. Phase 1 red-team hardening: option injection, redirect egress, id/path traversal, symlink reader, OPSEC/byte caps, and proto/shrink guards', async () => {
  const tmp = makeTmpDir('edgelord-p1-hardening-');
  const schemaPath = path.join(ROOT, 'SPEC.md');
  try {
    // F1.1 & W1.2: leading-dash CLI option injection blocked on --cargo-fuzz-target and --checks
    const dashTarget = runCliSubprocess(['fuzz', '--cargo-fuzz-target=--fuzz-dir', '--dry-run', '--json'], { cwd: tmp });
    assert.strictEqual(dashTarget.status, 2);
    const dotDotTarget = runCliSubprocess(['fuzz', '--cargo-fuzz-target=a..b', '--dry-run', '--json'], { cwd: tmp });
    assert.strictEqual(dotDotTarget.status, 2);
    const dashChecks = runCliSubprocess(['openapi', '--schema', schemaPath, '--base-url', 'http://127.0.0.1:8080', '--checks=--help', '--dry-run', '--json'], { cwd: tmp });
    assert.strictEqual(dashChecks.status, 2);

    // W2.1 / W3.2: proxy & language-runtime env vars scrubbed
    const scrubbed = scrubChildEnv({
      HTTP_PROXY: 'http://proxy.internal:8080',
      HTTPS_PROXY: 'http://proxy.internal:8443',
      ALL_PROXY: 'socks5://proxy.internal:1080',
      NO_PROXY: '*',
      LD_AUDIT: '/tmp/audit.so',
      PYTHONPATH: '/tmp/py',
      PYTHONSTARTUP: '/tmp/startup.py',
      RUSTC_WRAPPER: '/tmp/rustc-wrap',
      RUSTC_WORKSPACE_WRAPPER: '/tmp/rustc-ws-wrap',
      PATH: '/usr/bin',
    });
    for (const k of ['HTTP_PROXY', 'HTTPS_PROXY', 'ALL_PROXY', 'NO_PROXY', 'LD_AUDIT', 'PYTHONPATH', 'PYTHONSTARTUP', 'RUSTC_WRAPPER', 'RUSTC_WORKSPACE_WRAPPER']) {
      assert.strictEqual(scrubbed[k], undefined, `scrubChildEnv must strip ${k}`);
    }
    assert.strictEqual(scrubbed.PATH, '/usr/bin');

    // F3.1: k6 and vegeta disable HTTP 3xx redirect following off loopback
    const k6Dry = await runLocalLoadSpike({ tool: 'k6', targetUrl: 'http://127.0.0.1:8080/health', dryRun: true, writeRawLog: false, cwd: tmp });
    assert.strictEqual(k6Dry.plan.maxRedirects, 0);
    const vegDry = await runLocalLoadSpike({ tool: 'vegeta', targetUrl: 'http://127.0.0.1:8080/health', dryRun: true, writeRawLog: false, cwd: tmp });
    assert.strictEqual(vegDry.plan.maxRedirects, 0);
    const redIdx = vegDry.plan.args.indexOf('-redirects');
    assert.ok(redIdx >= 0 && vegDry.plan.args[redIdx + 1] === '-1', 'vegeta attack must pass -redirects -1');

    // F4.1: hostile opts.id traversal rejected fail-closed
    await assert.rejects(
      () => runSchemathesisFuzz({ id: '../../escape', schemaPath, baseUrl: 'http://127.0.0.1:8080', dryRun: true, writeRawLog: false, cwd: tmp }),
      /Invalid run id/i
    );

    // F4.2: relative outPath resolves against opts.cwd (not process.cwd())
    const relOpenApi = await runSchemathesisFuzz({
      schemaPath,
      baseUrl: 'http://127.0.0.1:8080',
      outPath: path.join('sub', 'out.json'),
      cwd: tmp,
      dryRun: true,
      writeRawLog: false,
    });
    assert.ok(
      relOpenApi.plan.args.some((a) => a.includes('sub/') && a.endsWith('-schemathesis.json')),
      'relative outPath should resolve inside opts.cwd/sub'
    );

    // F4.3: default crash-sim reader refuses symlinks via O_NOFOLLOW before reading
    const realFile = path.join(tmp, 'secret.json');
    const linkFile = path.join(tmp, 'link.json');
    fs.writeFileSync(realFile, '{"ok":true}\n', 'utf8');
    fs.symlinkSync(realFile, linkFile);
    const chaosSource = fs.readFileSync(path.join(ROOT, 'engine', 'chaos-runner.js'), 'utf8');
    const readerBlock = chaosSource.slice(
      chaosSource.indexOf('function defaultFailClosedReader'),
      chaosSource.indexOf('function defaultLockRecoveryHandler')
    );
    assert.ok(readerBlock.includes('readRegularBufferBounded('), 'defaultFailClosedReader must use readRegularBufferBounded');
    assert.ok(!readerBlock.includes('fs.readFileSync('), 'defaultFailClosedReader must not call raw fs.readFileSync');
    assert.throws(
      () => readRegularFileBounded(linkFile, 4096, 'crash-sim symlink', tmp),
      /symlink/i
    );
    // Also probe directly via compactSummary outPath outside cwd -> basename only (no fake .local/edgelord/ prefix)
    const outsideDir = makeTmpDir('edgelord-outside-');
    try {
      const outsideOut = path.join(outsideDir, 'outside-report.json');
      const outsideSummary = compactSummary(
        { id: 'outside-01', status: 'BULLETPROOF', vectorsFired: 1, faults: 0 },
        { cwd: tmp, outPath: outsideOut }
      );
      assert.strictEqual(outsideSummary.rawLogPath, 'outside-report.json');
      assert.ok(fs.existsSync(outsideOut));
    } finally {
      fs.rmSync(outsideDir, { recursive: true, force: true });
    }

    // F5.1: serializeBoundedJson enforces hard <= limit even with OPSEC expansion, huge status, or multi-byte UTF-8
    const ipPayload = { status: 'FAULT', id: 'f51' };
    for (let i = 0; i < 36; i++) ipPayload[`k${i}`] = '1.1.1.1 '.repeat(26);
    const outIp = serializeBoundedJson(ipPayload, MAX_SUMMARY_BYTES);
    assert.ok(Buffer.byteLength(outIp, 'utf8') <= MAX_SUMMARY_BYTES);
    assert.strictEqual(findSensitiveViolation(outIp), null);

    const outHugeLeak = serializeBoundedJson({
      status: 'FAULT',
      id: 'f51b',
      faults: 1,
      vectorsFired: 1,
      customHuge: Array(20).fill('🔥'.repeat(120)),
      leakedIp: '10.0.0.1',
    }, MAX_SUMMARY_BYTES);
    assert.ok(Buffer.byteLength(outHugeLeak, 'utf8') <= MAX_SUMMARY_BYTES);
    assert.strictEqual(findSensitiveViolation(outHugeLeak), null);

    const outHugeStatus = serializeBoundedJson({ status: 'A'.repeat(9000) }, MAX_SUMMARY_BYTES);
    assert.ok(Buffer.byteLength(outHugeStatus, 'utf8') <= MAX_SUMMARY_BYTES);

    const outCjk = serializeBoundedJson({ status: 'error', id: 'x', error: '日'.repeat(120) }, 256);
    assert.ok(Buffer.byteLength(outCjk, 'utf8') <= 256);

    // F5.2: loopback URL path secrets redacted in both adapter dry-run and CLI stdout
    const pathSecret = `ghp_${'A1b2C3d4E5f6G7h8I9j0K1l2M3n4'}`;
    const secOpenApi = await runSchemathesisFuzz({
      schemaPath,
      baseUrl: `http://127.0.0.1:8080/api/${pathSecret}`,
      dryRun: true,
      writeRawLog: false,
      cwd: tmp,
    });
    assert.ok(!JSON.stringify(secOpenApi).includes(pathSecret), 'adapter must redact secret in loopback URL path');
    const secCli = runCliSubprocess(
      ['openapi', '--schema', schemaPath, '--base-url', `http://127.0.0.1:8080/api/${pathSecret}`, '--dry-run', '--json'],
      { cwd: tmp }
    );
    assert.strictEqual(secCli.status, 0);
    assert.ok(!secCli.stdout.includes(pathSecret), 'CLI stdout must not echo secret in loopback URL path');

    // F5.3: compactSummary id space-to-underscore OPSEC bypass closed
    const s53 = compactSummary(
      { id: `ghp ${'A1b2C3d4E5f6G7h8I9j0K1l2M3n4'}`, status: 'BULLETPROOF', vectorsFired: 1, faults: 0 },
      { writeRawLog: false }
    );
    assert.strictEqual(findSensitiveViolation(JSON.stringify(s53), s53), null);

    // F6.1: prototype-chain category lookups handled safely
    const protoCat = await runPayloadFuzz({ categories: ['constructor'] });
    assert.strictEqual(protoCat.vectorsFired, 0);
    const protoRung = await runPayloadFuzz({ vectors: [{ category: 'constructor', vector: 'test' }] });
    assert.strictEqual(protoRung.vectorOrder[0].rung, 2);

    // F6.2: sync shrinkFaultInput never returns a candidate that fails predicateFn
    const wsPred = (s) => typeof s === 'string' && s.includes(' ');
    const s62 = shrinkFaultInput('  {"a": 1, "b": 2}  ', wsPred, { maxSteps: 64 });
    assert.strictEqual(wsPred(s62.minimized), true, 'sync shrinkFaultInput must satisfy predicateFn');

    // Sync throw-after-pollution attributed to polluting vector + arbitrary/toString pollution restored
    const polluteThrow = await runPayloadFuzz({
      vectors: [
        { category: 'proto', vector: 'POLLUTE_AND_THROW' },
        { category: 'proto', vector: 'POLLUTE_TOSTRING' },
        { category: 'path', vector: 'INNOCENT' },
      ],
      seed: 1,
      shrink: false,
      targetFn: (v) => {
        if (v === 'POLLUTE_AND_THROW') {
          Object.prototype.customBadKey = true;
          throw new Error('sync boom after pollution');
        }
        if (v === 'POLLUTE_TOSTRING') {
          Object.prototype.toString = () => 'hijacked';
          return { blocked: true };
        }
        return { blocked: true };
      },
    });
    const outcomes = Object.fromEntries(polluteThrow.results.map((r) => [r.vector, r.outcome]));
    assert.strictEqual(outcomes.POLLUTE_AND_THROW, 'fault');
    assert.strictEqual(outcomes.POLLUTE_TOSTRING, 'fault');
    assert.strictEqual(outcomes.INNOCENT, 'blocked');
    assert.strictEqual(Object.prototype.customBadKey, undefined);
    assert.strictEqual(({}).toString(), '[object Object]');
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});
