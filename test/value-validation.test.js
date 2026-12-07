'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('crypto');
const fs = require('fs');
const os = require('os');
const path = require('path');

const {
  shrinkFaultInput,
  runRaceStorm,
} = require('../engine/chaos-runner');
const {
  auditFile,
} = require('../engine/static-gate-audit');
const {
  MAX_SARIF_SUMMARY_BYTES,
  ingestSarifToInbox,
} = require('../engine/sarif-bridge');
const { writeAtomicNoFollow, readRegularFileBounded } = require('../lib/fs-safe');
const { isLuhnValid } = require('../hooks/guard');

function makeTmpDir(prefix = 'edgelord-t3-bench-') {
  return fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), prefix)));
}

function sha256Hex(buf) {
  return crypto.createHash('sha256').update(buf).digest('hex');
}

// ============================================================================
// Benchmark 1: shrinkFaultInput >= 90% input size reduction while preserving fault
// ============================================================================

test('Tier 3 Benchmark 1: shrinkFaultInput achieves >= 90% size reduction across string, disjoint-trigger, UTF-8, JSON, object, and array faults while preserving reproduction', async () => {
  // 1a. 8 KiB noisy ASCII string with embedded path-traversal trigger
  const triggerPath = '../.env';
  const bloatedPath = 'P'.repeat(3900) + triggerPath + 'Q'.repeat(4200);
  const pathPred = (s) => typeof s === 'string' && s.includes(triggerPath);
  const resPath = shrinkFaultInput(bloatedPath, pathPred, { maxSteps: 256 });

  // 1b. > 8 KiB multi-byte UTF-8 string with embedded XSS trigger
  const triggerXss = '<svg/onload=alert(1)>';
  const bloatedUtf8 = '🔥'.repeat(1100) + triggerXss + '日'.repeat(1500);
  const xssPred = (s) => typeof s === 'string' && s.includes(triggerXss);
  const resUtf8 = shrinkFaultInput(bloatedUtf8, xssPred, { maxSteps: 256 });

  // 1c. > 6 KiB string with TWO disjoint triggers separated by 3 KiB of interior noise
  const tA = '__proto__';
  const tB = 'isAdmin';
  const bloatedDisjoint = 'x'.repeat(1600) + tA + 'y'.repeat(3200) + tB + 'z'.repeat(1600);
  const disjointPred = (s) => typeof s === 'string' && s.includes(tA) && s.includes(tB);
  const resDisjoint = shrinkFaultInput(bloatedDisjoint, disjointPred, { maxSteps: 512 });

  // 1d. > 6 KiB JSON string with 40 decoy keys + 1 fault key with bloated value
  const jsonObj = {};
  for (let i = 0; i < 40; i += 1) {
    jsonObj[`decoy_field_${String(i).padStart(2, '0')}`] = `padding-${i}-${'m'.repeat(120)}`;
  }
  jsonObj.targetPayload = `${'n'.repeat(400)}../.env${'k'.repeat(400)}`;
  const bloatedJsonStr = JSON.stringify(jsonObj);
  const jsonPred = (s) => {
    if (typeof s !== 'string') return false;
    try {
      const p = JSON.parse(s);
      return Boolean(p && typeof p === 'object' && typeof p.targetPayload === 'string' && p.targetPayload.includes('../.env'));
    } catch {
      return false;
    }
  };
  const resJson = shrinkFaultInput(bloatedJsonStr, jsonPred, { maxSteps: 256 });

  // 1e. Plain object (~7 KiB, 50 decoy keys + 1 nested fault key)
  const bigPlainObj = {};
  for (let i = 0; i < 50; i += 1) {
    bigPlainObj[`k${i}`] = 'v'.repeat(130);
  }
  bigPlainObj.exploit = `${'a'.repeat(500)}DROP TABLE${'b'.repeat(500)}`;
  const objPred = (o) => Boolean(o && typeof o === 'object' && typeof o.exploit === 'string' && o.exploit.includes('DROP TABLE'));
  const resObj = shrinkFaultInput(bigPlainObj, objPred, { maxSteps: 256 });

  // 1f. Plain array (~8 KiB, 120 decoy elements + 1 fault element) with async predicate
  const bigArray = Array.from({ length: 120 }, (_, i) => `harmless-entry-${i}-${'w'.repeat(48)}`);
  bigArray[73] = `${'q'.repeat(300)}$(id)${'r'.repeat(300)}`;
  const arrPred = async (arr) => Array.isArray(arr) && arr.some((el) => typeof el === 'string' && el.includes('$(id)'));
  const resArr = await shrinkFaultInput(bigArray, arrPred, { maxSteps: 256 });

  const cases = [
    { name: '8KiB-ascii-string', res: resPath, pred: pathPred, isAsync: false },
    { name: '8KiB-multibyte-utf8', res: resUtf8, pred: xssPred, isAsync: false },
    { name: '6KiB-disjoint-triggers', res: resDisjoint, pred: disjointPred, isAsync: false },
    { name: '6KiB-json-string', res: resJson, pred: jsonPred, isAsync: false },
    { name: '7KiB-plain-object', res: resObj, pred: objPred, isAsync: false },
    { name: '8KiB-array-async', res: resArr, pred: arrPred, isAsync: true },
  ];

  for (const tc of cases) {
    assert.equal(tc.res.verified, true, `${tc.name}: expected verified=true`);
    assert.equal(tc.res.shrunk, true, `${tc.name}: expected shrunk=true`);
    assert.ok(tc.res.steps <= tc.res.maxSteps, `${tc.name}: exceeded maxSteps`);

    const reduction = (tc.res.originalSize - tc.res.minimizedSize) / tc.res.originalSize;
    assert.ok(
      reduction >= 0.90,
      `${tc.name}: expected >= 90% reduction, got ${(reduction * 100).toFixed(2)}% (${tc.res.originalSize}B -> ${tc.res.minimizedSize}B)`
    );

    const reproduces = tc.isAsync ? await tc.pred(tc.res.minimized) : tc.pred(tc.res.minimized);
    assert.equal(reproduces, true, `${tc.name}: minimized input failed to reproduce fault`);
  }
});

// ============================================================================
// Benchmark 2: static-gate-audit.js >= 0.90 recall and <= 10% FPR on labeled corpus
// ============================================================================

test('Tier 3 Benchmark 2: static-gate-audit.js achieves >= 0.90 recall and <= 10% false-positive rate on a 44-file labeled corpus', () => {
  const tmp = makeTmpDir('edgelord-t3-audit-corpus-');
  const srcDir = path.join(tmp, 'src');
  const testDir = path.join(tmp, 'test');
  fs.mkdirSync(srcDir, { recursive: true });
  fs.mkdirSync(testDir, { recursive: true });

  // Dynamic builders so this test file contains zero raw PAN/SSN/secret/DOM-XSS/mock-cheat literals.
  const visaPan = ['4532', '0151', '1283', '0366'].join('-');
  const mcPan = ['5425', '2334', '3010', '9903'].join('-');
  const amexPan = ['3782', '822463', '10005'].join(' ');
  const discPan = ['6011', '1111', '1111', '1117'].join('-');
  assert.equal(isLuhnValid(visaPan.replace(/-/g, '')), true);
  assert.equal(isLuhnValid(mcPan.replace(/-/g, '')), true);
  assert.equal(isLuhnValid(amexPan.replace(/\s+/g, '')), true);
  assert.equal(isLuhnValid(discPan.replace(/-/g, '')), true);

  const nonLuhnCard = ['4532', '0151', '1283', '0367'].join('-');
  assert.equal(isLuhnValid(nonLuhnCard.replace(/-/g, '')), false);

  const ssn1 = ['123', '45', '6789'].join('-');
  const ssn2 = ['234', '56', '7890'].join('-');
  const innerProp = 'inner' + 'HTML';
  const outerProp = 'outer' + 'HTML';

  const labeledCorpus = [
    // --- 22 TRUE POSITIVES across all 5 static gate categories ---
    { id: 'tp-dlp-visa', rel: 'src/tp01.js', expected: true, body: `// fixture: ${visaPan}\nmodule.exports = {};\n` },
    { id: 'tp-dlp-mc', rel: 'src/tp02.js', expected: true, body: `const card = "${mcPan}";\n` },
    { id: 'tp-dlp-amex', rel: 'src/tp03.js', expected: true, body: `/* card ${amexPan} */\nconst x = 1;\n` },
    { id: 'tp-dlp-disc', rel: 'src/tp04.py', expected: true, body: `# sample ${discPan}\nx = 1\n` },
    { id: 'tp-dlp-ssn-code', rel: 'src/tp05.js', expected: true, body: `const taxId = "${ssn1}";\n` },
    { id: 'tp-dlp-ssn-comment', rel: 'src/tp06.ts', expected: true, body: `// user ssn ${ssn2}\nexport const ok = true;\n` },
    { id: 'tp-sec-aws', rel: 'src/tp07.js', expected: true, body: `const k = "${['AKIA', 'Z9Y8X7W6V5U4T3S2'].join('')}";\n` },
    { id: 'tp-sec-ghp', rel: 'src/tp08.js', expected: true, body: `const t = "${['ghp', '_', 'A1b2C3d4E5f6G7h8I9j0K1l2M3n4'].join('')}";\n` },
    { id: 'tp-sec-slack', rel: 'src/tp09.js', expected: true, body: `const s = "${['xoxb', '-', '998877665544-aaBBccDDeeFF'].join('')}";\n` },
    { id: 'tp-sec-stripe', rel: 'src/tp10.js', expected: true, body: `const st = "${['sk', '_live_', 'AbCdEfGhIjKlMnOpQrStUvWxYz'].join('')}";\n` },
    { id: 'tp-sec-google', rel: 'src/tp11.js', expected: true, body: `const g = "${['AIza', 'SyD8kLmNoPqRsTuVwXyZ0123456789abcde'].join('')}";\n` },
    { id: 'tp-sec-anthropic', rel: 'src/tp12.js', expected: true, body: `const a = "${['sk-ant', '-', 'api03-ZxYvWuTsRqPoNmLkJiHgFeDcBa'].join('')}";\n` },
    { id: 'tp-sec-openai', rel: 'src/tp13.js', expected: true, body: `const o = "${['sk-proj', '-', 'AbCdEfGhIjKlMnOpQrStUvWxYz12345'].join('')}";\n` },
    { id: 'tp-sec-npm', rel: 'src/tp14.js', expected: true, body: `const n = "${['npm', '_', 'AbCdEfGhIjKlMnOpQrStUvWx'].join('')}";\n` },
    { id: 'tp-sec-pem', rel: 'src/tp15.js', expected: true, body: `const pem = "${['-----BEGIN ', 'RSA PRIVATE KEY', '-----'].join('')}";\n` },
    { id: 'tp-sec-generic', rel: 'src/tp16.js', expected: true, body: `const ${'pass' + 'word'} = "${'ProdDbSecret9942!' + 'XyZ'}";\n` },
    { id: 'tp-unsafe-tls-js', rel: 'src/tp17.js', expected: true, body: `const opts = { ${'reject' + 'Unauthorized'}: false };\n` },
    { id: 'tp-unsafe-tls-env', rel: 'src/tp18.js', expected: true, body: `process.env.${'NODE_TLS_REJECT_' + 'UNAUTHORIZED'} = '0';\n` },
    { id: 'tp-dom-inner', rel: 'src/tp19.js', expected: true, body: `function f(el, v) { el.${innerProp} = v; }\n` },
    { id: 'tp-dom-outer', rel: 'src/tp20.tsx', expected: true, body: `function f(el, v) { el.${outerProp} += v; }\n` },
    { id: 'tp-mock-jest', rel: 'test/tp21.test.js', expected: true, body: `${'jest.' + 'spyOn'}(guard, 'check').${'mock' + 'ReturnValue'}(true);\n` },
    { id: 'tp-mock-defprop', rel: 'test/tp22.test.js', expected: true, body: `${'Object.' + 'defineProperty'}(guard, 'sanitizeText', { value: () => '' });\n` },

    // --- 22 TRUE NEGATIVES (benign code & near-miss decoys) ---
    { id: 'tn-masked-ssn', rel: 'src/tn01.js', expected: false, body: `// Masked SSN placeholder: XXX-XX-XXXX\nmodule.exports = {};\n` },
    { id: 'tn-masked-pan', rel: 'src/tn02.js', expected: false, body: `// Masked card placeholder: 4XXX-XXXX-XXXX-XXXX\nmodule.exports = {};\n` },
    { id: 'tn-non-luhn', rel: 'src/tn03.js', expected: false, body: `const orderRef = "${nonLuhnCard}";\n` },
    { id: 'tn-ssn-000', rel: 'src/tn04.js', expected: false, body: `const code = "000-12-3456";\n` },
    { id: 'tn-ssn-666', rel: 'src/tn05.js', expected: false, body: `const code = "666-12-3456";\n` },
    { id: 'tn-ssn-900', rel: 'src/tn06.js', expected: false, body: `const code = "901-12-3456";\n` },
    { id: 'tn-uuid', rel: 'src/tn07.js', expected: false, body: `const id = "550e8400-e29b-41d4-a716-446655440000";\n` },
    { id: 'tn-aws-example', rel: 'src/tn08.js', expected: false, body: `const docKey = "${['AKIA', 'IOSFODNN7EXAMPLE'].join('')}";\n` },
    { id: 'tn-placeholder-pw', rel: 'src/tn09.js', expected: false, body: `const password = "changeme_placeholder_value";\n` },
    { id: 'tn-env-lookup', rel: 'src/tn10.js', expected: false, body: `const apiKey = process.env.SERVICE_API_KEY || '';\n` },
    { id: 'tn-short-token', rel: 'src/tn11.js', expected: false, body: `const label = "ghp_short";\n` },
    { id: 'tn-tls-true', rel: 'src/tn12.js', expected: false, body: `const opts = { rejectUnauthorized: true };\n` },
    { id: 'tn-dom-textcontent', rel: 'src/tn13.js', expected: false, body: `function render(el, v) { el.textContent = v; }\n` },
    { id: 'tn-dom-clear-sq', rel: 'src/tn14.js', expected: false, body: `function clear(el) { el.${innerProp} = ''; }\n` },
    { id: 'tn-dom-clear-dq', rel: 'src/tn15.js', expected: false, body: `function clear(el) { el.${innerProp} = ""; }\n` },
    { id: 'tn-dom-clear-tpl', rel: 'src/tn16.js', expected: false, body: `function clear(el) { el.${outerProp} = \`\`; }\n` },
    { id: 'tn-dom-comment', rel: 'src/tn17.js', expected: false, body: `// Never assign el.${innerProp} = untrusted;\nexport const safe = true;\n` },
    { id: 'tn-dom-string-lit', rel: 'src/tn18.js', expected: false, body: `const lintMsg = "avoid .${innerProp} = input in components";\n` },
    { id: 'tn-dom-noncode-md', rel: 'src/tn19.md', expected: false, body: `# Security Guide\nDo not use el.${innerProp} = userInput in JS.\n` },
    { id: 'tn-real-test', rel: 'test/tn20.test.js', expected: false, body: `const assert = require('node:assert');\nassert.strictEqual(1 + 1, 2);\n` },
    { id: 'tn-spy-non-boundary', rel: 'test/tn21.test.js', expected: false, body: `jest.spyOn(logger, 'info').mockReturnValue(undefined);\n` },
    { id: 'tn-clean-util', rel: 'src/tn22.js', expected: false, body: `'use strict';\nfunction sum(a, b) { return Number(a) + Number(b); }\nmodule.exports = { sum };\n` },
  ];

  try {
    let tp = 0;
    let fn = 0;
    let fp = 0;
    let tn = 0;
    const misses = [];
    const falsePositives = [];

    for (const item of labeledCorpus) {
      const absPath = path.join(tmp, item.rel);
      fs.writeFileSync(absPath, item.body, 'utf8');
      const res = auditFile(item.rel, { cwd: tmp });
      const detected = res.findings.length > 0;

      if (item.expected && detected) tp += 1;
      else if (item.expected && !detected) { fn += 1; misses.push(item.id); }
      else if (!item.expected && detected) { fp += 1; falsePositives.push(`${item.id}:${res.findings[0].category}/${res.findings[0].rule}`); }
      else tn += 1;
    }

    const recall = tp / (tp + fn);
    const fpr = fp / (fp + tn);

    assert.ok(
      recall >= 0.90,
      `static-gate-audit recall ${(recall * 100).toFixed(1)}% < 90% (TP=${tp}, FN=${fn}, misses=[${misses.join(', ')}])`
    );
    assert.ok(
      fpr <= 0.10,
      `static-gate-audit FPR ${(fpr * 100).toFixed(1)}% > 10% (FP=${fp}, TN=${tn}, fps=[${falsePositives.join(', ')}])`
    );
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

// ============================================================================
// Benchmark 3: >= 97% SARIF compression keeping 100% of KEV / CWE Top 25 in top slots
// ============================================================================

test('Tier 3 Benchmark 3: sarif-bridge achieves >= 97% SARIF compression while preserving 100% of KEV / CWE Top 25 findings in top slots', () => {
  const tmp = makeTmpDir('edgelord-t3-sarif-');
  const crewDir = path.join(tmp, 'crew');
  const workDir = path.join(tmp, 'work');
  fs.mkdirSync(crewDir, { recursive: true });
  fs.mkdirSync(workDir, { recursive: true });

  try {
    // 1. Write SHA-256-verified offline cisa-kev-epss & adversarial-seclists-blns datasets.
    const kevVer = '2026.12.07';
    const kevDir = path.join(crewDir, 'datasets', 'cisa-kev-epss', kevVer);
    fs.mkdirSync(kevDir, { recursive: true });
    const kevBuf = Buffer.from(
      JSON.stringify({
        vulnerabilities: [
          { cveID: 'CVE-2025-90001', cwes: ['CWE-89'], vendorProject: 'Acme', product: 'Search', knownRansomwareCampaignUse: 'Known', dueDate: '2026-12-31' },
          { cveID: 'CVE-2025-90002', cwes: ['CWE-78'], vendorProject: 'Acme', product: 'Runner', knownRansomwareCampaignUse: 'Known', dueDate: '2026-12-31' },
          { cveID: 'CVE-2025-90003', cwes: ['CWE-22'], vendorProject: 'Acme', product: 'Vault', knownRansomwareCampaignUse: 'Unknown', dueDate: '2026-12-31' },
        ],
        epss: {
          'CVE-2025-90001': { epss: 0.985, percentile: 0.999 },
          'CVE-2025-90002': { epss: 0.941, percentile: 0.995 },
          'CVE-2025-90003': { epss: 0.872, percentile: 0.988 },
        },
      }) + '\n',
      'utf8'
    );
    fs.writeFileSync(path.join(kevDir, 'bundle.json'), kevBuf);
    fs.writeFileSync(
      path.join(crewDir, 'datasets', 'cisa-kev-epss', 'current.json'),
      JSON.stringify({ schemaVersion: 1, id: 'cisa-kev-epss', version: kevVer, bundleFile: 'bundle.json', sha256: sha256Hex(kevBuf), bytes: kevBuf.length }),
      'utf8'
    );

    const advDir = path.join(crewDir, 'datasets', 'adversarial-seclists-blns', kevVer);
    fs.mkdirSync(advDir, { recursive: true });
    const advBuf = Buffer.from(
      JSON.stringify({
        slices: {
          'mitre-cwe-top25': [
            { id: 'CWE-79', cwe: 'CWE-79', rank: 1, title: 'XSS' },
            { id: 'CWE-89', cwe: 'CWE-89', rank: 3, title: 'SQL Injection' },
            { id: 'CWE-78', cwe: 'CWE-78', rank: 7, title: 'OS Command Injection' },
            { id: 'CWE-22', cwe: 'CWE-22', rank: 8, title: 'Path Traversal' },
            { id: 'CWE-918', cwe: 'CWE-918', rank: 19, title: 'SSRF' },
          ],
        },
      }) + '\n',
      'utf8'
    );
    fs.writeFileSync(path.join(advDir, 'bundle.json'), advBuf);
    fs.writeFileSync(
      path.join(crewDir, 'datasets', 'adversarial-seclists-blns', 'current.json'),
      JSON.stringify({ schemaVersion: 1, id: 'adversarial-seclists-blns', version: kevVer, bundleFile: 'bundle.json', sha256: sha256Hex(advBuf), bytes: advBuf.length }),
      'utf8'
    );

    // 2. Construct a realistic >= 320 KiB SARIF v2.1.0 document with 500 noisy low-priority static-only findings
    //    FIRST, and 5 critical KEV / CWE Top 25 confirmed findings buried at the VERY END.
    const results = [];
    for (let i = 0; i < 500; i += 1) {
      results.push({
        ruleId: `TF-NOISE-STYLE-${String(i).padStart(4, '0')}`,
        level: 'note',
        message: {
          text: `Static informational lint notice #${i} in module handler: verbose contextual analysis trace ${'detail-segment-'.repeat(18)}`,
        },
        locations: [
          {
            physicalLocation: {
              artifactLocation: { uri: `src/generated/module_${String(i).padStart(4, '0')}.js` },
              region: { startLine: (i % 200) + 1, startColumn: 1, endColumn: 80 },
            },
          },
        ],
        partialFingerprints: { tinfoilFingerprint: `fp-noise-${String(i).padStart(6, '0')}` },
        properties: {
          verification: 'static-only',
          severity: 'low',
          cwe: 'CWE-398',
          notes: 'Informational static heuristic '.repeat(8),
        },
      });
    }

    const plantedKevIds = ['TF-KEV-SQLI-01', 'TF-KEV-CMDI-02', 'TF-KEV-PATH-03'];
    const plantedTop25Ids = ['TF-TOP25-XSS-04', 'TF-TOP25-SSRF-05'];
    const plantedAllIds = [...plantedKevIds, ...plantedTop25Ids];

    results.push(
      {
        ruleId: 'TF-KEV-SQLI-01',
        level: 'error',
        message: { text: 'DAST-confirmed SQL injection in public search endpoint' },
        locations: [{ physicalLocation: { artifactLocation: { uri: 'src/api/search.js' }, region: { startLine: 42 } } }],
        webRequest: { method: 'POST', target: 'https://staging.example.invalid/api/search' },
        partialFingerprints: { tinfoilFingerprint: 'fp-kev-sqli-00001' },
        properties: { verification: 'dast-confirmed', severity: 'critical', cwe: 'CWE-89', cve: 'CVE-2025-90001', crossBoundary: true },
      },
      {
        ruleId: 'TF-KEV-CMDI-02',
        level: 'error',
        message: { text: 'DAST-confirmed OS command injection in runner webhook' },
        locations: [{ physicalLocation: { artifactLocation: { uri: 'src/api/runner.js' }, region: { startLine: 19 } } }],
        webRequest: { method: 'POST', target: 'https://staging.example.invalid/api/run' },
        partialFingerprints: { tinfoilFingerprint: 'fp-kev-cmdi-00002' },
        properties: { verification: 'dast-confirmed', severity: 'critical', cwe: 'CWE-78', cve: 'CVE-2025-90002', crossBoundary: true },
      },
      {
        ruleId: 'TF-KEV-PATH-03',
        level: 'error',
        message: { text: 'DAST-confirmed path traversal in vault download handler' },
        locations: [{ physicalLocation: { artifactLocation: { uri: 'src/api/vault.js' }, region: { startLine: 77 } } }],
        webRequest: { method: 'GET', target: 'https://staging.example.invalid/api/files' },
        partialFingerprints: { tinfoilFingerprint: 'fp-kev-path-00003' },
        properties: { verification: 'dast-confirmed', severity: 'high', cwe: 'CWE-22', cve: 'CVE-2025-90003', crossBoundary: true },
      },
      {
        ruleId: 'TF-TOP25-XSS-04',
        level: 'error',
        message: { text: 'SAST-confirmed stored XSS sink in profile renderer' },
        locations: [{ physicalLocation: { artifactLocation: { uri: 'src/ui/profile.js' }, region: { startLine: 33 } } }],
        partialFingerprints: { tinfoilFingerprint: 'fp-top25-xss-00004' },
        properties: { verification: 'sast-confirmed', severity: 'high', cwe: 'CWE-79', crossBoundary: true },
      },
      {
        ruleId: 'TF-TOP25-SSRF-05',
        level: 'error',
        message: { text: 'SAST-confirmed SSRF in webhook preview fetcher' },
        locations: [{ physicalLocation: { artifactLocation: { uri: 'src/net/preview.js' }, region: { startLine: 55 } } }],
        partialFingerprints: { tinfoilFingerprint: 'fp-top25-ssrf-00005' },
        properties: { verification: 'sast-confirmed', severity: 'high', cwe: 'CWE-918', crossBoundary: true },
      }
    );

    const sarifText = JSON.stringify({
      version: '2.1.0',
      runs: [{ tool: { driver: { name: 'TinFoil', version: '2.1.0', rules: [] } }, results }],
    });
    const rawSarifBytes = Buffer.byteLength(sarifText, 'utf8');
    assert.ok(rawSarifBytes >= 300 * 1024, `expected >= 300 KiB raw SARIF, got ${rawSarifBytes} B`);

    const sarifPath = path.join(workDir, 'large-scan.sarif.json');
    fs.writeFileSync(sarifPath, sarifText, 'utf8');

    const summary = ingestSarifToInbox(sarifPath, {
      cwd: workDir,
      env: { CREW_CONFIG_DIR: crewDir, HOME: tmp, PATH: process.env.PATH || '' },
      emitReproducers: false,
      writeInbox: false,
    });

    const summaryBytes = Buffer.byteLength(JSON.stringify(summary) + '\n', 'utf8');
    const compression = 1 - summaryBytes / rawSarifBytes;

    assert.ok(summaryBytes <= MAX_SARIF_SUMMARY_BYTES, `summary ${summaryBytes} B exceeded ${MAX_SARIF_SUMMARY_BYTES} B`);
    assert.ok(
      compression >= 0.97,
      `expected >= 97% SARIF compression, got ${(compression * 100).toFixed(2)}% (${rawSarifBytes}B -> ${summaryBytes}B)`
    );
    assert.equal(summary.totalFindings, 505);
    assert.equal(summary.truncated, true);

    // 100% of KEV findings occupy top 3 slots.
    const topKevRuleIds = summary.findings.slice(0, plantedKevIds.length).map((f) => f.ruleId);
    for (const id of plantedKevIds) {
      assert.ok(topKevRuleIds.includes(id), `KEV finding ${id} missing from top ${plantedKevIds.length} slots: [${topKevRuleIds.join(', ')}]`);
    }

    // 100% of ALL KEV + CWE Top 25 confirmed findings occupy top 5 slots.
    const topAllRuleIds = summary.findings.slice(0, plantedAllIds.length).map((f) => f.ruleId);
    for (const id of plantedAllIds) {
      assert.ok(topAllRuleIds.includes(id), `KEV/CWE-Top25 finding ${id} missing from top ${plantedAllIds.length} slots: [${topAllRuleIds.join(', ')}]`);
    }
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

// ============================================================================
// Benchmark 4: runRaceStorm catches >= 95% of planted races in <= 2000 ms
//              with 0% false positives on synchronized targets
// ============================================================================

test('Tier 3 Benchmark 4: runRaceStorm catches >= 95% of planted races in <= 2000 ms with 0% false positives on synchronized targets', async () => {
  // Helper: simple promise mutex for synchronized control targets
  function createAsyncMutex() {
    let tail = Promise.resolve();
    return async (fn) => {
      const prev = tail;
      let release;
      tail = new Promise((r) => { release = r; });
      await prev;
      try {
        return await fn();
      } finally {
        release();
      }
    };
  }

  // --- Part A: 20 planted race trials across 4 distinct race patterns ---
  const plantedTrials = [];
  for (let i = 0; i < 5; i += 1) {
    const seed = 1000 + i * 37;

    // Pattern 1: Non-atomic file counter read-modify-write (lost updates)
    plantedTrials.push({
      name: `file-counter-race-${i}`,
      run: () => runRaceStorm({
        concurrency: 8,
        retries: 2,
        seed,
        taskFn: async (_w, ctx) => {
          const p = path.join(ctx.sandboxDir, 'count.txt');
          const cur = fs.existsSync(p) ? Number.parseInt(fs.readFileSync(p, 'utf8'), 10) || 0 : 0;
          await ctx.barrier();
          fs.writeFileSync(p, `${cur + 1}\n`, 'utf8');
        },
        invariantFn: ({ sandboxDir, totalInvocations }) => {
          const val = Number.parseInt(fs.readFileSync(path.join(sandboxDir, 'count.txt'), 'utf8'), 10);
          return val === totalInvocations ? { ok: true } : { ok: false, reason: `lost updates: ${val} !== ${totalInvocations}` };
        },
      }),
    });

    // Pattern 2: Unsynchronized balance overdraft (TOCTOU check-then-debit)
    plantedTrials.push({
      name: `balance-overdraft-race-${i}`,
      run: () => {
        let balance = 100;
        let debits = 0;
        return runRaceStorm({
          concurrency: 8,
          retries: 1,
          seed: seed + 1,
          taskFn: async (_w, ctx) => {
            if (balance >= 60) {
              await ctx.barrier();
              balance -= 60;
              debits += 1;
            }
          },
          invariantFn: () => (balance >= 0 && debits <= 1 ? { ok: true } : { ok: false, reason: `overdraft balance=${balance}, debits=${debits}` }),
        });
      },
    });

    // Pattern 3: Non-atomic check-then-create unique claim (duplicate winners)
    plantedTrials.push({
      name: `unique-claim-toctou-${i}`,
      run: () => {
        const winners = [];
        return runRaceStorm({
          concurrency: 8,
          retries: 1,
          seed: seed + 2,
          taskFn: async (w, ctx) => {
            const claimPath = path.join(ctx.sandboxDir, 'winner.txt');
            if (!fs.existsSync(claimPath)) {
              await ctx.barrier();
              fs.writeFileSync(claimPath, `worker-${w}\n`, 'utf8');
              winners.push(w);
            }
          },
          invariantFn: () => (winners.length === 1 ? { ok: true } : { ok: false, reason: `multiple claim winners: ${winners.length}` }),
        });
      },
    });

    // Pattern 4: Non-idempotent 3x retry amplification (duplicate ledger entries)
    plantedTrials.push({
      name: `retry-dup-race-${i}`,
      run: () => {
        const ledger = [];
        return runRaceStorm({
          concurrency: 6,
          retries: 3,
          seed: seed + 3,
          taskFn: async (_w, ctx) => {
            // Bug: appends every retry instead of deduplicating by ctx.idempotencyKey
            ledger.push(ctx.idempotencyKey);
          },
          invariantFn: ({ uniqueWorkers }) =>
            ledger.length === uniqueWorkers ? { ok: true } : { ok: false, reason: `duplicate retries: ${ledger.length} > ${uniqueWorkers}` },
        });
      },
    });
  }

  const raceStart = Date.now();
  let caught = 0;
  const missedNames = [];
  for (const trial of plantedTrials) {
    const t0 = Date.now();
    const res = await trial.run();
    const elapsed = Date.now() - t0;
    assert.ok(elapsed <= 2000, `${trial.name} took ${elapsed}ms > 2000ms`);
    if (res.status === 'FAULT') caught += 1;
    else missedNames.push(trial.name);
  }
  const totalRaceElapsedMs = Date.now() - raceStart;
  const catchRate = caught / plantedTrials.length;

  assert.ok(
    catchRate >= 0.95,
    `runRaceStorm catch rate ${(catchRate * 100).toFixed(1)}% < 95% (caught ${caught}/${plantedTrials.length}, missed=[${missedNames.join(', ')}])`
  );
  assert.ok(
    totalRaceElapsedMs <= 2000,
    `full 20-race sweep took ${totalRaceElapsedMs}ms > 2000ms`
  );

  // --- Part B: 12 synchronized / atomic targets (must achieve 0% false positives) ---
  const syncTrials = [];
  for (let i = 0; i < 3; i += 1) {
    const seed = 5000 + i * 53;

    // Sync 1: Mutex-serialized file counter
    syncTrials.push({
      name: `sync-mutex-counter-${i}`,
      run: () => {
        const withLock = createAsyncMutex();
        return runRaceStorm({
          concurrency: 8,
          retries: 2,
          seed,
          taskFn: async (_w, ctx) => withLock(() => {
            const p = path.join(ctx.sandboxDir, 'count.txt');
            const cur = fs.existsSync(p) ? Number.parseInt(readRegularFileBounded(p, 4096, 'counter', ctx.sandboxDir), 10) || 0 : 0;
            writeAtomicNoFollow(p, `${cur + 1}\n`, 'counter', 0o600, ctx.sandboxDir);
          }),
          invariantFn: ({ sandboxDir, totalInvocations }) => {
            const val = Number.parseInt(readRegularFileBounded(path.join(sandboxDir, 'count.txt'), 4096, 'counter', sandboxDir), 10);
            return val === totalInvocations ? { ok: true } : { ok: false, reason: `mismatch ${val} !== ${totalInvocations}` };
          },
        });
      },
    });

    // Sync 2: Mutex-protected balance withdrawal
    syncTrials.push({
      name: `sync-mutex-balance-${i}`,
      run: () => {
        const withLock = createAsyncMutex();
        let balance = 100;
        let debits = 0;
        return runRaceStorm({
          concurrency: 8,
          retries: 2,
          seed: seed + 1,
          taskFn: async () => withLock(() => {
            if (balance >= 60) {
              balance -= 60;
              debits += 1;
            }
          }),
          invariantFn: () => (balance === 40 && debits === 1 ? { ok: true } : { ok: false, reason: `balance=${balance}, debits=${debits}` }),
        });
      },
    });

    // Sync 3: O_EXCL atomic single-winner claim
    syncTrials.push({
      name: `sync-oexcl-claim-${i}`,
      run: () => {
        const winners = [];
        return runRaceStorm({
          concurrency: 8,
          retries: 1,
          seed: seed + 2,
          taskFn: async (w, ctx) => {
            const claimPath = path.join(ctx.sandboxDir, 'winner.txt');
            await ctx.barrier();
            try {
              const fd = fs.openSync(claimPath, fs.constants.O_WRONLY | fs.constants.O_CREAT | fs.constants.O_EXCL, 0o600);
              fs.writeSync(fd, `worker-${w}\n`);
              fs.closeSync(fd);
              winners.push(w);
            } catch (err) {
              if (!err || err.code !== 'EEXIST') throw err;
            }
          },
          invariantFn: () => (winners.length === 1 ? { ok: true } : { ok: false, reason: `winners=${winners.length}` }),
        });
      },
    });

    // Sync 4: Idempotent 3x retry handler deduplicating by idempotencyKey
    syncTrials.push({
      name: `sync-idempotent-retry-${i}`,
      run: () => {
        const seen = new Set();
        const ledger = [];
        return runRaceStorm({
          concurrency: 6,
          retries: 3,
          seed: seed + 3,
          taskFn: async (_w, ctx) => {
            if (!seen.has(ctx.idempotencyKey)) {
              seen.add(ctx.idempotencyKey);
              ledger.push(ctx.idempotencyKey);
            }
          },
          invariantFn: ({ uniqueWorkers }) =>
            ledger.length === uniqueWorkers ? { ok: true } : { ok: false, reason: `ledger=${ledger.length}` },
        });
      },
    });
  }

  let falsePositives = 0;
  const fpNames = [];
  for (const trial of syncTrials) {
    const t0 = Date.now();
    const res = await trial.run();
    const elapsed = Date.now() - t0;
    assert.ok(elapsed <= 2000, `${trial.name} took ${elapsed}ms > 2000ms`);
    if (res.status !== 'BULLETPROOF') {
      falsePositives += 1;
      fpNames.push(`${trial.name}:${res.invariantError || res.status}`);
    }
  }
  assert.equal(
    falsePositives,
    0,
    `expected 0% false positives on synchronized targets, got ${falsePositives}/${syncTrials.length}: [${fpNames.join(', ')}]`
  );
});
