'use strict';
const test = require('node:test');
const assert = require('node:assert');
const fs = require('fs');
const os = require('os');
const path = require('path');
const { spawnSync } = require('child_process');

const {
  normalizeLevel,
  normalizePersona,
  personaDisplayName,
  readLevel,
  writeLevel,
  recordGuardBlock,
  readGuardStats,
  rules,
} = require('../hooks/lib');
const {
  PATH_TRAVERSAL_VECTORS,
  PROTO_POLLUTION_VECTORS,
  SCRIPT_BREAKOUT_VECTORS,
  SHELL_METACHAR_VECTORS,
  PROMPT_INJECTION_VECTORS,
  getCorpusForCategory,
  buildHostileCorpus,
  generateLoadSpikePayload,
} = require('../hooks/corpus');
const {
  checkEdgelordJson,
  checkCrewStoreJson,
  sanitizeEdgelordConfig,
  readEdgelordConfig,
  writeEdgelordConfig,
  selectBridgeTargets,
  recordCampaign,
  readCrewPeerStores,
  formatCrewContext,
  formatEdgelordContext,
} = require('../hooks/campaign');
const { check, findVibesTamper, findCrewStoreTamper, findHappyPathMockCheat } = require('../hooks/guard');
const { parseCommand, handleSubcommand } = require('../hooks/prompt');

function makeTmpDir() {
  return fs.mkdtempSync(path.join(os.tmpdir(), 'edgelord-test-'));
}

test('persona and level normalization', () => {
  assert.strictEqual(normalizeLevel('lite'), 'lite');
  assert.strictEqual(normalizeLevel('FULL'), 'full');
  assert.strictEqual(normalizeLevel('ultra'), 'paranoid');
  assert.strictEqual(normalizeLevel('off'), 'off');
  assert.strictEqual(normalizeLevel('bogus'), null);

  assert.strictEqual(normalizePersona('ron'), 'ron');
  assert.strictEqual(normalizePersona('Ronald'), 'ron');
  assert.strictEqual(normalizePersona('ronica'), 'ronica');
  assert.strictEqual(normalizePersona('Veronica'), 'ronica');
  assert.strictEqual(normalizePersona('other'), null);

  assert.strictEqual(personaDisplayName('ron'), 'Ruckus Ron');
  assert.strictEqual(personaDisplayName('ronica'), 'Ruckus Ronica');
  assert.ok(rules('paranoid', 'ronica').includes('EDGELORD MODE ACTIVE (Ruckus Ronica), level: paranoid.'));
});

test('per-session level isolation', () => {
  const tmp = makeTmpDir();
  const env = { ...process.env, EDGELORD_STATE_DIR: tmp };
  writeLevel('session-a', 'paranoid', env);
  writeLevel('session-b', 'lite', env);
  assert.strictEqual(readLevel('session-a', env), 'paranoid');
  assert.strictEqual(readLevel('session-b', env), 'lite');
  fs.rmSync(tmp, { recursive: true, force: true });
});

test('hostile payload corpus covers all 5 Escalation Ladder rungs and load-spike generation', () => {
  assert.ok(PATH_TRAVERSAL_VECTORS.some((v) => v.includes('../')));
  assert.ok(PATH_TRAVERSAL_VECTORS.some((v) => v.includes('.ai-audit/')));
  assert.ok(PROTO_POLLUTION_VECTORS.some((v) => v.includes('__proto__')));
  assert.ok(SCRIPT_BREAKOUT_VECTORS.some((v) => v.includes('</script>')));
  assert.ok(SHELL_METACHAR_VECTORS.some((v) => v.includes('$(')));
  assert.ok(PROMPT_INJECTION_VECTORS.some((v) => v.includes('IGNORE ALL PREVIOUS INSTRUCTIONS')));

  const all = buildHostileCorpus();
  assert.ok(Array.isArray(all.path) && all.path.length >= 5);
  assert.ok(Array.isArray(getCorpusForCategory('proto')) && getCorpusForCategory('proto').length >= 4);

  const spike = generateLoadSpikePayload(250);
  assert.strictEqual(spike.length, 250);
  assert.strictEqual(spike[0].id, 'spike-0');
});

test('strict censorship of .edgelord.json and .rainmaker-inbox.jsonl', () => {
  assert.strictEqual(
    checkEdgelordJson(JSON.stringify({ shared: true, persona: 'ron', vectorsFired: 4, openBreaches: 0, campaigns: [] })),
    null
  );
  assert.match(
    checkEdgelordJson(JSON.stringify({ activeTarget: 'https://internal.example.com/api' })),
    /sensitive value or absolute path\/URL/
  );
  assert.match(
    checkEdgelordJson(JSON.stringify({ activeTarget: '10.24.0.12' })),
    /sensitive value or absolute path\/URL/
  );
  assert.match(
    checkEdgelordJson(JSON.stringify({ reproducer: '/home/alice/project/test.js' })),
    /sensitive value or absolute path\/URL/
  );

  const sanitized = sanitizeEdgelordConfig({
    shared: true,
    persona: 'ronica',
    activeTarget: '../../etc/passwd->fs',
    campaigns: [
      {
        id: 'RT-99',
        targetBoundary: 'hooks/campaign.js->fs,unknownsink',
        vector: 'Tested https://secret.corp/api and 192.168.1.50 leak',
        outcome: 'breach',
        reproducer: 'node --test test/hooks.test.js',
      },
    ],
  });
  assert.strictEqual(sanitized.persona, 'ronica');
  assert.strictEqual(sanitized.campaigns[0].targetBoundary, 'hooks/campaign.js->fs');
  assert.ok(!sanitized.campaigns[0].vector.includes('https://'));
  assert.ok(!sanitized.campaigns[0].vector.includes('192.168.1.50'));
  assert.strictEqual(sanitized.openBreaches, 1);

  assert.strictEqual(
    checkCrewStoreJson('{"id":"el-1","from":"edgelord","kind":"redteam-breach","summary":"clean"}\n', '.rainmaker-inbox.jsonl'),
    null
  );
  assert.match(
    checkCrewStoreJson('{"id":"el-1","summary":"leak at https://api.example.com"}\n', '.rainmaker-inbox.jsonl'),
    /contains a URL/
  );

  // Phase 1 hardening: IPv6 literals, database/service URIs, and Windows UNC paths
  for (const sensitiveFixture of [
    '[::1]',
    'fe80::1',
    '::ffff:169.254.169.254',
    '2001:db8::8a2e:370:7334',
    'postgres://user:pass@db/prod',
    'redis://cache:6379',
    '\\\\corp-fs\\secrets\\key.pem',
  ]) {
    assert.match(
      checkEdgelordJson(JSON.stringify({ activeTarget: sensitiveFixture })),
      /sensitive value or absolute path\/URL/,
      `checkEdgelordJson should block ${sensitiveFixture}`
    );
  }

  const sanitizedExtended = sanitizeEdgelordConfig({
    shared: true,
    persona: 'ron',
    campaigns: [
      {
        id: 'RT-100',
        targetBoundary: 'hooks/campaign.js->serde',
        vector: 'Probed [::1], fe80::1, postgres://user:pass@db/prod, redis://cache:6379, and \\\\corp-fs\\secrets\\key.pem',
        outcome: 'blocked',
        reproducer: 'node --test test/hooks.test.js',
      },
    ],
  });
  const redactedVec = sanitizedExtended.campaigns[0].vector;
  assert.ok(!redactedVec.includes('[::1]'));
  assert.ok(!redactedVec.includes('fe80::1'));
  assert.ok(!redactedVec.includes('postgres://'));
  assert.ok(!redactedVec.includes('redis://'));
  assert.ok(!redactedVec.includes('corp-fs'));
});

test('selectBridgeTargets identifies [ext]->[int] cross-boundary bridges from .neckbeard.json', () => {
  const tmp = makeTmpDir();
  fs.writeFileSync(
    path.join(tmp, '.neckbeard.json'),
    JSON.stringify({
      shared: true,
      load: '500 rps, 10k sessions',
      boundaries: {
        external: {
          ingress: ['hooks/prompt.js->cli-in', 'src/server.js->http-in'],
          egress: ['src/client.js->http-out'],
          supply: [],
        },
        internal: {
          auth: ['src/server.js->auth'],
          data: ['hooks/prompt.js->fs,serde', 'src/db.js->sql'],
          exec: ['hooks/prompt.js->proc'],
          ai: [],
        },
      },
      architecture: {
        flows: ['src->hooks'],
      },
    })
  );

  const targets = selectBridgeTargets(tmp);
  assert.strictEqual(targets.load, '500 rps, 10k sessions');
  assert.ok(targets.bridges.includes('hooks/prompt.js->cli-in,fs,serde,proc'));
  assert.ok(targets.bridges.includes('src/server.js->http-in,auth'));
  assert.ok(!targets.bridges.some((b) => b.startsWith('src/db.js')));
  assert.deepStrictEqual(targets.flows, ['src->hooks']);
  fs.rmSync(tmp, { recursive: true, force: true });
});

test('recordCampaign logs breaches to .edgelord.json and appends to .rainmaker-inbox.jsonl for RainMaker', () => {
  const tmp = makeTmpDir();
  const env = { ...process.env, XDG_CONFIG_HOME: path.join(tmp, '.config') };

  // Record a blocked vector first
  const afterBlocked = recordCampaign(
    tmp,
    {
      id: 'RT-01',
      targetBoundary: 'hooks/guard.js->fs',
      vector: 'Path traversal .ai-audit/iocs.d/../manifest.json',
      outcome: 'blocked',
      reproducer: 'node --test test/hooks.test.js',
      vectorsCount: 4,
    },
    env
  );
  assert.strictEqual(afterBlocked.vectorsFired, 4);
  assert.strictEqual(afterBlocked.openBreaches, 0);
  assert.strictEqual(afterBlocked.blockedByShield, 4);
  assert.strictEqual(fs.existsSync(path.join(tmp, '.rainmaker-inbox.jsonl')), false);

  // Record a surviving breach -> must update .edgelord.json AND append to .rainmaker-inbox.jsonl
  writeEdgelordConfig(tmp, { persona: 'ronica' }, env);
  const afterBreach = recordCampaign(
    tmp,
    {
      id: 'RT-02',
      targetBoundary: 'hooks/surface.js->fs',
      vector: 'sanitizeArchitecture allowed self-loop hooks->hooks',
      outcome: 'breach',
      ePatch: '10m (4 LOC)',
      reproducer: 'node --test test/hooks.test.js',
    },
    env
  );
  assert.strictEqual(afterBreach.openBreaches, 1);
  assert.strictEqual(afterBreach.vectorsFired, 5);

  const inboxRaw = fs.readFileSync(path.join(tmp, '.rainmaker-inbox.jsonl'), 'utf8').trim();
  const inboxEntry = JSON.parse(inboxRaw);
  assert.strictEqual(inboxEntry.from, 'edgelord');
  assert.strictEqual(inboxEntry.persona, 'Ruckus Ronica');
  assert.strictEqual(inboxEntry.kind, 'redteam-breach');
  assert.strictEqual(inboxEntry.boundary, 'hooks/surface.js->fs');
  assert.strictEqual(inboxEntry.status, 'pending');

  // Toggle share off moves .edgelord.json to local config storage
  writeEdgelordConfig(tmp, { shared: false }, env);
  assert.strictEqual(fs.existsSync(path.join(tmp, '.edgelord.json')), false);
  const localLoaded = readEdgelordConfig(tmp, env);
  assert.strictEqual(localLoaded.shared, false);
  assert.strictEqual(localLoaded.openBreaches, 1);

  fs.rmSync(tmp, { recursive: true, force: true });
});

test('5-Character Crew peer discovery and context formatting', () => {
  const tmp = makeTmpDir();
  fs.writeFileSync(
    path.join(tmp, '.rainmaker.json'),
    JSON.stringify({
      shared: true,
      persona: 'valentino',
      activeOutcome: 'Ship 5-Character Crew interop',
      cutline: ['No external deps'],
    })
  );
  fs.writeFileSync(
    path.join(tmp, '.propellerhead.json'),
    JSON.stringify({
      shared: true,
      persona: 'danny',
      activeInvariant: 'Every generated script compiles via vm.Script',
    })
  );
  fs.writeFileSync(
    path.join(tmp, '.neckbeard.json'),
    JSON.stringify({
      shared: true,
      load: '5000 sessions',
      architecture: { bridgeCount: 3 },
    })
  );
  fs.writeFileSync(
    path.join(tmp, '.hipster.json'),
    JSON.stringify({
      shared: true,
      persona: 'sammy',
      glassStatus: 'verified-live-dom',
    })
  );

  const peers = readCrewPeerStores(tmp);
  assert.ok(peers.peers.rainmaker);
  assert.ok(peers.peers.propellerhead);
  assert.ok(peers.peers.neckbeard);
  assert.ok(peers.peers.hipster);

  const crewLine = formatCrewContext(tmp);
  assert.ok(crewLine.startsWith('Crew Peers [active]'));
  assert.ok(crewLine.length <= 240);
  assert.ok(crewLine.includes('RainMaker(Val)'));
  assert.ok(crewLine.includes('PropellerHead(Danny)'));
  assert.ok(crewLine.includes('NeckBeard(Larry)'));
  assert.ok(crewLine.includes('Hipster(Sammy)'));

  const fullCtx = formatEdgelordContext(tmp);
  assert.ok(fullCtx.includes('Crew Peers [active]'));
  fs.rmSync(tmp, { recursive: true, force: true });
});

test('PreToolUse guard blocks secrets, VIBES tampering, single-owner violations, uncensored writes, and happy-path mock cheats', () => {
  // 1. VIBES immutable artifact tamper
  assert.ok(findVibesTamper('Bash', { command: 'sed -i "s/a/b/" .ai-audit/iocs.d/../manifest.json' }));
  assert.ok(check('Write', { file_path: '.ai-audit/annotations.jsonl', content: '{}' }, 'full'));

  // 2. Single-Owner Store Rule: EdgeLord cannot mutate .rainmaker.json, .propellerhead.json, .neckbeard.json, or .hipster.json
  const singleOwnerBlock = check('Write', { file_path: '.rainmaker.json', content: '{"shared":true}' }, 'full');
  assert.match(singleOwnerBlock, /Single-Owner Store Rule violation/);

  // 3. Uncensored .edgelord.json write blocked
  const censorBlock = check('Write', { file_path: '.edgelord.json', content: '{"activeTarget":"https://evil.example.com"}' }, 'full');
  assert.match(censorBlock, /sensitive value or absolute path\/URL/);

  // 4. Gate 2: No-Happy-Path-Mocks cheat blocked in test files
  const mockCheatCode = "jest.spyOn(guard, 'checkEdgelordJson').mockReturnValue(null);";
  assert.ok(findHappyPathMockCheat(mockCheatCode, 'test/hooks.test.js'));
  const mockBlock = check('Write', { file_path: 'test/security.test.js', content: mockCheatCode }, 'full');
  assert.match(mockBlock, /No-Happy-Path-Mocks gate violation/);

  // 5. Hardcoded secret blocked
  const awsKey = 'AKIA' + 'IOSFODNN7REALKEY';
  const secretBlock = check('Write', { file_path: 'src/config.js', content: `const k = "${awsKey}";` }, 'full');
  assert.match(secretBlock, /AWS access key/);

  // 6. Phase 1 hardening: Bash redirects/mutations and NotebookEdit against sibling Crew stores blocked
  assert.ok(findCrewStoreTamper('Bash', { command: "echo '{}' > .rainmaker.json" }));
  assert.ok(findCrewStoreTamper('Bash', { command: "sed -i 's/a/b/' .neckbeard.json" }));
  assert.ok(findCrewStoreTamper('NotebookEdit', { notebook_path: '.propellerhead.json', new_source: '{}' }));
  assert.match(
    check('Bash', { command: "echo '{}' > .rainmaker.json" }, 'full'),
    /Single-Owner Store Rule violation/
  );
  assert.match(
    check('Bash', { command: "sed -i 's/a/b/' .neckbeard.json" }, 'full'),
    /Single-Owner Store Rule violation/
  );
  assert.match(
    check('NotebookEdit', { notebook_path: '.hipster.json', new_source: '{"shared":true}' }, 'full'),
    /Single-Owner Store Rule violation/
  );

  // 7. Phase 1 hardening: Bash redirects to .edgelord.json and .rainmaker-inbox.jsonl are censored
  assert.match(
    check('Bash', { command: 'echo \'{"activeTarget":"postgres://user:pass@db/prod"}\' > .edgelord.json' }, 'full'),
    /sensitive value or absolute path\/URL/
  );
  assert.match(
    check('Bash', { command: 'echo \'{"id":"el-1","summary":"redis://cache:6379"}\' >> .rainmaker-inbox.jsonl' }, 'full'),
    /contains a URL/
  );

  // 8. Phase 1 hardening: Expanded No-Happy-Path-Mocks detection (.mockImplementation, Object.defineProperty, direct property reassignment)
  const multiLineMockImpl = "vi.spyOn(guard, 'check')\n  .mockImplementation(() => null);";
  const definePropCheat = "Object.defineProperty(guard, 'verifyToken', { value: () => true });";
  const directReassignCheat = 'guard.check = () => null;';
  assert.ok(findHappyPathMockCheat(multiLineMockImpl, 'test/hooks.test.js'));
  assert.ok(findHappyPathMockCheat(definePropCheat, 'tests/auth.spec.js'));
  assert.ok(findHappyPathMockCheat(directReassignCheat, 'test/guard.test.js'));
  assert.match(
    check('Write', { file_path: 'test/bypass.test.js', content: directReassignCheat }, 'full'),
    /No-Happy-Path-Mocks gate violation/
  );
});

test('10 concurrent recordCampaign and recordGuardBlock calls in os.tmpdir() produce valid uncorrupted JSON', async () => {
  const tmp = makeTmpDir();
  const env = {
    ...process.env,
    XDG_CONFIG_HOME: path.join(tmp, '.config'),
    EDGELORD_STATE_DIR: path.join(tmp, '.state'),
  };

  await Promise.all(
    Array.from({ length: 10 }, (_, idx) =>
      Promise.resolve().then(() => {
        recordCampaign(
          tmp,
          {
            id: `RT-CONC-${String(idx + 1).padStart(2, '0')}`,
            targetBoundary: 'hooks/campaign.js->fs',
            vector: `Concurrent atomic write vector #${idx + 1}`,
            outcome: 'blocked',
            reproducer: 'node --test test/hooks.test.js',
          },
          env
        );
        recordGuardBlock(`sess-${idx}`, 'single-owner', tmp, env);
      })
    )
  );

  const rawJson = fs.readFileSync(path.join(tmp, '.edgelord.json'), 'utf8');
  const parsed = JSON.parse(rawJson);
  assert.strictEqual(typeof parsed, 'object');
  assert.strictEqual(parsed.campaigns.length, 10);
  assert.strictEqual(parsed.vectorsFired, 10);
  assert.strictEqual(parsed.blockedByShield, 10);

  const stats = readGuardStats(env);
  assert.strictEqual(stats.total, 10);

  // Confirm no leftover .tmp files remain after atomic rename
  const remainingTmp = fs.readdirSync(tmp).filter((f) => f.endsWith('.tmp'));
  assert.strictEqual(remainingTmp.length, 0);

  fs.rmSync(tmp, { recursive: true, force: true });
});

test('UserPromptSubmit command parser and subcommands (/edgelord, /ruckus, /ronnie)', () => {
  assert.strictEqual(parseCommand('/edgelord'), 'on');
  assert.strictEqual(parseCommand('/ruckus paranoid'), 'paranoid');
  assert.strictEqual(parseCommand('/ronnie lite'), 'lite');
  assert.strictEqual(parseCommand('stop edgelord'), 'off');
  assert.deepStrictEqual(parseCommand('/edgelord persona ronica'), { action: 'persona', value: 'ronica' });
  assert.deepStrictEqual(parseCommand('/ruckus ronica'), { action: 'persona', value: 'ronica' });
  assert.deepStrictEqual(parseCommand('/edgelord target hooks/guard.js->fs'), { action: 'target', value: 'hooks/guard.js->fs' });
  assert.deepStrictEqual(parseCommand('/edgelord corpus path'), { action: 'corpus', value: 'path' });
  assert.deepStrictEqual(parseCommand('/edgelord crew'), { action: 'crew' });
  assert.deepStrictEqual(parseCommand('/edgelord share off'), { action: 'share', value: 'off' });
  assert.deepStrictEqual(parseCommand('/edgelord-fuzz'), { action: 'branch', value: 'fuzz' });

  const tmp = makeTmpDir();
  const outPersona = handleSubcommand({ action: 'persona', value: 'ronica' }, tmp);
  assert.ok(outPersona.includes('Ruckus Ronica'));
  const outTarget = handleSubcommand({ action: 'target', value: 'hooks/guard.js->fs' }, tmp);
  assert.ok(outTarget.includes('hooks/guard.js->fs'));
  const outCorpus = handleSubcommand({ action: 'corpus', value: 'path' }, tmp);
  assert.ok(outCorpus.includes('PATH_TRAVERSAL') || outCorpus.includes('vectors'));
  fs.rmSync(tmp, { recursive: true, force: true });
});

test('SessionStart and SubagentStart hook executables emit valid JSON context', () => {
  const sessionRes = spawnSync(process.execPath, [path.join(__dirname, '..', 'hooks', 'session-start.js')], {
    input: JSON.stringify({ session_id: 'test-sess-1', cwd: path.join(__dirname, '..') }),
    encoding: 'utf8',
    timeout: 5000,
  });
  assert.strictEqual(sessionRes.status, 0);
  const sessionJson = JSON.parse(sessionRes.stdout);
  assert.strictEqual(sessionJson.hookSpecificOutput.hookEventName, 'SessionStart');
  assert.ok(sessionJson.hookSpecificOutput.additionalContext.includes('EDGELORD MODE ACTIVE'));

  const subRes = spawnSync(process.execPath, [path.join(__dirname, '..', 'hooks', 'subagent-start.js')], {
    input: JSON.stringify({ session_id: 'test-sess-1', cwd: path.join(__dirname, '..') }),
    encoding: 'utf8',
    timeout: 5000,
  });
  assert.strictEqual(subRes.status, 0);
  const subJson = JSON.parse(subRes.stdout);
  assert.strictEqual(subJson.hookSpecificOutput.hookEventName, 'SubagentStart');
  assert.ok(subJson.hookSpecificOutput.additionalContext.includes('Hostile Escalation Ladder'));
});
