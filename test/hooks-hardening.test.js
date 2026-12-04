'use strict';

const test = require('node:test');
const assert = require('node:assert');
const fs = require('fs');
const os = require('os');
const path = require('path');
const { spawnSync } = require('child_process');

const ROOT = path.resolve(__dirname, '..');
const HOOKS_DIR = path.join(ROOT, 'hooks');
const FAKE_AWS_KEY = 'AKIA' + '1234567890ABCDEF';

const { syncCursorHarness, findCursorBinary } = require('../scripts/cursor-sync');
const { migrateCodexConfig, migrationEdits } = require('../scripts/codex-config');
const { atomicWriteFile, rules } = require('../hooks/lib');
const { findExecutableOnPath, resolveWindowsPathExts } = require('../hooks/tooling');
const activation = require('../hooks/activation');
const { assertContainedPath, resolveMemoryPaths, addMemoryRecord } = require('../hooks/memory');
const { evaluateStopGate, readTranscriptTail } = require('../hooks/stop');
const { runCursorEvent, translateNativeOutput } = require('../hooks/cursor-adapter');

function makeTmpDir(prefix = 'edgelord-hardening-') {
  return fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), prefix)));
}

function makeStandaloneEnv(tmpHome, extra = {}) {
  const env = {
    ...process.env,
    HOME: tmpHome,
    USERPROFILE: tmpHome,
    XDG_CONFIG_HOME: path.join(tmpHome, '.config'),
    CREW_CONFIG_DIR: path.join(tmpHome, '.config', 'crew'),
    EDGELORD_STATE_DIR: path.join(tmpHome, 'state'),
  };
  delete env.CREW_ACTIVE_PERSONA;
  delete env.CREW_SOLO_PERSONA;
  delete env.CREW_ENABLED;
  delete env.CREW_EAGER_LOAD;
  delete env.EDGELORD_LEVEL;
  delete env.EDGELORD_AUTO_ACTIVATE;
  delete env.EDGELORD_GUARD;
  delete env.EDGELORD_SUBAGENTS;
  delete env.CREW_SESSION_STATE_DIR;
  delete env.CURSOR_CONFIG_DIR;
  delete env.CLAUDE_CONFIG_DIR;
  delete env.CODEX_HOME;
  Object.assign(env, extra);
  return env;
}

function runHookProcess(scriptName, rawStdin, env) {
  return spawnSync(process.execPath, [path.join(HOOKS_DIR, scriptName)], {
    input: rawStdin,
    encoding: 'utf8',
    env,
    timeout: 8000,
    shell: false,
  });
}

// ---------------------------------------------------------------------------
// 1. scripts/cursor-sync.js
// ---------------------------------------------------------------------------

test('scripts/cursor-sync.js blocks nested destination symlink escapes', () => {
  const tmp = makeTmpDir('cursor-symlink-');
  try {
    const tmpHome = path.join(tmp, 'home');
    const outsideDir = path.join(tmp, 'outside');
    const cursorRoot = path.join(tmpHome, '.cursor');
    const nestedHooksDir = path.join(cursorRoot, 'plugins', 'edgelord', 'hooks');
    fs.mkdirSync(outsideDir, { recursive: true });
    fs.mkdirSync(nestedHooksDir, { recursive: true });
    fs.symlinkSync(outsideDir, path.join(nestedHooksDir, 'escape-link'));

    const env = makeStandaloneEnv(tmpHome, { PATH: '' });
    assert.throws(
      () =>
        syncCursorHarness({
          rootDir: ROOT,
          pluginId: 'edgelord',
          version: '0.1.3',
          env,
          home: tmpHome,
          dryRun: false,
        }),
      /Refusing.*symlink/i
    );
    assert.deepStrictEqual(fs.readdirSync(outsideDir), []);
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test('scripts/cursor-sync.js fails closed on corrupt or non-object hooks.json without wiping user hooks', () => {
  for (const badContent of ['{corrupt-json', '["user-hook"]', 'null']) {
    const tmp = makeTmpDir('cursor-hooks-');
    try {
      const tmpHome = path.join(tmp, 'home');
      const cursorRoot = path.join(tmpHome, '.cursor');
      const hooksFile = path.join(cursorRoot, 'hooks.json');
      fs.mkdirSync(cursorRoot, { recursive: true });
      fs.writeFileSync(hooksFile, badContent, 'utf8');

      const env = makeStandaloneEnv(tmpHome, { PATH: '' });
      assert.throws(
        () =>
          syncCursorHarness({
            rootDir: ROOT,
            pluginId: 'edgelord',
            version: '0.1.3',
            env,
            home: tmpHome,
            dryRun: false,
          }),
        /cursor hooks\.json/i,
        `expected syncCursorHarness to fail closed on hooks.json=${badContent}`
      );
      assert.strictEqual(
        fs.readFileSync(hooksFile, 'utf8'),
        badContent,
        'corrupt hooks.json must not be wiped or overwritten'
      );
    } finally {
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  }
});

test('scripts/cursor-sync.js findCursorBinary skips non-executable 0o644 on POSIX and excludes .ps1 on Windows PATHEXT', () => {
  const tmp = makeTmpDir('cursor-bin-');
  try {
    const tmpHome = path.join(tmp, 'home');
    const nonExecDir = path.join(tmp, 'non-exec');
    const execDir = path.join(tmp, 'exec');
    fs.mkdirSync(tmpHome, { recursive: true });
    fs.mkdirSync(nonExecDir, { recursive: true });
    fs.mkdirSync(execDir, { recursive: true });

    if (process.platform !== 'win32') {
      const nonExecBin = path.join(nonExecDir, 'cursor');
      const execBin = path.join(execDir, 'cursor');
      fs.writeFileSync(nonExecBin, '#!/bin/sh\necho non-exec\n', { mode: 0o644 });
      fs.chmodSync(nonExecBin, 0o644);
      fs.writeFileSync(execBin, '#!/bin/sh\necho exec\n', { mode: 0o755 });
      fs.chmodSync(execBin, 0o755);

      // Must skip non-executable 0o644 file in first PATH dir and pick executable 0o755 file in second dir
      const found = findCursorBinary({
        HOME: tmpHome,
        PATH: `${nonExecDir}:${execDir}`,
      });
      assert.strictEqual(found, execBin);

      // When only non-executable file is in PATH, it must never be selected
      const onlyNonExec = findCursorBinary({
        HOME: tmpHome,
        PATH: nonExecDir,
      });
      assert.notStrictEqual(onlyNonExec, nonExecBin);
    }

    // Windows PATHEXT exclusion of .ps1
    const winPs1Dir = path.join(tmp, 'win-ps1');
    const winCmdDir = path.join(tmp, 'win-cmd');
    fs.mkdirSync(winPs1Dir, { recursive: true });
    fs.mkdirSync(winCmdDir, { recursive: true });
    fs.writeFileSync(path.join(winPs1Dir, 'cursor.ps1'), 'Write-Host ps1\n', 'utf8');
    fs.writeFileSync(path.join(winCmdDir, 'cursor.cmd'), '@echo off\r\n', 'utf8');

    const origDescriptor = Object.getOwnPropertyDescriptor(process, 'platform');
    Object.defineProperty(process, 'platform', { value: 'win32', configurable: true });
    try {
      const ps1Only = findCursorBinary({
        HOME: tmpHome,
        USERPROFILE: tmpHome,
        PATH: winPs1Dir,
        PATHEXT: '.PS1',
      });
      assert.strictEqual(ps1Only, null, '.ps1 must never be matched on Windows');

      const withCmd = findCursorBinary({
        HOME: tmpHome,
        USERPROFILE: tmpHome,
        PATH: `${winPs1Dir};${winCmdDir}`,
        PATHEXT: '.PS1;.CMD;.EXE',
      });
      assert.strictEqual(withCmd, path.join(winCmdDir, 'cursor.cmd'));
    } finally {
      Object.defineProperty(process, 'platform', origDescriptor);
    }
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

// ---------------------------------------------------------------------------
// 2. scripts/codex-config.js
// ---------------------------------------------------------------------------

test('scripts/codex-config.js handles malformed/non-object JSON cleanly and rejects symlink config', () => {
  // Pure unit checks: non-object / malformed configs return [] cleanly without TypeError
  assert.deepStrictEqual(migrationEdits(null), []);
  assert.deepStrictEqual(migrationEdits([]), []);
  assert.deepStrictEqual(migrationEdits('invalid'), []);
  assert.deepStrictEqual(migrationEdits({ features: null }), []);
  assert.deepStrictEqual(migrationEdits({ features: [] }), []);

  // Direct CLI --migrate stdin with null, [], and invalid JSON exits cleanly with code 1 (no uncaught TypeError)
  const codexScript = path.join(ROOT, 'scripts', 'codex-config.js');
  for (const badStdin of ['null', '[]', '{not-json']) {
    const res = spawnSync(process.execPath, [codexScript, '--migrate'], {
      input: badStdin,
      encoding: 'utf8',
      timeout: 5000,
      shell: false,
    });
    assert.strictEqual(res.status, 1, `expected exit 1 for stdin=${badStdin}`);
    assert.ok(!/TypeError/i.test(res.stderr || ''), `unexpected TypeError in stderr for stdin=${badStdin}: ${res.stderr}`);
  }

  const tmp = makeTmpDir('codex-cfg-');
  try {
    // Symlink config.toml is rejected fail-closed
    const codexHomeSym = path.join(tmp, 'codex-sym');
    const outsideCfg = path.join(tmp, 'outside-config.toml');
    fs.mkdirSync(codexHomeSym, { recursive: true });
    fs.writeFileSync(outsideCfg, '[features]\nmulti_agent = true\n', 'utf8');
    fs.symlinkSync(outsideCfg, path.join(codexHomeSym, 'config.toml'));

    assert.throws(
      () =>
        migrateCodexConfig({
          env: { ...process.env, CODEX_HOME: codexHomeSym },
          binary: process.execPath,
        }),
      /Refusing symlink/i
    );

    // Fake app-server returning null / [] / invalid JSON fails cleanly without uncaught TypeError
    if (process.platform !== 'win32') {
      for (const badLine of ['null', '[]', '{broken-json']) {
        const codexHomeBad = path.join(tmp, `codex-bad-${Buffer.from(badLine).toString('hex')}`);
        fs.mkdirSync(codexHomeBad, { recursive: true });
        fs.writeFileSync(path.join(codexHomeBad, 'config.toml'), '[features]\nmulti_agent = true\n', 'utf8');

        const fakeBin = path.join(codexHomeBad, 'fake-codex.sh');
        fs.writeFileSync(
          fakeBin,
          `#!/bin/sh\nprintf '%s\\n' ${JSON.stringify(badLine)}\n`,
          { mode: 0o755 }
        );
        fs.chmodSync(fakeBin, 0o755);

        assert.throws(
          () =>
            migrateCodexConfig({
              env: { ...process.env, CODEX_HOME: codexHomeBad },
              binary: fakeBin,
            }),
          (err) => {
            assert.ok(err instanceof Error);
            assert.strictEqual(err.name, 'Error');
            assert.match(err.message, /Codex config migration failed/i);
            return true;
          }
        );
      }
    }
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

// ---------------------------------------------------------------------------
// 3. hooks/lib.js (readInput, hooks on null stdin, atomicWriteFile cleanup)
// ---------------------------------------------------------------------------

test('hooks/lib.js readInput normalizes null, array, and primitives to {} and hooks exit cleanly on null stdin', () => {
  const libPath = path.join(HOOKS_DIR, 'lib.js');
  for (const rawInput of ['null', '[]', '42', '"hello"', 'true', '{broken']) {
    const res = spawnSync(
      process.execPath,
      ['-e', `require(${JSON.stringify(libPath)}).readInput(500).then((v) => process.stdout.write(JSON.stringify(v)));`],
      {
        input: rawInput,
        encoding: 'utf8',
        timeout: 5000,
        shell: false,
      }
    );
    assert.strictEqual(res.status, 0, `readInput failed for stdin=${rawInput}: ${res.stderr}`);
    assert.deepStrictEqual(JSON.parse(res.stdout), {}, `expected {} for stdin=${rawInput}`);
  }

  // session-start.js, subagent-start.js, guard.js must exit 0 without crashing on null stdin
  const tmp = makeTmpDir('null-stdin-');
  try {
    const env = makeStandaloneEnv(tmp, { CREW_SOLO_PERSONA: 'edgelord' });
    for (const script of ['session-start.js', 'subagent-start.js', 'guard.js']) {
      for (const payload of ['null', '[]']) {
        const res = runHookProcess(script, payload, env);
        assert.strictEqual(
          res.status,
          0,
          `${script} crashed on stdin=${payload}: exit=${res.status}, stderr=${res.stderr}`
        );
      }
    }
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test('hooks/lib.js atomicWriteFile cleans up .tmp file when rename fails', () => {
  const tmp = makeTmpDir('atomic-cleanup-');
  try {
    // Existing directory at target path forces fs.renameSync(tmpPath, targetDir) to fail with EISDIR/EPERM
    const targetDir = path.join(tmp, 'occupied-target');
    fs.mkdirSync(targetDir, { recursive: true });

    assert.throws(() => atomicWriteFile(targetDir, 'should-fail', { mode: 0o600 }));

    const leftovers = fs.readdirSync(tmp).filter((name) => name.endsWith('.tmp'));
    assert.deepStrictEqual(leftovers, [], 'atomicWriteFile must unlink leftover .tmp files on rename error');
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

// ---------------------------------------------------------------------------
// 4. hooks/activation.js
// ---------------------------------------------------------------------------

test('hooks/activation.js readJsonSafe rejects JSON arrays and source contains zero Math.random()', () => {
  const tmp = makeTmpDir('act-json-');
  try {
    const arrFile = path.join(tmp, 'arr.json');
    const nullFile = path.join(tmp, 'null.json');
    const objFile = path.join(tmp, 'obj.json');
    fs.writeFileSync(arrFile, '["a","b"]', 'utf8');
    fs.writeFileSync(nullFile, 'null', 'utf8');
    fs.writeFileSync(objFile, '{"enabled":true}', 'utf8');

    assert.strictEqual(activation.readJsonSafe(arrFile), null, 'readJsonSafe must reject JSON array []');
    assert.strictEqual(activation.readJsonSafe(nullFile), null, 'readJsonSafe must reject JSON null');
    assert.deepStrictEqual(activation.readJsonSafe(objFile), { enabled: true });

    const src = fs.readFileSync(path.join(HOOKS_DIR, 'activation.js'), 'utf8');
    assert.strictEqual(/\bMath\.random\s*\(/.test(src), false, 'hooks/activation.js must not use Math.random()');
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

// ---------------------------------------------------------------------------
// 5. hooks/memory.js
// ---------------------------------------------------------------------------

test('hooks/memory.js assertContainedPath rejects dangling symlinks and prevents outside file creation', () => {
  const tmp = makeTmpDir('mem-dangling-');
  try {
    const parentDir = path.join(tmp, 'contained');
    const outsideFile = path.join(tmp, 'outside-created.jsonl');
    const outsideDir = path.join(tmp, 'outside-dir');
    fs.mkdirSync(parentDir, { recursive: true });

    // Dangling file symlink pointing outside parentDir
    const danglingFileLink = path.join(parentDir, 'dangling.jsonl');
    fs.symlinkSync(outsideFile, danglingFileLink);
    assert.throws(
      () => assertContainedPath(parentDir, danglingFileLink, 'dangling-file'),
      /Symlink containment violation/i
    );

    // Dangling directory symlink as intermediate path segment
    const danglingDirLink = path.join(parentDir, 'dangling-dir');
    fs.symlinkSync(outsideDir, danglingDirLink);
    assert.throws(
      () => assertContainedPath(parentDir, path.join(danglingDirLink, 'nested.jsonl'), 'dangling-dir'),
      /Symlink containment violation/i
    );

    // End-to-end memory write attempt against dangling insights.jsonl symlink must fail without creating outside file
    const env = makeStandaloneEnv(path.join(tmp, 'home'));
    const paths = resolveMemoryPaths({ root: tmp }, env);
    fs.mkdirSync(path.dirname(paths.insightsFile), { recursive: true });
    fs.symlinkSync(outsideFile, paths.insightsFile);

    assert.throws(
      () =>
        addMemoryRecord(
          { root: tmp },
          'insights',
          { summary: 'Attempt write through dangling symlink', trustTier: 'agent-distilled' },
          env
        ),
      /Symlink containment violation/i
    );
    assert.strictEqual(fs.existsSync(outsideFile), false, 'outside target must not be created through dangling symlink');
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

// ---------------------------------------------------------------------------
// 6. hooks/stop.js
// ---------------------------------------------------------------------------

test('hooks/stop.js rejects symlink transcript_path cleanly without following', () => {
  const tmp = makeTmpDir('stop-symlink-');
  try {
    const realDir = path.join(tmp, 'real');
    fs.mkdirSync(realDir, { recursive: true });
    const realTranscript = path.join(realDir, 'transcript.jsonl');
    fs.writeFileSync(
      realTranscript,
      JSON.stringify({ type: 'tool_use', name: 'Write', input: { file_path: 'src/app.js' } }) + '\n',
      'utf8'
    );

    const symlinkTranscript = path.join(tmp, 'transcript-link.jsonl');
    fs.symlinkSync(realTranscript, symlinkTranscript);

    const symlinkAncestorDir = path.join(tmp, 'dir-link');
    fs.symlinkSync(realDir, symlinkAncestorDir);

    const env = makeStandaloneEnv(path.join(tmp, 'home'), { CREW_SOLO_PERSONA: 'edgelord' });

    // Positive control: regular transcript file is read and triggers stop gate block
    assert.ok(readTranscriptTail(realTranscript).includes('"Write"'));
    const realVerdict = evaluateStopGate({ session_id: 'stop-1', transcript_path: realTranscript }, env);
    assert.strictEqual(realVerdict && realVerdict.decision, 'block');

    // Symlink leaf transcript path is rejected cleanly without following
    assert.strictEqual(readTranscriptTail(symlinkTranscript), '');
    assert.strictEqual(
      evaluateStopGate({ session_id: 'stop-1', transcript_path: symlinkTranscript }, env),
      null
    );

    // Symlink ancestor directory is also rejected cleanly without following
    assert.strictEqual(readTranscriptTail(path.join(symlinkAncestorDir, 'transcript.jsonl')), '');
    assert.strictEqual(
      evaluateStopGate(
        { session_id: 'stop-1', transcript_path: path.join(symlinkAncestorDir, 'transcript.jsonl') },
        env
      ),
      null
    );
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

// ---------------------------------------------------------------------------
// 7. hooks/prompt.js
// ---------------------------------------------------------------------------

test('hooks/prompt.js /edgelord-redteam activates one-shot in _act state so guard.js runs on that turn', () => {
  const tmp = makeTmpDir('prompt-redteam-');
  try {
    const env = makeStandaloneEnv(tmp);
    const sid = 'redteam-oneshot-sess';
    const secretWrite = {
      session_id: sid,
      cwd: tmp,
      tool_name: 'Write',
      tool_input: { file_path: 'src/secret.js', content: `const key = "${FAKE_AWS_KEY}";` },
    };

    // Baseline: standby mode -> guard is inactive
    const beforeGuard = runHookProcess('guard.js', JSON.stringify(secretWrite), env);
    assert.strictEqual(beforeGuard.status, 0);
    assert.strictEqual(beforeGuard.stdout.trim(), '');

    // Trigger /edgelord-redteam branch slash command
    const promptRes = runHookProcess(
      'prompt.js',
      JSON.stringify({ session_id: sid, cwd: tmp, prompt: '/edgelord-redteam audit src/secret.js' }),
      env
    );
    assert.strictEqual(promptRes.status, 0, `prompt.js failed: ${promptRes.stderr}`);
    const promptJson = JSON.parse(promptRes.stdout);
    assert.match(promptJson.hookSpecificOutput.additionalContext, /\/edgelord-redteam activated/i);

    // Verify _act state records one-shot activation
    const pState = activation.readPersonaSessionState('edgelord', sid, env, env.EDGELORD_STATE_DIR);
    assert.ok(pState && pState.oneShot === true, 'expected oneShot=true in _act persona session state');

    // Guard MUST enforce on that turn
    const duringGuard = runHookProcess('guard.js', JSON.stringify(secretWrite), env);
    assert.strictEqual(duringGuard.status, 0, `guard.js failed: ${duringGuard.stderr}`);
    const guardJson = JSON.parse(duringGuard.stdout);
    assert.strictEqual(guardJson.hookSpecificOutput.permissionDecision, 'deny');

    // Subsequent ordinary prompt clears one-shot and returns guard to standby
    const nextPrompt = runHookProcess(
      'prompt.js',
      JSON.stringify({ session_id: sid, cwd: tmp, prompt: 'write a haiku about clouds' }),
      env
    );
    assert.strictEqual(nextPrompt.status, 0);
    const afterGuard = runHookProcess('guard.js', JSON.stringify(secretWrite), env);
    assert.strictEqual(afterGuard.status, 0);
    assert.strictEqual(afterGuard.stdout.trim(), '');
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

// ---------------------------------------------------------------------------
// 8. hooks/cursor-adapter.js
// ---------------------------------------------------------------------------

test('hooks/cursor-adapter.js preToolUse fails closed (deny / exit 2) when native guard fails or returns malformed output', () => {
  // 1. Native guard crash / execution failure via invalid NODE_OPTIONS in child env
  const tmp = makeTmpDir('cursor-failclosed-');
  try {
    const crashEnv = makeStandaloneEnv(tmp, {
      CREW_SOLO_PERSONA: 'edgelord',
      NODE_OPTIONS: '--nonexistent-edgelord-fail-closed-flag',
    });
    const crashRes = runCursorEvent(
      'preToolUse',
      {
        conversation_id: 'cur-crash-1',
        workspace_roots: [tmp],
        tool_name: 'Write',
        tool_input: { file_path: 'src/ok.js', content: 'export const ok = true;\n' },
      },
      crashEnv
    );
    assert.strictEqual(crashRes.exitCode, 2, 'preToolUse must return exitCode 2 when native guard crashes');
    assert.strictEqual(crashRes.output.permission, 'deny', 'preToolUse must deny when native guard crashes');
    assert.match(crashRes.output.agentMessage, /fail-closed/i);
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }

  // 2. Malformed or non-object JSON output from native guard also fails closed
  for (const badStdout of ['{corrupt', '[]', 'null', '123']) {
    const res = translateNativeOutput('preToolUse', badStdout);
    assert.strictEqual(res.exitCode, 2, `expected exitCode 2 for malformed guard stdout=${badStdout}`);
    assert.strictEqual(res.output.permission, 'deny', `expected deny for malformed guard stdout=${badStdout}`);
  }
});

// ---------------------------------------------------------------------------
// 9. Round-2 hardening regressions (PATHEXT allowlist, PATH: '' isolation, bounded SKILL.md read)
// ---------------------------------------------------------------------------

test('hooks/tooling.js findExecutableOnPath normalizes Windows PATHEXT and excludes .ps1/.vbs/.js', () => {
  assert.deepStrictEqual(resolveWindowsPathExts(undefined), ['.exe', '.cmd', '.bat']);
  assert.deepStrictEqual(resolveWindowsPathExts(''), ['.exe', '.cmd', '.bat']);
  assert.deepStrictEqual(resolveWindowsPathExts('.PS1;.VBS;.JS'), ['.exe', '.cmd', '.bat']);
  assert.deepStrictEqual(
    resolveWindowsPathExts(' .PS1 ; cmd ; .VBS ; .EXE ; bat ; .js ; .CMD '),
    ['.cmd', '.exe', '.bat']
  );

  const tmp = makeTmpDir('tooling-pathext-');
  try {
    const blockedDir = path.join(tmp, 'blocked');
    const cmdDir = path.join(tmp, 'cmd');
    const batDir = path.join(tmp, 'bat');
    fs.mkdirSync(blockedDir, { recursive: true });
    fs.mkdirSync(cmdDir, { recursive: true });
    fs.mkdirSync(batDir, { recursive: true });

    fs.writeFileSync(path.join(blockedDir, 'st.ps1'), 'Write-Host ps1\n', 'utf8');
    fs.writeFileSync(path.join(blockedDir, 'st.vbs'), 'WScript.Echo 1\n', 'utf8');
    fs.writeFileSync(path.join(blockedDir, 'st.js'), 'console.log(1);\n', 'utf8');
    fs.writeFileSync(path.join(cmdDir, 'st.cmd'), '@echo off\r\n', 'utf8');
    fs.writeFileSync(path.join(batDir, 'st.bat'), '@echo off\r\n', 'utf8');

    const origDescriptor = Object.getOwnPropertyDescriptor(process, 'platform');
    Object.defineProperty(process, 'platform', { value: 'win32', configurable: true });
    try {
      assert.strictEqual(
        findExecutableOnPath('st', { PATH: blockedDir, PATHEXT: '.PS1;.VBS;.JS' }),
        null,
        'findExecutableOnPath must never match .ps1, .vbs, or .js on Windows'
      );

      assert.strictEqual(
        findExecutableOnPath('st', { PATH: `${blockedDir};${cmdDir}`, PATHEXT: '.PS1;.CMD;.VBS' }),
        path.join(cmdDir, 'st.cmd'),
        'findExecutableOnPath must skip .ps1 and resolve .cmd'
      );

      assert.strictEqual(
        findExecutableOnPath('st', { PATH: batDir, PATHEXT: 'bat' }),
        path.join(batDir, 'st.bat'),
        'findExecutableOnPath must normalize PATHEXT entries missing a leading dot'
      );
    } finally {
      Object.defineProperty(process, 'platform', origDescriptor);
    }
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test('scripts/cursor-sync.js findCursorBinary({ PATH: "" }) returns null without leaking extraDirs', () => {
  // Explicit empty PATH must never fall through to host /usr/local/bin or /opt/homebrew/bin
  assert.strictEqual(findCursorBinary({ PATH: '' }), null);

  const tmp = makeTmpDir('cursor-empty-path-');
  try {
    const tmpHome = path.join(tmp, 'home');
    const localBin = path.join(tmpHome, '.local', 'bin');
    fs.mkdirSync(localBin, { recursive: true });
    const fakeCursor = path.join(localBin, 'cursor');
    fs.writeFileSync(fakeCursor, '#!/bin/sh\necho fake-cursor\n', { mode: 0o755 });
    if (process.platform !== 'win32') {
      fs.chmodSync(fakeCursor, 0o755);
    }

    assert.strictEqual(
      findCursorBinary({ HOME: tmpHome, PATH: '' }),
      null,
      'findCursorBinary must return null when PATH is explicitly empty string even if extraDirs contain cursor'
    );

    const winBinDir = path.join(tmpHome, 'AppData', 'Local', 'Programs', 'cursor', 'resources', 'app', 'bin');
    fs.mkdirSync(winBinDir, { recursive: true });
    fs.writeFileSync(path.join(winBinDir, 'cursor.exe'), 'fake-exe', 'utf8');

    const origDescriptor = Object.getOwnPropertyDescriptor(process, 'platform');
    Object.defineProperty(process, 'platform', { value: 'win32', configurable: true });
    try {
      assert.strictEqual(
        findCursorBinary({ HOME: tmpHome, USERPROFILE: tmpHome, PATH: '' }),
        null,
        'findCursorBinary must return null on Windows when PATH is explicitly empty string'
      );
    } finally {
      Object.defineProperty(process, 'platform', origDescriptor);
    }
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test('hooks/lib.js has zero raw fs.readFileSync calls and loads SKILL.md cleanly via bounded read', () => {
  const libSrc = fs.readFileSync(path.join(HOOKS_DIR, 'lib.js'), 'utf8');
  assert.strictEqual(
    /\bfs\.readFileSync\s*\(/.test(libSrc),
    false,
    'hooks/lib.js must not contain any raw fs.readFileSync calls'
  );

  const rendered = rules('full', 'ronica');
  assert.match(rendered, /^EDGELORD MODE ACTIVE \(Ruckus Ronica\), level: full\./);
  assert.ok(!rendered.includes('\n---\n'), 'SKILL.md frontmatter must be stripped');
  assert.ok(rendered.length > 300, 'expected full SKILL.md content to load cleanly via bounded read');
});
