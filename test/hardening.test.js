'use strict';
const test = require('node:test');
const assert = require('node:assert');
const fs = require('fs');
const os = require('os');
const path = require('path');
const { spawnSync } = require('child_process');

const ROOT = path.join(__dirname, '..');
const {
  assertNotSymlinkIfExists,
  assertNoAncestorSymlinks,
  assertNoSymlinksInTree,
  readRegularFileBounded,
  readRegularFileBoundedIfExists,
  writeAtomicNoFollow,
  appendFileNoFollow,
  parsePlainJsonObject,
  copyTreeSafe,
} = require('../lib/fs-safe');
const {
  parseCliArgs,
  formatHelpText,
  resolveWindowsPathExts,
  validateWindowsCmdArg,
  buildWindowsCmdInvocation,
  findBinaryOnPath,
  runCliSafe,
  copyTreeFiltered,
  maybeAutoPull,
  mergeGrokEnabledPluginsToml,
  syncGrok,
  syncAllHarnesses,
} = require('../scripts/install-all');
const { applyAntigravityPluginMode } = require('../scripts/antigravity-mode');

function makeTmpDir(prefix = 'edgelord-harden-') {
  return fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), prefix)));
}

function writeExecutableStub(dir, name, exitCode = 0) {
  fs.mkdirSync(dir, { recursive: true });
  const isWin = process.platform === 'win32';
  const filePath = path.join(dir, isWin ? `${name}.cmd` : name);
  const content = isWin ? `@echo off\r\nexit /b ${exitCode}\r\n` : `#!/bin/sh\nexit ${exitCode}\n`;
  fs.writeFileSync(filePath, content, { encoding: 'utf8', mode: 0o755 });
  if (!isWin) fs.chmodSync(filePath, 0o755);
  return filePath;
}

test('Class 1A: nested destination symlink escape is blocked in copyTreeFiltered, copyTreeSafe, and applyAntigravityPluginMode', () => {
  const tmp = makeTmpDir('edgelord-sym-nest-');
  try {
    const outsideDir = path.join(tmp, 'outside');
    const outsideFile = path.join(outsideDir, 'victim.txt');
    fs.mkdirSync(outsideDir, { recursive: true });
    fs.writeFileSync(outsideFile, 'UNTOUCHED\n', 'utf8');

    // 1. Nested symlink 2 levels deep inside destination for copyTreeSafe
    const srcTree = path.join(tmp, 'src-tree');
    fs.mkdirSync(path.join(srcTree, 'a', 'b'), { recursive: true });
    fs.writeFileSync(path.join(srcTree, 'a', 'b', 'victim.txt'), 'OVERWRITTEN\n', 'utf8');

    const destTree = path.join(tmp, 'dest-tree');
    fs.mkdirSync(path.join(destTree, 'a'), { recursive: true });
    fs.symlinkSync(outsideDir, path.join(destTree, 'a', 'b'), 'dir');

    assert.throws(
      () => copyTreeSafe(srcTree, destTree, 'nested test', tmp),
      /Refusing nested symlink/
    );
    assert.strictEqual(fs.readFileSync(outsideFile, 'utf8'), 'UNTOUCHED\n');

    // 2. Nested symlink 2 levels deep inside destination for copyTreeFiltered
    const filteredDest = path.join(tmp, 'filtered-dest');
    fs.mkdirSync(path.join(filteredDest, 'skills', 'edgelord'), { recursive: true });
    fs.symlinkSync(outsideFile, path.join(filteredDest, 'skills', 'edgelord', 'SKILL.md'), 'file');

    assert.throws(
      () => copyTreeFiltered(ROOT, filteredDest, tmp),
      /Refusing nested symlink/
    );
    assert.strictEqual(fs.readFileSync(outsideFile, 'utf8'), 'UNTOUCHED\n');

    // 3. Clean copyTreeFiltered includes lib/fs-safe.js and excludes .crew/flashmob, .github/workflows, scripts/build-assets.py
    const cleanDest = path.join(tmp, 'clean-dest');
    copyTreeFiltered(ROOT, cleanDest, tmp);
    assert.strictEqual(fs.existsSync(path.join(cleanDest, 'lib', 'fs-safe.js')), true, 'must copy lib/fs-safe.js');
    assert.strictEqual(fs.existsSync(path.join(cleanDest, '.crew', 'sparks.example.yaml')), true);
    assert.strictEqual(fs.existsSync(path.join(cleanDest, '.crew', 'flashmob')), false, 'must NOT copy .crew/flashmob');
    assert.strictEqual(fs.existsSync(path.join(cleanDest, '.github', 'workflows')), false, 'must NOT copy .github/workflows');
    assert.strictEqual(fs.existsSync(path.join(cleanDest, 'scripts', 'build-assets.py')), false, 'must NOT copy scripts/build-assets.py');

    // 4. Nested symlink inside agents/ and agents.disabled/ blocked by applyAntigravityPluginMode
    const agyDir = path.join(tmp, 'agy-plugin');
    fs.mkdirSync(path.join(agyDir, 'agents', 'nested'), { recursive: true });
    fs.symlinkSync(outsideFile, path.join(agyDir, 'agents', 'nested', 'evil.md'), 'file');
    assert.throws(
      () => applyAntigravityPluginMode(agyDir, 'skills'),
      /Refusing nested symlink/
    );
    assert.strictEqual(fs.readFileSync(outsideFile, 'utf8'), 'UNTOUCHED\n');

    // 5. Stale manifest "agents" key is cleaned up with changed=true even if agents/ was already disabled earlier
    const agyStale = path.join(tmp, 'agy-stale');
    fs.mkdirSync(path.join(agyStale, 'agents.disabled'), { recursive: true });
    fs.mkdirSync(path.join(agyStale, '.cursor-plugin'), { recursive: true });
    fs.writeFileSync(path.join(agyStale, 'plugin.json'), JSON.stringify({ name: 'edgelord', agents: './agents' }) + '\n');
    fs.writeFileSync(
      path.join(agyStale, '.cursor-plugin', 'plugin.json'),
      JSON.stringify({ name: 'edgelord', agents: './agents' }) + '\n'
    );
    const staleRes = applyAntigravityPluginMode(agyStale, 'skills');
    assert.strictEqual(staleRes.changed, true);
    assert.strictEqual('agents' in JSON.parse(fs.readFileSync(path.join(agyStale, 'plugin.json'), 'utf8')), false);
    assert.strictEqual(
      'agents' in JSON.parse(fs.readFileSync(path.join(agyStale, '.cursor-plugin', 'plugin.json'), 'utf8')),
      false
    );

    // 6. Symlinked workspace parent above source repo (sym-work -> real-work) succeeds for both dir and single-file copies,
    //    while symlinked files/subdirs INSIDE the source repo are still rejected
    const realWork = path.join(tmp, 'real-work');
    const symWork = path.join(tmp, 'sym-work');
    const realRepo = path.join(realWork, 'repo');
    fs.mkdirSync(path.join(realRepo, 'sub'), { recursive: true });
    fs.writeFileSync(path.join(realRepo, 'AGENTS.md'), '# Agents\n', 'utf8');
    fs.writeFileSync(path.join(realRepo, 'sub', 'nested.txt'), 'NESTED\n', 'utf8');
    fs.symlinkSync(realWork, symWork, 'dir');

    const symRepo = path.join(symWork, 'repo');
    const dirCopyDest = path.join(tmp, 'sym-work-dir-dest');
    copyTreeSafe(symRepo, dirCopyDest, 'symlinked-parent dir copy', tmp);
    assert.strictEqual(fs.readFileSync(path.join(dirCopyDest, 'AGENTS.md'), 'utf8'), '# Agents\n');
    assert.strictEqual(fs.readFileSync(path.join(dirCopyDest, 'sub', 'nested.txt'), 'utf8'), 'NESTED\n');

    const singleFileDest = path.join(tmp, 'sym-work-file-dest', 'AGENTS.md');
    copyTreeSafe(path.join(symRepo, 'AGENTS.md'), singleFileDest, 'symlinked-parent file copy', tmp);
    assert.strictEqual(fs.readFileSync(singleFileDest, 'utf8'), '# Agents\n');

    const nestedFileDest = path.join(tmp, 'sym-work-nested-dest', 'nested.txt');
    copyTreeSafe(path.join(symRepo, 'sub', 'nested.txt'), nestedFileDest, 'symlinked-parent nested copy', tmp, {
      srcStopDir: symRepo,
    });
    assert.strictEqual(fs.readFileSync(nestedFileDest, 'utf8'), 'NESTED\n');

    // copyTreeFiltered from a repo under a symlinked parent dir also succeeds
    const filteredSymDest = path.join(tmp, 'sym-work-filtered-dest');
    copyTreeFiltered(symRepo, filteredSymDest, tmp);
    assert.strictEqual(fs.readFileSync(path.join(filteredSymDest, 'AGENTS.md'), 'utf8'), '# Agents\n');

    // Symlinked file INSIDE the source repo is still rejected (both direct single-file copy and dir copy)
    const evilLinkInRepo = path.join(realRepo, 'evil-link.txt');
    fs.symlinkSync(outsideFile, evilLinkInRepo, 'file');
    assert.throws(
      () => copyTreeSafe(path.join(symRepo, 'evil-link.txt'), path.join(tmp, 'evil-dest.txt'), 'evil file', tmp, { srcStopDir: symRepo }),
      /Refusing (?:nested )?symlink/
    );
    assert.throws(
      () => copyTreeSafe(symRepo, path.join(tmp, 'evil-dir-dest'), 'evil dir', tmp),
      /Refusing (?:nested )?symlink/
    );
    fs.unlinkSync(evilLinkInRepo);

    // Symlinked subdir INSIDE the source repo is rejected when srcStopDir is the repo root
    const symSubInRepo = path.join(realRepo, 'sym-sub');
    fs.symlinkSync(outsideDir, symSubInRepo, 'dir');
    assert.throws(
      () =>
        copyTreeSafe(
          path.join(symRepo, 'sym-sub', 'victim.txt'),
          path.join(tmp, 'evil-sub-dest.txt'),
          'evil sub file',
          tmp,
          { srcStopDir: symRepo }
        ),
      /Refusing symlink/
    );
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test('Class 1B: bounded O_NOFOLLOW reads reject symlinks, ancestor symlinks, directories, and oversized files', () => {
  const tmp = makeTmpDir('edgelord-bounded-');
  try {
    const regularFile = path.join(tmp, 'small.json');
    fs.writeFileSync(regularFile, '{"ok":true}\n', 'utf8');
    assert.strictEqual(readRegularFileBounded(regularFile, 64, 'small.json', tmp), '{"ok":true}\n');
    assert.strictEqual(readRegularFileBoundedIfExists(path.join(tmp, 'missing.json'), 64, 'missing', tmp), null);

    // Direct symlink rejected
    const symFile = path.join(tmp, 'sym.json');
    fs.symlinkSync(regularFile, symFile, 'file');
    assert.throws(
      () => readRegularFileBounded(symFile, 64, 'sym.json', tmp),
      /Refusing symlink at sym\.json/
    );
    assert.throws(
      () => readRegularFileBoundedIfExists(symFile, 64, 'sym.json', tmp),
      /Refusing symlink at sym\.json/
    );

    // Ancestor symlink rejected
    const realSub = path.join(tmp, 'real-sub');
    fs.mkdirSync(realSub, { recursive: true });
    fs.writeFileSync(path.join(realSub, 'cfg.json'), '{}', 'utf8');
    const symSub = path.join(tmp, 'sym-sub');
    fs.symlinkSync(realSub, symSub, 'dir');
    assert.throws(
      () => readRegularFileBounded(path.join(symSub, 'cfg.json'), 64, 'ancestor cfg', tmp),
      /Refusing symlink at ancestor cfg/
    );

    // Directory rejected
    assert.throws(
      () => readRegularFileBounded(realSub, 64, 'dir-as-file', tmp),
      /Expected regular file/
    );

    // Oversized file rejected
    const bigFile = path.join(tmp, 'big.json');
    fs.writeFileSync(bigFile, 'x'.repeat(200), 'utf8');
    assert.throws(
      () => readRegularFileBounded(bigFile, 128, 'big.json', tmp),
      /exceeds 128-byte limit/
    );
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test('Class 2: mergeGrokEnabledPluginsToml lexes multiline arrays, preserves sibling arrays, and fails closed on invalid TOML', () => {
  // 1. Multiline array with inline comments containing ], single & double quotes, [plugins] # comment, and [plugins.sub]
  const complexToml = [
    '[plugins.sub]',
    'enabled = ["sub-only"]',
    '',
    '[plugins] # user plugins',
    'disabled = [',
    '  "should-stay-disabled",',
    '  "also-disabled",',
    ']',
    'enabled = [',
    '  "neckbeard", # comment with ] inside',
    "  'propellerhead',",
    '  "custom]bracket",',
    ']',
    '',
  ].join('\n');

  const merged = mergeGrokEnabledPluginsToml(complexToml, 'edgelord');
  assert.ok(merged.includes('[plugins.sub]\nenabled = ["sub-only"]\n'), 'must not touch [plugins.sub]');
  assert.ok(
    merged.includes('disabled = [\n  "should-stay-disabled",\n  "also-disabled",\n]\n'),
    'must preserve sibling multiline disabled array verbatim'
  );
  assert.ok(
    merged.includes('enabled = ["neckbeard", "propellerhead", "custom]bracket", "edgelord"]\n'),
    `unexpected enabled line:\n${merged}`
  );
  assert.strictEqual(merged.includes('"should-stay-disabled", "edgelord"'), false);

  // 2. Fails closed on unterminated arrays, unterminated multiline/single strings, broken TOML, non-array enabled, invalid tokens
  const hostileTomls = [
    '[plugins]\nenabled = [\n  "neckbeard",\n',
    '[plugins]\nenabled = [\n  "neckbeard",\n[ui]\nyolo = true\n',
    '[plugins]\nenabled = "bad"\n',
    '[plugins]\nenabled = true\n',
    '[plugins]\nenabled = ["unclosed]\n',
    "[plugins]\nenabled = ['unclosed]\n",
    '[plugins]\nenabled = [123]\n',
    '[plugins]\nenabled = [bare_ident]\n',
    '[plugins]\nenabled = ["a" "b"]\n',
    '[plugins]\ndisabled = [\n  "stay-disabled",\n',
    '[plugins]\ndisabled = [\n  "stay-disabled",\nenabled = ["neckbeard"]\n',
    '[other]\nnotes = """\nstill open without closing delimiter\n',
    "[other]\nnotes = '''\nstill open literal multiline\n",
    '[other]\ninline = { a = 1\n',
    '[other]\nbroken_str = "unclosed\n',
    '=== not valid toml [[[\n',
    '[[broken\n',
    '[plugins\n',
  ];
  for (const bad of hostileTomls) {
    assert.throws(() => mergeGrokEnabledPluginsToml(bad, 'edgelord'), /Invalid|Unterminated/, `expected throw for:\n${bad}`);
  }

  // 2b. Dotted key with multiline string containing [other] inside [plugins] is preserved intact and enabled is merged cleanly
  const dottedMultilineToml = [
    '[plugins]',
    'meta.notes = """',
    '[other]',
    'enabled = "not-real"',
    '"""',
    'enabled = ["neckbeard"]',
    '',
  ].join('\n');
  const mergedDotted = mergeGrokEnabledPluginsToml(dottedMultilineToml, 'edgelord');
  assert.ok(
    mergedDotted.includes('meta.notes = """\n[other]\nenabled = "not-real"\n"""\n'),
    `must preserve dotted-key multiline string verbatim:\n${mergedDotted}`
  );
  assert.ok(
    mergedDotted.includes('enabled = ["neckbeard", "edgelord"]\n'),
    `must still treat enabled after dotted-key multiline string as inside [plugins]:\n${mergedDotted}`
  );

  // 2c. Quoted key "a=b" (and dotted quoted key "a=b".c) with multiline string containing [plugins]\nenabled = "corrupt" in [other]
  const quotedKeyToml = [
    '[other]',
    '"a=b" = """',
    '[plugins]',
    'enabled = "corrupt"',
    '"""',
    '"x=y".z = \'\'\'',
    '[plugins]',
    'enabled = "also-corrupt"',
    '\'\'\'',
    '',
    '[plugins]',
    'enabled = ["neckbeard"]',
    '',
  ].join('\n');
  const mergedQuoted = mergeGrokEnabledPluginsToml(quotedKeyToml, 'edgelord');
  assert.ok(
    mergedQuoted.includes('"a=b" = """\n[plugins]\nenabled = "corrupt"\n"""\n'),
    `must preserve quoted key multiline string verbatim:\n${mergedQuoted}`
  );
  assert.ok(
    mergedQuoted.includes('"x=y".z = \'\'\'\n[plugins]\nenabled = "also-corrupt"\n\'\'\'\n'),
    `must preserve dotted quoted key literal multiline string verbatim:\n${mergedQuoted}`
  );
  assert.ok(
    mergedQuoted.includes('[plugins]\nenabled = ["neckbeard", "edgelord"]\n'),
    `must merge real [plugins].enabled cleanly:\n${mergedQuoted}`
  );

  // 3. syncGrok does NOT overwrite corrupt/broken config.toml and reports warning/error cleanly
  const tmp = makeTmpDir('edgelord-grok-toml-');
  try {
    for (const badCfg of ['[plugins]\nenabled = "not-an-array"\n', '=== not valid toml [[[\n']) {
      const fakeHome = path.join(tmp, `home-${Math.random().toString(36).slice(2, 8)}`);
      const grokRoot = path.join(fakeHome, '.grok');
      fs.mkdirSync(grokRoot, { recursive: true });
      const cfgFile = path.join(grokRoot, 'config.toml');
      fs.writeFileSync(cfgFile, badCfg, 'utf8');

      const res = syncGrok(null, fakeHome, '0.1.7', '', { env: { HOME: fakeHome, PATH: '' }, dryRun: false });
      assert.strictEqual(res.detected, true);
      assert.ok(res.error, `syncGrok must report error on malformed config.toml: ${JSON.stringify(badCfg)}`);
      assert.match(res.action, /warning: config\.toml not updated/);
      assert.strictEqual(fs.readFileSync(cfgFile, 'utf8'), badCfg, 'must NOT overwrite malformed config.toml');
    }
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test('Class 4: Windows .cmd/.bat argument validation and PATHEXT filtering reject unsafe payloads and .ps1', () => {
  // PATHEXT excludes .ps1, .vbs, .js, .com and preserves only .exe, .cmd, .bat
  assert.deepStrictEqual(
    resolveWindowsPathExts('.COM;.EXE;.BAT;.CMD;.VBS;.VBE;.JS;.JSE;.WSF;.WSH;.MSC;.PS1'),
    ['.exe', '.bat', '.cmd']
  );
  assert.deepStrictEqual(resolveWindowsPathExts('.PS1;.VBS'), ['.exe', '.cmd', '.bat']);

  // findBinaryOnPath in win32 mode ignores .ps1 and picks .cmd/.exe
  const tmp = makeTmpDir('edgelord-win-pathext-');
  try {
    const ps1Dir = path.join(tmp, 'bin-ps1');
    const cmdDir = path.join(tmp, 'bin-cmd');
    fs.mkdirSync(ps1Dir, { recursive: true });
    fs.mkdirSync(cmdDir, { recursive: true });
    fs.writeFileSync(path.join(ps1Dir, 'demo.ps1'), 'Write-Host evil\n', 'utf8');
    fs.writeFileSync(path.join(cmdDir, 'demo.cmd'), '@echo off\r\n', 'utf8');

    const found = findBinaryOnPath(
      'demo',
      { HOME: tmp, PATH: `${ps1Dir};${cmdDir}`, PATHEXT: '.PS1;.CMD;.EXE' },
      { platform: 'win32' }
    );
    assert.strictEqual(found, path.join(cmdDir, 'demo.cmd'), 'must skip .ps1 and resolve .cmd');

    const onlyPs1 = findBinaryOnPath(
      'demo',
      { HOME: tmp, PATH: ps1Dir, PATHEXT: '.PS1' },
      { platform: 'win32' }
    );
    assert.strictEqual(onlyPs1, null, 'must never execute .ps1 scripts');
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }

  // validateWindowsCmdArg & buildWindowsCmdInvocation reject all cmd.exe metacharacters, control chars, and trailing backslash
  const badArgs = [
    'a"b',
    'a\rb',
    'a\nb',
    'a\0b',
    '%PATH%',
    'foo&calc',
    'foo|calc',
    'foo<in',
    'foo>out',
    'foo^bar',
    '!VAR!',
    'C:\\trailing\\',
  ];
  for (const bad of badArgs) {
    assert.throws(() => validateWindowsCmdArg(bad), /Refusing unsafe Windows \.cmd\/\.bat/);
    assert.throws(
      () => buildWindowsCmdInvocation('C:\\Program Files (x86)\\npm\\pi.cmd', [bad], { ComSpec: 'cmd.exe' }),
      /Refusing unsafe Windows \.cmd\/\.bat/
    );
    const badBin = bad.endsWith('\\') ? bad : `C:\\tools\\${bad}.cmd`;
    assert.throws(
      () => buildWindowsCmdInvocation(badBin, ['install'], { ComSpec: 'cmd.exe' }),
      /Refusing unsafe Windows \.cmd\/\.bat/
    );
    const res = runCliSafe('C:\\tools\\claude.cmd', [bad], process.env, 1000, { platform: 'win32' });
    assert.strictEqual(res.ok, false);
    assert.strictEqual(res.status, -1);
    assert.strictEqual(res.stderr, 'Refusing unsafe Windows .cmd/.bat argument');
  }

  // Safe argument passes validation & buildWindowsCmdInvocation explicitly quotes spaces and (x86) with shell:false + windowsVerbatimArguments:true
  assert.strictEqual(validateWindowsCmdArg('openasocket/EdgeLord'), 'openasocket/EdgeLord');
  assert.strictEqual(validateWindowsCmdArg('edgelord@edgelord'), 'edgelord@edgelord');

  const winBin = 'C:\\Program Files (x86)\\npm\\pi.cmd';
  const winArg = 'C:\\Users\\Jane Doe\\EdgeLord';
  const inv = buildWindowsCmdInvocation(winBin, ['install', winArg], {
    ComSpec: 'C:\\Windows\\System32\\cmd.exe',
  });
  assert.strictEqual(inv.command, 'C:\\Windows\\System32\\cmd.exe');
  assert.deepStrictEqual(inv.args, ['/d', '/s', '/c', `""${winBin}" "install" "${winArg}""`]);
  assert.deepStrictEqual(inv.options, { shell: false, windowsVerbatimArguments: true });

  const fallbackInv = buildWindowsCmdInvocation(winBin, ['--version'], {});
  assert.strictEqual(fallbackInv.command, process.env.ComSpec || 'cmd.exe');
  assert.deepStrictEqual(fallbackInv.args, ['/d', '/s', '/c', `""${winBin}" "--version""`]);
  assert.deepStrictEqual(fallbackInv.options, { shell: false, windowsVerbatimArguments: true });
});

test('Class 5: fresh-install activation creates missing configs and per-harness isolation survives corrupt/non-object JSON', () => {
  const tmp = makeTmpDir('edgelord-fresh-');
  try {
    // Part A: Fresh install with binaries on PATH and NO pre-existing ~/.claude, ~/.codex, ~/.grok dirs
    const freshHome = path.join(tmp, 'fresh-home');
    const freshCrew = path.join(tmp, 'fresh-crew');
    const fakeBinDir = path.join(tmp, 'bin');
    fs.mkdirSync(freshHome, { recursive: true });
    writeExecutableStub(fakeBinDir, 'claude');
    writeExecutableStub(fakeBinDir, 'codex');
    writeExecutableStub(fakeBinDir, 'grok');

    const freshEnv = {
      HOME: freshHome,
      USERPROFILE: freshHome,
      XDG_CONFIG_HOME: path.join(freshHome, '.config'),
      CREW_CONFIG_DIR: freshCrew,
      PATH: fakeBinDir,
    };

    const freshReport = syncAllHarnesses({
      env: freshEnv,
      harnesses: ['claude', 'codex', 'grok'],
      dryRun: false,
      autoPull: false,
    });

    for (const id of ['claude', 'codex', 'grok']) {
      const entry = freshReport.results.find((r) => r.id === id);
      assert.ok(entry && entry.detected && !entry.error, `fresh ${id} must succeed: ${JSON.stringify(entry)}`);
    }

    const claudeSettings = JSON.parse(fs.readFileSync(path.join(freshHome, '.claude', 'settings.json'), 'utf8'));
    assert.strictEqual(claudeSettings.enabledPlugins['edgelord@edgelord'], true);

    const codexToml = fs.readFileSync(path.join(freshHome, '.codex', 'config.toml'), 'utf8');
    assert.ok(codexToml.includes('[marketplaces.edgelord]'));
    assert.ok(codexToml.includes('[plugins."edgelord@edgelord"]\nenabled = true'));

    const grokToml = fs.readFileSync(path.join(freshHome, '.grok', 'config.toml'), 'utf8');
    assert.ok(grokToml.includes('enabled = ["edgelord"]'));
    assert.strictEqual(fs.existsSync(path.join(freshHome, '.grok', 'installed-plugins', 'registry.json')), true);

    // Part B: Non-object JSON ([], null, corrupt) in Claude fails closed WITHOUT aborting Codex/Grok or Crew presence registry
    for (const badPayload of ['[]\n', 'null\n', '{corrupt json']) {
      const isoHome = path.join(tmp, `iso-${Math.random().toString(36).slice(2, 8)}`);
      const isoCrew = path.join(isoHome, 'crew');
      fs.mkdirSync(path.join(isoHome, '.claude'), { recursive: true });
      fs.mkdirSync(path.join(isoHome, '.codex'), { recursive: true });
      fs.mkdirSync(path.join(isoHome, '.grok'), { recursive: true });
      const claudeSettingsPath = path.join(isoHome, '.claude', 'settings.json');
      fs.writeFileSync(claudeSettingsPath, badPayload, 'utf8');

      const isoReport = syncAllHarnesses({
        env: {
          HOME: isoHome,
          USERPROFILE: isoHome,
          XDG_CONFIG_HOME: path.join(isoHome, '.config'),
          CREW_CONFIG_DIR: isoCrew,
          PATH: '',
        },
        harnesses: ['claude', 'codex', 'grok'],
        dryRun: false,
        autoPull: false,
      });

      const claudeRes = isoReport.results.find((r) => r.id === 'claude');
      const codexRes = isoReport.results.find((r) => r.id === 'codex');
      const grokRes = isoReport.results.find((r) => r.id === 'grok');

      assert.ok(claudeRes.error, `Claude must fail closed on ${JSON.stringify(badPayload)}`);
      assert.match(claudeRes.action, /^failed:/);
      assert.strictEqual(
        fs.readFileSync(claudeSettingsPath, 'utf8'),
        badPayload,
        'corrupt/non-object settings.json must NOT be overwritten'
      );
      assert.strictEqual(codexRes.detected, true);
      assert.strictEqual(codexRes.error, undefined, 'Codex must still succeed despite Claude failure');
      assert.strictEqual(grokRes.detected, true);
      assert.strictEqual(grokRes.error, undefined, 'Grok must still succeed despite Claude failure');
      assert.strictEqual(
        fs.existsSync(path.join(isoCrew, 'registry', 'personas', 'edgelord.json')),
        true,
        'Crew presence registry must still succeed'
      );
    }
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test('Class 6: writeAtomicNoFollow cleans up unpredictable .tmp on rename error and refuses symlinks', () => {
  const tmp = makeTmpDir('edgelord-atomic-');
  try {
    // 1. Rename error when target is an existing directory -> zero leftover .tmp files
    const targetDir = path.join(tmp, 'target-is-dir');
    fs.mkdirSync(targetDir, { recursive: true });
    assert.throws(() => writeAtomicNoFollow(targetDir, 'hello\n', 'target-is-dir', 0o600, tmp));
    const leftovers = fs.readdirSync(tmp).filter((f) => f.endsWith('.tmp'));
    assert.deepStrictEqual(leftovers, [], 'must leave zero .tmp files on rename failure');

    // 2. Symlink target is refused and decoy untouched
    const decoy = path.join(tmp, 'decoy.txt');
    fs.writeFileSync(decoy, 'ORIGINAL\n', 'utf8');
    const symTarget = path.join(tmp, 'link.txt');
    fs.symlinkSync(decoy, symTarget, 'file');
    assert.throws(() => writeAtomicNoFollow(symTarget, 'PWNED\n', 'link', 0o600, tmp), /Refusing symlink/);
    assert.strictEqual(fs.readFileSync(decoy, 'utf8'), 'ORIGINAL\n');

    // 3. appendFileNoFollow refuses symlink and appends cleanly to regular file
    assert.throws(() => appendFileNoFollow(symTarget, 'LINE\n', 'link', 0o600, tmp), /Refusing symlink/);
    const logFile = path.join(tmp, 'events.jsonl');
    appendFileNoFollow(logFile, '{"a":1}\n', 'events', 0o600, tmp);
    appendFileNoFollow(logFile, '{"a":2}\n', 'events', 0o600, tmp);
    assert.strictEqual(fs.readFileSync(logFile, 'utf8'), '{"a":1}\n{"a":2}\n');

    // 4. parsePlainJsonObject rejects arrays, primitives, and null
    assert.throws(() => parsePlainJsonObject('[]', 'test'), /Expected plain JSON object/);
    assert.throws(() => parsePlainJsonObject('null', 'test'), /Expected plain JSON object/);
    assert.throws(() => parsePlainJsonObject('"str"', 'test'), /Expected plain JSON object/);
    assert.deepStrictEqual(parsePlainJsonObject('{"k":1}', 'test'), { k: 1 });
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test('Class 7: autoPull defaults to false, --pull opts in, maybeAutoPull refuses non-main branch & missing origin, and findBinaryOnPath enforces POSIX X_OK', () => {
  // 1. CLI defaults & flags
  assert.strictEqual(parseCliArgs([]).autoPull, false);
  assert.strictEqual(parseCliArgs(['--pull']).autoPull, true);
  assert.strictEqual(parseCliArgs(['--pull', '--no-pull']).autoPull, false);
  assert.ok(formatHelpText().includes('--pull'));

  const tmp = makeTmpDir('edgelord-git-');
  try {
    // 2. POSIX X_OK check in findBinaryOnPath
    if (process.platform !== 'win32') {
      const dirA = path.join(tmp, 'bin-nonexec');
      const dirB = path.join(tmp, 'bin-exec');
      fs.mkdirSync(dirA, { recursive: true });
      fs.mkdirSync(dirB, { recursive: true });

      const nonExec = path.join(dirA, 'mytool');
      fs.writeFileSync(nonExec, '#!/bin/sh\nexit 0\n', { mode: 0o644 });
      fs.chmodSync(nonExec, 0o644);

      const execFile = path.join(dirB, 'mytool');
      fs.writeFileSync(execFile, '#!/bin/sh\nexit 0\n', { mode: 0o755 });
      fs.chmodSync(execFile, 0o755);

      const found = findBinaryOnPath('mytool', { HOME: tmp, PATH: `${dirA}:${dirB}` });
      assert.strictEqual(found, execFile, 'must skip 0o644 file and find 0o755 executable');

      const onlyNonExec = findBinaryOnPath('mytool', { HOME: tmp, PATH: dirA });
      assert.strictEqual(onlyNonExec, null, 'must return null when only non-executable file exists');

      // Explicit PATH: '' must return null immediately without probing extraDirs (~/.local/bin, ~/.grok/bin, /opt/homebrew/bin, /usr/local/bin)
      const localBin = path.join(tmp, '.local', 'bin');
      fs.mkdirSync(localBin, { recursive: true });
      const extraExec = path.join(localBin, 'extratool');
      fs.writeFileSync(extraExec, '#!/bin/sh\nexit 0\n', { mode: 0o755 });
      fs.chmodSync(extraExec, 0o755);

      assert.strictEqual(
        findBinaryOnPath('extratool', { HOME: tmp, PATH: '' }),
        null,
        'explicit PATH: "" must return null without probing extraDirs'
      );
      assert.strictEqual(
        findBinaryOnPath('git', { HOME: tmp, PATH: '' }),
        null,
        'explicit PATH: "" must return null even for system binaries like git'
      );
      assert.strictEqual(
        findBinaryOnPath('extratool', { HOME: tmp }),
        extraExec,
        'omitted PATH (undefined) must still probe extraDirs'
      );
      assert.strictEqual(
        findBinaryOnPath('extratool', { HOME: tmp, PATH: dirA }),
        extraExec,
        'non-empty PATH must still probe extraDirs'
      );
    }

    // 3. Real temp git repo tests for maybeAutoPull
    const gitBin = findBinaryOnPath('git');
    assert.ok(gitBin, 'git must be available for maybeAutoPull test');

    const repoDir = path.join(tmp, 'repo');
    fs.mkdirSync(repoDir, { recursive: true });
    const git = (args) =>
      spawnSync(
        gitBin,
        ['-C', repoDir, '-c', 'commit.gpgsign=false', '-c', 'tag.gpgSign=false', ...args],
        {
          encoding: 'utf8',
          env: {
            ...process.env,
            GIT_CONFIG_GLOBAL: os.devNull,
            GIT_CONFIG_NOSYSTEM: '1',
            GIT_AUTHOR_NAME: 'Test',
            GIT_AUTHOR_EMAIL: 'test@example.com',
            GIT_COMMITTER_NAME: 'Test',
            GIT_COMMITTER_EMAIL: 'test@example.com',
          },
        }
      );

    assert.strictEqual(git(['init', '-b', 'main']).status, 0);
    fs.writeFileSync(path.join(repoDir, 'README.md'), 'init\n', 'utf8');
    assert.strictEqual(git(['add', 'README.md']).status, 0);
    assert.strictEqual(git(['commit', '-m', 'init']).status, 0);

    // Case A: clean main branch with NO origin remote -> refuses pull
    const noOrigin = maybeAutoPull(repoDir, gitBin);
    assert.strictEqual(noOrigin.attempted, false);
    assert.strictEqual(noOrigin.pulled, false);
    assert.match(noOrigin.reason, /missing origin remote/);

    // Add a dummy origin remote and switch to a clean feature branch
    assert.strictEqual(git(['remote', 'add', 'origin', 'https://example.invalid/repo.git']).status, 0);
    assert.strictEqual(git(['checkout', '-b', 'feature/hardening']).status, 0);

    // Case B: clean non-main branch -> refuses pull without touching network
    const nonMain = maybeAutoPull(repoDir, gitBin);
    assert.strictEqual(nonMain.attempted, false);
    assert.strictEqual(nonMain.pulled, false);
    assert.match(nonMain.reason, /non-main branch.*feature\/hardening/);

    // Case C: dirty main branch -> refuses pull
    assert.strictEqual(git(['checkout', 'main']).status, 0);
    fs.writeFileSync(path.join(repoDir, 'dirty.txt'), 'uncommitted\n', 'utf8');
    const dirtyMain = maybeAutoPull(repoDir, gitBin);
    assert.strictEqual(dirtyMain.attempted, false);
    assert.strictEqual(dirtyMain.pulled, false);
    assert.match(dirtyMain.reason, /not clean/);
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test('Class 8: --mirror-skills opts into mirroring and default prunes only stale EdgeLord skills while preserving third-party skills and symlinks', () => {
  assert.strictEqual(parseCliArgs([]).mirrorSkills, false);
  assert.strictEqual(parseCliArgs(['--mirror-skills']).mirrorSkills, true);
  assert.strictEqual(parseCliArgs(['--mirror-skills', '--no-mirror-skills']).mirrorSkills, false);
  assert.ok(formatHelpText().includes('--mirror-skills'));

  const tmp = makeTmpDir('edgelord-mirror-');
  try {
    const fakeHome = path.join(tmp, 'home');
    const crewDir = path.join(tmp, 'crew');
    fs.mkdirSync(path.join(fakeHome, '.claude', 'skills', 'third-party-skill'), { recursive: true });
    fs.writeFileSync(path.join(fakeHome, '.claude', 'skills', 'third-party-skill', 'SKILL.md'), '# Third Party\n');
    fs.mkdirSync(path.join(fakeHome, '.codex'), { recursive: true });
    fs.mkdirSync(path.join(fakeHome, '.grok'), { recursive: true });

    // Plant an external dir symlinked as a skill to verify default prune never follows/deletes target contents
    const externalDir = path.join(tmp, 'external-skill-target');
    fs.mkdirSync(externalDir, { recursive: true });
    fs.writeFileSync(path.join(externalDir, 'keep.txt'), 'SAFE\n', 'utf8');

    const env = {
      HOME: fakeHome,
      USERPROFILE: fakeHome,
      XDG_CONFIG_HOME: path.join(fakeHome, '.config'),
      CREW_CONFIG_DIR: crewDir,
      PATH: '',
    };

    // 1. With mirrorSkills: true, mirrors EdgeLord skills into ~/.claude/skills, ~/.codex/skills, ~/.grok/skills
    const mirrorReport = syncAllHarnesses({
      env,
      harnesses: ['claude', 'codex', 'grok'],
      mirrorSkills: true,
      dryRun: false,
      autoPull: false,
    });
    assert.strictEqual(mirrorReport.mirrorSkills, true);
    for (const root of [path.join(fakeHome, '.claude'), path.join(fakeHome, '.codex'), path.join(fakeHome, '.grok')]) {
      assert.strictEqual(fs.existsSync(path.join(root, 'skills', 'edgelord', 'SKILL.md')), true);
      assert.strictEqual(fs.existsSync(path.join(root, 'skills', 'edgelord-redteam', 'SKILL.md')), true);
    }
    assert.strictEqual(
      fs.existsSync(path.join(fakeHome, '.claude', 'skills', 'third-party-skill', 'SKILL.md')),
      true,
      'third-party skill must remain intact after mirroring'
    );

    // Replace one skill in .codex/skills with a symlink to externalDir before default prune
    const codexFuzzSkill = path.join(fakeHome, '.codex', 'skills', 'edgelord-fuzz');
    fs.rmSync(codexFuzzSkill, { recursive: true, force: true });
    fs.symlinkSync(externalDir, codexFuzzSkill, 'dir');

    // 2. With default mirrorSkills: false, prunes EdgeLord standalone skills, preserves third-party skills and never deletes symlink target
    const pruneReport = syncAllHarnesses({
      env,
      harnesses: ['claude', 'codex', 'grok'],
      mirrorSkills: false,
      dryRun: false,
      autoPull: false,
    });
    assert.strictEqual(pruneReport.mirrorSkills, false);
    assert.strictEqual(fs.existsSync(path.join(fakeHome, '.claude', 'skills', 'edgelord')), false);
    assert.strictEqual(fs.existsSync(path.join(fakeHome, '.claude', 'skills', 'edgelord-redteam')), false);
    assert.strictEqual(fs.existsSync(path.join(fakeHome, '.grok', 'skills', 'edgelord')), false);
    assert.strictEqual(fs.existsSync(path.join(fakeHome, '.codex', 'skills', 'edgelord')), false);
    assert.strictEqual(
      fs.existsSync(path.join(fakeHome, '.claude', 'skills', 'third-party-skill', 'SKILL.md')),
      true,
      'third-party skill must NOT be pruned'
    );
    assert.strictEqual(
      fs.readFileSync(path.join(externalDir, 'keep.txt'), 'utf8'),
      'SAFE\n',
      'symlinked skill target contents must NEVER be touched'
    );
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});
