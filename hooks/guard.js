'use strict';
// PreToolUse guard for EdgeLord (Ruckus Ron / Ronica).
//   full:     blocks hard-coded secrets, uncensored .edgelord.json writes, single-owner mutations of sibling Crew stores,
//             happy-path mock cheats that stub out the security boundary under test, and direct tampering with immutable VIBES .ai-audit/ files.
//   paranoid: also blocks pipe-to-shell installs, disabled TLS checks, world-writable permissions, skipped git hooks, and literal credentials.
//   lite/off: does nothing.

const path = require('path');
const { readInput, readLevel, recordGuardBlock, emitDeny } = require('./lib');
const { CREW_PIPELINE_ORDER, CREW_STORE_FILES } = require('./ensemble');
const { checkEdgelordJson, checkCrewStoreJson } = require('./campaign');

const SECRETS = [
  ['private key', /-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY(?: BLOCK)?-----/],
  ['AWS access key', /\b(?:AKIA|ASIA)(?![A-Z0-9]*EXAMPLE)[A-Z0-9]{16}\b/],
  ['GitHub token', /\b(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{60,})\b/],
  ['Slack token', /\bxox[abprs]-[A-Za-z0-9-]{10,}/],
  ['Stripe live key', /\b(?:sk|rk)_live_[A-Za-z0-9]{20,}/],
  ['Google API key', /\bAIza[0-9A-Za-z_-]{35}\b/],
  ['Anthropic API key', /\bsk-ant-[A-Za-z0-9_-]{20,}/],
  ['OpenAI API key', /\bsk-[A-Za-z0-9_-]*T3BlbkFJ[A-Za-z0-9_-]+/],
  ['npm token', /\bnpm_[A-Za-z0-9]{36}\b/],
];

const GENERIC_SECRET = /\b(?:password|passwd|secret|api[_-]?key|access[_-]?token|auth[_-]?token)\b\s*[:=]\s*["'`]([^"'`\s]{12,})["'`]/i;
const PLACEHOLDER = /(example|changeme|change_me|dummy|placeholder|your[_-]|xxxx|\*\*\*\*|<[^>]+>|\$\{|process\.env|os\.environ|getenv|test|fake|redacted|hostile|payload)/i;

const UNSAFE_CODE = [
  ['TLS verification turned off', /\bverify\s*=\s*False\b|rejectUnauthorized\s*:\s*false|InsecureSkipVerify\s*:\s*true|NODE_TLS_REJECT_UNAUTHORIZED\s*=\s*['"]?0|CURLOPT_SSL_VERIFYPEER\s*,\s*(?:false|0)/],
];

const UNSAFE_SHELL = [
  ['piping a download straight into a shell', /\b(?:curl|wget)\b[^|;&\n]*\|\s*(?:sudo\s+)?(?:ba|z|da|k)?sh\b/],
  ['TLS verification turned off', /\bcurl\b[^\n;&|]*\s(?:-k|--insecure)\b|NODE_TLS_REJECT_UNAUTHORIZED=0|GIT_SSL_NO_VERIFY=(?:1|true)|\bgit\s+config\b[^\n]*http\.sslVerify\s+false/],
  ['world-writable permissions', /\bchmod\s+(?:-R\s+)?(?:0?777|a\+rwx|o\+w)\b/],
  ['skipping git hooks', /\bgit\s+(?:commit|push)\b[^\n;&|]*\s--no-verify\b/],
];

// Detects happy-path mock cheats in test files that bypass real guards, sanitizers, or auth checks (Gate 2: No-Happy-Path-Mocks).
const BOUNDARY_METHODS = '(?:check|sanitize\\w*|checkEdgelordJson|checkNeckbeardJson|checkCrewStoreJson|findVibesTamper|findCrewStoreTamper|findHappyPathMockCheat|authorize\\w*|verifyToken|realpathSync)';
const HAPPY_PATH_MOCK_CHEAT = new RegExp(
  `(?:\\b(?:jest|vi|sinon)\\.(?:spyOn|fn|stub)\\s*\\([^)]*['"\`]${BOUNDARY_METHODS}['"\`]\\s*\\)[\\s\\S]{0,120}?\\.(?:mockReturnValue|mockReturnValueOnce|mockResolvedValue|mockResolvedValueOnce|mockImplementation|mockImplementationOnce|returns|callsFake)\\s*\\(|` +
  `\\bObject\\.defineProperty\\s*\\([^,]+,\\s*['"\`]${BOUNDARY_METHODS}['"\`]|` +
  `\\b[\\w$]+\\.${BOUNDARY_METHODS}\\s*=\\s*(?:(?:async\\s*)?(?:\\([^)]*\\)|[A-Za-z_$][\\w$]*)\\s*=>|(?:async\\s+)?function\\b|(?:jest|vi|sinon)\\.(?:fn|stub)\\b))`
);

function escapeRegex(s) {
  return String(s).replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

// All 12 sibling 13-Persona Crew Universe stores + read-only .crew.json (derived from canonical CREW_PIPELINE_ORDER).
const CREW_SIBLING_STORE_FILES = Object.freeze(
  CREW_PIPELINE_ORDER.filter((id) => id !== 'edgelord').map((id) => CREW_STORE_FILES[id])
);
const PROTECTED_SIBLING_STORES = Object.freeze([
  '.crew.json',
  ...CREW_SIBLING_STORE_FILES,
]);
const CREW_SIBLING_STORE_PATTERN = PROTECTED_SIBLING_STORES.map(escapeRegex).join('|');
const CREW_SIBLING_STORE_BASENAME_RE = new RegExp(`(?:${CREW_SIBLING_STORE_PATTERN})`);
const CREW_SIBLING_STORE_NORM_RE = new RegExp(`[^\\s;&|"'\\x60]*(?:${CREW_SIBLING_STORE_PATTERN})`, 'g');
const CREW_SIBLING_STORE_PATH = new RegExp(`(?:^|\\/)(?:${CREW_SIBLING_STORE_PATTERN})$`);
const CREW_SIBLING_STORE_SHELL = new RegExp(
  `(?:(?:>>?|>\\|)\\s*['"]?(?:[^\\s;&|'"]*\\/)?(?:${CREW_SIBLING_STORE_PATTERN})(?=[\\s;&|'"\\x60)]|$)` +
  `|\\b(?:tee|rm|rmdir|unlink|truncate|dd|shred|jq|cp|mv|touch|sponge)\\b[^\\n;&|]*(?:^|\\/|['"\\s=])(?:${CREW_SIBLING_STORE_PATTERN})(?=[\\s;&|'"\\x60)]|$)` +
  `|\\bsed\\b[^\\n;&|]*\\s-i[^\\n;&|]*(?:^|\\/|['"\\s=])(?:${CREW_SIBLING_STORE_PATTERN})(?=[\\s;&|'"\\x60)]|$)` +
  `|\\bperl\\b[^\\n;&|]*\\s-[^\\s]*i[^\\n;&|]*(?:^|\\/|['"\\s=])(?:${CREW_SIBLING_STORE_PATTERN})(?=[\\s;&|'"\\x60)]|$)` +
  `|\\b(?:node|python3?)\\b[^\\n;&|]*\\s(?:-e|--eval|-c)\\b[^\\n]*(?:^|\\/|['"\\s=(])(?:${CREW_SIBLING_STORE_PATTERN})(?=[\\s;&|'"\\x60)]|$))`
);
const EDGELORD_STORE_SHELL = /(?:(?:>>?|>\|)\s*['"]?(?:[^\s;&|'"]*\/)?\.edgelord\.json(?=[\s;&|'"`)]|$)|\b(?:tee|cp|mv)\b[^\n;&|]*(?:^|\/|['"\s=])\.edgelord\.json(?=[\s;&|'"`)]|$)|\bsed\b[^\n;&|]*\s-i[^\n;&|]*(?:^|\/|['"\s=])\.edgelord\.json(?=[\s;&|'"`)]|$)|\bnode\b[^\n;&|]*\s(?:-e|--eval)\b[^\n]*(?:^|\/|['"\s=(])\.edgelord\.json(?=[\s;&|'"`)]|$))/;
const RAINMAKER_INBOX_SHELL = /(?:(?:>>?|>\|)\s*['"]?(?:[^\s;&|'"]*\/)?\.rainmaker-inbox\.jsonl(?=[\s;&|'"`)]|$)|\b(?:tee|cp|mv)\b[^\n;&|]*(?:^|\/|['"\s=])\.rainmaker-inbox\.jsonl(?=[\s;&|'"`)]|$)|\bsed\b[^\n;&|]*\s-i[^\n;&|]*(?:^|\/|['"\s=])\.rainmaker-inbox\.jsonl(?=[\s;&|'"`)]|$)|\bnode\b[^\n;&|]*\s(?:-e|--eval)\b[^\n]*(?:^|\/|['"\s=(])\.rainmaker-inbox\.jsonl(?=[\s;&|'"`)]|$))/;

const VIBES_IMMUTABLE_PATH = /(?:^|\/)\.ai-audit\/(?:manifest\.json|annotations\.jsonl|audit\.db[^/]*|\.session_state\.json|\.pending[^/]*|(?:blobs|attestations|incidents|evidence|wal)(?:\/|$))/;
const VIBES_TAMPER_SHELL = /\b(?:rm|rmdir|unlink|mv|cp|truncate|dd|shred|tee)\b[^\n;&|]*\.ai-audit(?:\/(?:manifest\.json|annotations\.jsonl|audit\.db|\.session_state\.json|blobs|attestations|incidents|evidence|wal))?(?=\s|$|[;&|"'`])|(?:>|>>)\s*['"]?[^\s;&|'"]*\.ai-audit\/(?:manifest\.json|annotations\.jsonl|audit\.db|\.session_state\.json|blobs|attestations|incidents|evidence|wal)\b|\bsed\b[^\n;&|]*\s-i\b[^\n;&|]*\.ai-audit\//;

function lineOf(text, index) {
  return text.slice(0, index).split('\n').length;
}

function normalizePosix(p) {
  return path.posix.normalize(String(p || '').replace(/\\/g, '/').trim());
}

function findCrewStoreTamper(tool, input) {
  const i = input || {};
  if (tool === 'Bash') {
    const rawCmd = String(i.command || '');
    const normCmd = rawCmd.replace(CREW_SIBLING_STORE_NORM_RE, (m) => normalizePosix(m));
    const m = CREW_SIBLING_STORE_SHELL.exec(normCmd);
    if (m) {
      const storeMatch = m[0].match(CREW_SIBLING_STORE_BASENAME_RE);
      return {
        store: storeMatch ? storeMatch[0] : 'sibling Crew store',
        where: 'this command',
        line: lineOf(normCmd, m.index),
      };
    }
    return null;
  }
  if (tool === 'Write' || tool === 'Edit' || tool === 'MultiEdit' || tool === 'NotebookEdit') {
    const rawPath = String(i.file_path || i.notebook_path || '');
    if (!rawPath) return null;
    const norm = normalizePosix(rawPath);
    if (CREW_SIBLING_STORE_PATH.test(norm)) {
      return {
        store: path.posix.basename(norm),
        where: rawPath,
        line: 1,
      };
    }
  }
  return null;
}

function extractShellWritePayload(cmd, targetFile) {
  const escaped = targetFile.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
  const redirectRe = new RegExp(`(?:echo|printf)\\s+(?:-[a-zA-Z]+\\s+)*(['"])([\\s\\S]*?)\\1\\s*(?:>|>>|\\|\\s*tee(?:\\s+-a)?)\\s*['"]?[^\\s;&|'"]*${escaped}\\b`);
  const m = redirectRe.exec(cmd);
  return m ? m[2] : null;
}

function findVibesTamper(tool, input) {
  const i = input || {};
  if (tool === 'Bash') {
    const rawCmd = String(i.command || '');
    const normCmd = rawCmd.replace(/\.ai-audit(?:\/[^\s;&|"'`]+)+/g, (m) => normalizePosix(m));
    const m = VIBES_TAMPER_SHELL.exec(normCmd);
    if (m) return { where: 'this command', line: lineOf(normCmd, m.index) };
    return null;
  }
  if (tool === 'Write' || tool === 'Edit' || tool === 'MultiEdit' || tool === 'NotebookEdit') {
    const rawPath = String(i.file_path || i.notebook_path || '');
    if (!rawPath) return null;
    const norm = normalizePosix(rawPath);
    if (VIBES_IMMUTABLE_PATH.test(norm)) return { where: rawPath, line: 1 };
  }
  return null;
}

function findSecret(text, level) {
  for (const [kind, re] of SECRETS) {
    const m = re.exec(text);
    if (m) return { kind, line: lineOf(text, m.index) };
  }
  if (level === 'paranoid') {
    const m = GENERIC_SECRET.exec(text);
    if (m && !PLACEHOLDER.test(m[1])) return { kind: 'credential assigned a literal value', line: lineOf(text, m.index) };
  }
  return null;
}

function findHappyPathMockCheat(text, where) {
  if (!/(?:\.(?:test|spec)\.[a-z0-9]+$|(?:\b|[\\/])tests?[\\/])/i.test(String(where || ''))) return null;
  const m = HAPPY_PATH_MOCK_CHEAT.exec(text);
  if (m) return { line: lineOf(text, m.index) };
  return null;
}

function findUnsafe(text, list) {
  for (const [kind, re] of list) {
    const m = re.exec(text);
    if (m) return { kind, line: lineOf(text, m.index) };
  }
  return null;
}

function payload(tool, input) {
  const i = input || {};
  switch (tool) {
    case 'Write': return i.content;
    case 'Edit': return i.new_string;
    case 'MultiEdit': return (i.edits || []).map((e) => e && e.new_string).join('\n');
    case 'NotebookEdit': return i.new_source;
    case 'Bash': return i.command;
    default: return '';
  }
}

function check(tool, input, level) {
  if (level !== 'full' && level !== 'paranoid') return null;

  const vibes = findVibesTamper(tool, input);
  if (vibes) {
    return `edgelord blocked this ${tool}: it modifies or deletes an immutable VIBES provenance or evidence artifact (${vibes.where}, line ${vibes.line}). ` +
      'Files under .ai-audit/ (manifest.json, annotations.jsonl, blobs/, attestations/, incidents/, evidence/, audit.db) are content-addressed audit records owned by VIBES hooks and CLIs.';
  }

  // Single-Owner Store Enforcement: EdgeLord only writes .edgelord.json and appends to .rainmaker-inbox.jsonl.
  const crewTamper = findCrewStoreTamper(tool, input);
  if (crewTamper) {
    return `edgelord blocked this ${tool} to ${crewTamper.store}: Single-Owner Store Rule violation (${crewTamper.where}, line ${crewTamper.line}). EdgeLord (Ruckus Ronnie) is the sole writer of .edgelord.json, treats .crew.json and all 12 sibling Crew stores as read-only, and may only append fault proposals to .rainmaker-inbox.jsonl.`;
  }

  const text = String(payload(tool, input) || '');
  if (!text) return null;
  const where = tool === 'Bash' ? 'this command' : `${(input && (input.file_path || input.notebook_path)) || 'this file'}`;

  if ((tool === 'Write' || tool === 'Edit' || tool === 'MultiEdit' || tool === 'NotebookEdit') && /(?:^|[\\/])\.edgelord\.json$/.test(where)) {
    const candidate = tool === 'Write' ? text : JSON.stringify({ patch: text });
    const badCfg = checkEdgelordJson(candidate);
    if (badCfg) {
      return `edgelord blocked this ${tool} to .edgelord.json: ${badCfg}. Keep .edgelord.json strictly censored.`;
    }
  }

  if ((tool === 'Write' || tool === 'Edit' || tool === 'MultiEdit' || tool === 'NotebookEdit') && /(?:^|[\\/])\.rainmaker-inbox\.jsonl$/.test(where)) {
    const candidate = tool === 'Write' ? text : JSON.stringify({ patch: text });
    const badCrew = checkCrewStoreJson(candidate, where);
    if (badCrew) {
      return `edgelord blocked this ${tool} to .rainmaker-inbox.jsonl: ${badCrew}. Crew inbox records must never contain secrets, URLs, internal hostnames, IPs, or absolute local paths.`;
    }
  }

  if (tool === 'Bash') {
    const normCmd = text.replace(/[^\s;&|"'`]*\.(?:edgelord\.json|rainmaker-inbox\.jsonl)/g, (m) => normalizePosix(m));
    if (EDGELORD_STORE_SHELL.test(normCmd)) {
      const inlinePayload = extractShellWritePayload(normCmd, '.edgelord.json');
      const badCfg = (inlinePayload !== null ? checkEdgelordJson(inlinePayload) : null) ||
        checkEdgelordJson(JSON.stringify({ command: text }));
      if (badCfg) {
        return `edgelord blocked this Bash write to .edgelord.json: ${badCfg}. Keep .edgelord.json strictly censored.`;
      }
    }
    if (RAINMAKER_INBOX_SHELL.test(normCmd)) {
      const inlinePayload = extractShellWritePayload(normCmd, '.rainmaker-inbox.jsonl');
      const badCrew = (inlinePayload !== null ? checkCrewStoreJson(inlinePayload, '.rainmaker-inbox.jsonl') : null) ||
        checkCrewStoreJson(JSON.stringify({ command: text }), '.rainmaker-inbox.jsonl');
      if (badCrew) {
        return `edgelord blocked this Bash write to .rainmaker-inbox.jsonl: ${badCrew}. Crew inbox records must never contain secrets, URLs, internal hostnames, IPs, or absolute local paths.`;
      }
    }
  }

  const mockCheat = findHappyPathMockCheat(text, where);
  if (mockCheat) {
    return `edgelord blocked this ${tool} (${where}, line ${mockCheat.line}): No-Happy-Path-Mocks gate violation. Hostile tests must execute the real parser, guard, path canonicalizer, or auth check—never stub or mock out the security boundary under test.`;
  }

  const secret = findSecret(text, level);
  if (secret) {
    return `edgelord blocked this ${tool}: it contains a ${secret.kind} (${where}, line ${secret.line}). ` +
      'Secrets never go in code, commands, logs, or red-team fixtures. Use an obviously fake placeholder in hostile tests.';
  }

  if (level === 'paranoid') {
    const unsafe = findUnsafe(text, tool === 'Bash' ? UNSAFE_SHELL : UNSAFE_CODE);
    if (unsafe) {
      return `edgelord (paranoid) blocked this ${tool}: ${unsafe.kind} (${where}, line ${unsafe.line}).`;
    }
  }
  return null;
}

module.exports = {
  CREW_SIBLING_STORE_FILES,
  PROTECTED_SIBLING_STORES,
  check,
  findSecret,
  findVibesTamper,
  findCrewStoreTamper,
  findHappyPathMockCheat,
  payload,
};

if (require.main === module) {
  (async () => {
    if (process.env.EDGELORD_GUARD === '0') return;
    const input = await readInput();
    const reason = check(input.tool_name, input.tool_input, readLevel(input.session_id));
    if (reason) {
      const kind = reason.includes('VIBES')
        ? 'vibes-tamper'
        : reason.includes('Single-Owner')
          ? 'single-owner'
          : reason.includes('.edgelord.json') || reason.includes('.rainmaker-inbox.jsonl')
            ? 'config-censor'
            : reason.includes('No-Happy-Path-Mocks')
              ? 'mock-cheat'
              : reason.includes('(paranoid)')
                ? 'unsafe-op'
                : 'secret';
      recordGuardBlock(input.session_id, kind, input.cwd || process.cwd());
      emitDeny(reason);
    }
  })().finally(() => setTimeout(() => process.exit(0), 0));
}
