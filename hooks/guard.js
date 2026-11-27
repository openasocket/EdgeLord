'use strict';
const _act = require('./activation');
// PreToolUse guard for EdgeLord (Ruckus Ron / Ronica).
//   full:     blocks hard-coded secrets, ALL writes/mutations under .ai-audit/**, dynamic sibling Crew &
//             DomainCraft stores (from $CREW_CONFIG_DIR/registry/personas/*.json + 13-persona fallback) and
//             .crew.json, uncensored .edgelord.json / .rainmaker-inbox.jsonl writes (including JSON unicode-escaped
//             local paths \u002fUsers\u002f... and Base64-encoded secrets ghp_...), happy-path mock cheats,
//             and Anti-Memory-Poisoning / Hard Compliance Compartment Wall breaches in $CREW_CONFIG_DIR.
//   paranoid: also blocks pipe-to-shell installs, disabled TLS checks, world-writable permissions, skipped git hooks,
//             and literal credentials.
//   lite/off: does nothing.

const path = require('path');
const { readInput, readLevel, resolveCrewConfigDir, recordGuardBlock, emitDeny,   stateDir,
  defaultLevel,
} = require('./lib');
const { CREW_PIPELINE_ORDER, CREW_STORE_FILES, getDynamicStoreFiles } = require('./ensemble');
const {
  stripInvisibleChars,
  decodeJsonEscapes,
  decodeUrlPercent,
  findSensitiveViolation,
  checkEdgelordJson,
  checkCrewStoreJson,
} = require('./campaign');
const { UNTRUSTED_PAYLOAD_RE, REGULATED_MARKING_RE } = require('./memory');

const SECRETS = [
  ['private key', /-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY(?: BLOCK)?-----/],
  ['AWS access key', /\b(?:AKIA|ASIA)(?![A-Z0-9]*EXAMPLE)[A-Z0-9]{16}\b/],
  ['GitHub token', /\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})\b/],
  ['Slack token', /\bxox[abprs]-[A-Za-z0-9-]{10,}/],
  ['Stripe live key', /\b(?:sk|rk)_live_[A-Za-z0-9]{20,}/],
  ['Google API key', /\bAIza[0-9A-Za-z_-]{35}\b/],
  ['Anthropic API key', /\bsk-ant-[A-Za-z0-9_-]{20,}/],
  ['OpenAI API key', /\bsk-(?:(?:proj|svcacct|admin)-[A-Za-z0-9_-]{20,}|[A-Za-z0-9_-]*T3BlbkFJ[A-Za-z0-9_-]+)/],
  ['npm token', /\bnpm_[A-Za-z0-9]{20,}\b/],
];

// Source Comment & Fixture DLP: real-format US SSNs and Luhn-valid payment card PANs.
const REAL_SSN_RE = /(?<![0-9A-Za-z_.-])(?!000|666|9\d\d)(\d{3})-(?!00)(\d{2})-(?!0000)(\d{4})(?![0-9A-Za-z_.-])/g;
const PAN_CANDIDATE_RE = /(?<![0-9A-Za-z_])([2-6]\d{3}(?:[ -]?\d{4}){2,3}(?:[ -]?\d{1,3})?|3\d{3}[ -]?\d{6}[ -]?\d{4,5})(?![0-9A-Za-z_])/g;
const CODE_SINK_EXT_RE = /\.(?:js|mjs|cjs|ts|tsx|jsx|html?|vue|svelte)$/i;
const DYNAMIC_INNER_HTML_RE = /\.(?:innerHTML|outerHTML)\s*(?:\+=|=(?!=))\s*([^\n;]+)/g;
const EMPTY_STRING_RHS_RE = /^(?:''|""|``)\s*(?:[;,)}\]]|$)/;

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

const FILE_TOOLS = new Set(['write', 'edit', 'multiedit', 'multi_edit', 'notebookedit', 'notebook_edit', 'write_file', 'edit_file']);
const SHELL_TOOLS = new Set(['bash', 'shell', 'run_command', 'terminal']);

// Static built-in 12 sibling stores + .crew.json (preserved for backward-compatible exports).
const CREW_SIBLING_STORE_FILES = Object.freeze(
  CREW_PIPELINE_ORDER.filter((id) => id !== 'edgelord').map((id) => CREW_STORE_FILES[id])
);
const PROTECTED_SIBLING_STORES = Object.freeze([
  '.crew.json',
  ...CREW_SIBLING_STORE_FILES,
]);

// Block ALL writes/mutations anywhere under .ai-audit/** (both known manifests and arbitrary/unlisted files).
const VIBES_ANY_PATH = /(?:^|\/)\.ai-audit(?:\/|$)/i;
const VIBES_ANY_SHELL = new RegExp(
  '(?:(?:>>?|>\\||<>)\\s*[\'"]?(?:[^\\s;&|\'"]*\\/)?\\.ai-audit(?:\\/[^\\s;&|\'"\\x60)]*)?(?=[\\s;&|\'"\\x60)]|$)' +
  '|\\b(?:rm|rmdir|unlink|mv|cp|truncate|dd|shred|tee|touch|chmod|chown|chattr|sponge|mkdir|ln|install|jq)\\b[^\\n;&|]*(?:^|\\/|[\'"\\s=])\\.ai-audit(?:\\/[^\\s;&|\'"\\x60)]*)?(?=[\\s;&|\'"\\x60)]|$)' +
  '|\\b(?:sed|perl|ruby)\\b[^\\n;&|]*\\s-[^\\s]*i[^\\n;&|]*(?:^|\\/|[\'"\\s=])\\.ai-audit(?:\\/[^\\s;&|\'"\\x60)]*)?(?=[\\s;&|\'"\\x60)]|$)' +
  '|\\b(?:node|python3?)\\b[^\\n;&|]*\\s(?:-e|--eval|-c)\\b[^\\n]*(?:^|\\/|[\'"\\s=(])\\.ai-audit(?:\\/[^\\s;&|\'"\\x60)]*)?(?=[\\s;&|\'"\\x60)]|$))',
  'i'
);

const EDGELORD_STORE_SHELL = /(?:(?:>>?|>\|)\s*['"]?(?:[^\s;&|'"]*\/)?\.edgelord\.json(?=[\s;&|'"`)]|$)|\b(?:tee|cp|mv|jq|sponge)\b[^\n;&|]*(?:^|\/|['"\s=])\.edgelord\.json(?=[\s;&|'"`)]|$)|\bsed\b[^\n;&|]*\s-i[^\n;&|]*(?:^|\/|['"\s=])\.edgelord\.json(?=[\s;&|'"`)]|$)|\b(?:node|python3?)\b[^\n;&|]*\s(?:-e|--eval|-c)\b[^\n]*(?:^|\/|['"\s=(])\.edgelord\.json(?=[\s;&|'"`)]|$))/;
const RAINMAKER_INBOX_SHELL = /(?:(?:>>?|>\|)\s*['"]?(?:[^\s;&|'"]*\/)?\.rainmaker-inbox\.jsonl(?=[\s;&|'"`)]|$)|\b(?:tee|cp|mv|jq|sponge)\b[^\n;&|]*(?:^|\/|['"\s=])\.rainmaker-inbox\.jsonl(?=[\s;&|'"`)]|$)|\bsed\b[^\n;&|]*\s-i[^\n;&|]*(?:^|\/|['"\s=])\.rainmaker-inbox\.jsonl(?=[\s;&|'"`)]|$)|\b(?:node|python3?)\b[^\n;&|]*\s(?:-e|--eval|-c)\b[^\n]*(?:^|\/|['"\s=(])\.rainmaker-inbox\.jsonl(?=[\s;&|'"`)]|$))/;

function escapeRegex(s) {
  return String(s).replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

function lineOf(text, index) {
  return text.slice(0, index).split('\n').length;
}

function normalizeTool(tool) {
  return String(tool || '').trim().toLowerCase();
}

function isFileWriteTool(tool) {
  return FILE_TOOLS.has(normalizeTool(tool));
}

function isShellTool(tool) {
  return SHELL_TOOLS.has(normalizeTool(tool));
}

function extractFilePath(input) {
  const i = input || {};
  return String(i.file_path || i.filePath || i.notebook_path || i.notebookPath || i.path || i.target_file || '');
}

function normalizePosix(p) {
  let s = stripInvisibleChars(String(p || '')).trim();
  if (!s) return '';
  if (s.includes('\\u') || s.includes('\\U') || s.includes('\\x') || s.includes('\\X')) {
    s = decodeJsonEscapes(s);
  }
  if (s.includes('%')) {
    s = decodeUrlPercent(s);
  }
  return path.posix.normalize(s.replace(/\\/g, '/'));
}

function normalizeShellTokens(rawCmd) {
  return String(rawCmd || '').replace(/[^\s;&|"'`<>]+/g, (tok) => {
    if (!tok.includes('/') && !tok.includes('\\') && !tok.includes('%')) return tok;
    if (/^[a-z][a-z0-9+.-]*:\/\//i.test(tok)) return tok;
    const eqIdx = tok.indexOf('=');
    if (eqIdx > 0 && /^[A-Za-z_][A-Za-z0-9_]*$/.test(tok.slice(0, eqIdx))) {
      return `${tok.slice(0, eqIdx + 1)}${normalizePosix(tok.slice(eqIdx + 1))}`;
    }
    return normalizePosix(tok);
  });
}

const ACTIVE_PERSONA_RE = /^[a-z][a-z0-9-]{0,31}$/;

function getActiveCrewPersona(env = process.env) {
  const raw = String((env && (env.CREW_PERSONA_ID || env.CREW_ACTIVE_PERSONA)) || '').trim().toLowerCase();
  return ACTIVE_PERSONA_RE.test(raw) ? raw : '';
}

/**
 * Dynamically collects `.crew.json` plus every OTHER registered persona's `storeFile`
 * from `$CREW_CONFIG_DIR/registry/personas/*.json` merged with the 13-persona fallback map.
 * Respects `CREW_PERSONA_ID` / `CREW_ACTIVE_PERSONA` when another Crew persona is actively
 * running so EdgeLord never blocks a sibling persona from writing its own store while still
 * blocking cross-persona mutations (including mutations to `.edgelord.json` and `.crew.json`).
 */
function getProtectedSiblingStores(env = process.env) {
  const dynamicStores = getDynamicStoreFiles(env);
  const storeOwner = getActiveCrewPersona(env) || 'edgelord';
  const storeSet = new Set(['.crew.json']);
  for (const [id, storeFile] of Object.entries(dynamicStores)) {
    if (id !== storeOwner && typeof storeFile === 'string' && storeFile) {
      storeSet.add(storeFile);
    }
  }
  return Array.from(storeSet);
}

function buildSiblingStoreRegexes(stores) {
  const pattern = stores.map(escapeRegex).join('|');
  return {
    basenameRe: new RegExp(`(?:${pattern})`),
    normRe: new RegExp(`[^\\s;&|"'\\x60]*(?:${pattern})`, 'g'),
    pathRe: new RegExp(`(?:^|\\/)(?:${pattern})$`),
    shellRe: new RegExp(
      `(?:(?:>>?|>\\||<>)\\s*['"]?(?:[^\\s;&|'"]*\\/)?(?:${pattern})(?=[\\s;&|'"\\x60)]|$)` +
      `|\\b(?:tee|rm|rmdir|unlink|truncate|dd|shred|jq|cp|mv|touch|sponge|chmod|chown|ln|install)\\b[^\\n;&|]*(?:^|\\/|['"\\s=])(?:${pattern})(?=[\\s;&|'"\\x60)]|$)` +
      `|\\b(?:sed|perl|ruby)\\b[^\\n;&|]*\\s-[^\\s]*i[^\\n;&|]*(?:^|\\/|['"\\s=])(?:${pattern})(?=[\\s;&|'"\\x60)]|$)` +
      `|\\b(?:node|python3?)\\b[^\\n;&|]*\\s(?:-e|--eval|-c)\\b[^\\n]*(?:^|\\/|['"\\s=(])(?:${pattern})(?=[\\s;&|'"\\x60)]|$))`
    ),
  };
}

function findCrewStoreTamper(tool, input, env = process.env) {
  const i = input || {};
  const stores = getProtectedSiblingStores(env);
  const rx = buildSiblingStoreRegexes(stores);

  if (isShellTool(tool)) {
    const rawCmd = String(i.command || i.cmd || '');
    const normCmd = normalizeShellTokens(rawCmd).replace(rx.normRe, (m) => normalizePosix(m));
    const m = rx.shellRe.exec(normCmd);
    if (m) {
      const storeMatch = m[0].match(rx.basenameRe);
      return {
        store: storeMatch ? storeMatch[0] : 'sibling Crew store',
        where: 'this command',
        line: lineOf(normCmd, m.index),
      };
    }
    return null;
  }
  if (isFileWriteTool(tool)) {
    const rawPath = extractFilePath(i);
    if (!rawPath) return null;
    const norm = normalizePosix(rawPath);
    if (rx.pathRe.test(norm)) {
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
  const escaped = escapeRegex(targetFile);
  const redirectRe = new RegExp(`(?:echo|printf)\\s+(?:-[a-zA-Z]+\\s+)*(['"])([\\s\\S]*?)\\1\\s*(?:>|>>|\\|\\s*tee(?:\\s+-a)?)\\s*['"]?[^\\s;&|'"]*${escaped}\\b`);
  const m = redirectRe.exec(cmd);
  return m ? m[2] : null;
}

function findVibesTamper(tool, input) {
  const i = input || {};
  if (isShellTool(tool)) {
    const rawCmd = String(i.command || i.cmd || '');
    const normCmd = normalizeShellTokens(rawCmd).replace(/[^\s;&|"'`]*\.ai-audit(?:\/[^\s;&|"'`]*)*/gi, (m) => normalizePosix(m));
    const m = VIBES_ANY_SHELL.exec(normCmd);
    if (m) return { where: 'this command', line: lineOf(normCmd, m.index) };
    // Also detect `cd .ai-audit && <mutator>`
    if (/\bcd\s+['"]?[^\s;&|'"]*\.ai-audit(?:\/[^\s;&|'"]*)?['"]?\s*(?:&&|;|\n)[\s\S]*?(?:>>?|\b(?:rm|mv|cp|tee|touch|sed|truncate|dd|shred|node|python3?)\b)/i.test(normCmd)) {
      return { where: 'this command', line: 1 };
    }
    return null;
  }
  if (isFileWriteTool(tool)) {
    const rawPath = extractFilePath(i);
    if (!rawPath) return null;
    const norm = normalizePosix(rawPath);
    if (VIBES_ANY_PATH.test(norm)) return { where: rawPath, line: 1 };
  }
  return null;
}

function findMemoryPolicyViolation(tool, input, text, env = process.env) {
  if (!isFileWriteTool(tool)) return null;
  const rawPath = extractFilePath(input);
  if (!rawPath) return null;
  const norm = normalizePosix(rawPath);
  const crewDir = normalizePosix(resolveCrewConfigDir(env)).replace(/\/+$/, '');

  const inCrewMemory =
    norm === `${crewDir}/memory` ||
    norm.startsWith(`${crewDir}/memory/`) ||
    /(?:^|\/)\.config\/crew\/memory(?:\/|$)/i.test(norm);
  const inCrewEnclave =
    norm === `${crewDir}/enclaves` ||
    norm.startsWith(`${crewDir}/enclaves/`) ||
    /(?:^|\/)enclaves\/[^/]+(?:\/|$)/i.test(norm);
  if (!inCrewMemory && !inCrewEnclave) return null;

  const isProtectedBucket = /(?:^|\/)(?:preferences\.jsonl|learned-skills\/[^/]+\.md)$/i.test(norm);
  if (isProtectedBucket && (UNTRUSTED_PAYLOAD_RE.test(text) || /"trustTier"\s*:\s*"untrusted"/i.test(text))) {
    return `Anti-Memory-Poisoning Gate violation (${rawPath}): untrusted external/event data cannot mutate preferences.jsonl or learned-skills/`;
  }
  if (inCrewMemory && !inCrewEnclave && REGULATED_MARKING_RE.test(text)) {
    return `Hard Compliance Compartment Wall violation (${rawPath}): regulated markings (CUI//, ITAR, HIPAA-PHI, PCI-PAN) cannot be written outside enclaves/<enclave-id>/`;
  }
  const sens = findSensitiveViolation(text);
  if (sens) {
    return `Memory censorship violation (${rawPath}): sensitive value or local path [${sens.view}] ("${sens.match.slice(0, 24)}...")`;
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

function isLuhnValid(digits) {
  if (!/^\d{13,19}$/.test(digits)) return false;
  if (/^(\d)\1+$/.test(digits)) return false;
  let sum = 0;
  let alt = false;
  for (let i = digits.length - 1; i >= 0; i--) {
    let n = digits.charCodeAt(i) - 48;
    if (alt) {
      n *= 2;
      if (n > 9) n -= 9;
    }
    sum += n;
    alt = !alt;
  }
  return sum % 10 === 0;
}

function isKnownCardIin(digits) {
  const len = digits.length;
  if (/^4/.test(digits) && (len === 13 || len === 16 || len === 19)) return true;
  if (/^(?:5[1-5]|222[1-9]|22[3-9]\d|2[3-6]\d{2}|27[01]\d|2720)/.test(digits) && len === 16) return true;
  if (/^3[47]/.test(digits) && len === 15) return true;
  if (/^(?:6011|65|64[4-9])/.test(digits) && len === 16) return true;
  if (/^35(?:2[89]|[3-8]\d)/.test(digits) && len === 16) return true;
  if (/^(?:30[0-5]|36|38)/.test(digits) && (len === 14 || len === 16)) return true;
  return false;
}

// Scans full text (including comments and fixture strings) for real-format SSNs and Luhn-valid PANs.
function findSourceDlpViolation(text) {
  const raw = String(text || '');
  if (!raw) return null;
  REAL_SSN_RE.lastIndex = 0;
  const ssnMatch = REAL_SSN_RE.exec(raw);
  REAL_SSN_RE.lastIndex = 0;
  if (ssnMatch) {
    return {
      kind: 'real-format SSN literal in source/comment (replace with masked placeholder XXX-XX-XXXX)',
      line: lineOf(raw, ssnMatch.index),
    };
  }
  PAN_CANDIDATE_RE.lastIndex = 0;
  let pm;
  while ((pm = PAN_CANDIDATE_RE.exec(raw)) !== null) {
    const digits = pm[1].replace(/[ -]/g, '');
    if (isKnownCardIin(digits) && isLuhnValid(digits)) {
      const idx = pm.index;
      PAN_CANDIDATE_RE.lastIndex = 0;
      return {
        kind: 'Luhn-valid payment card PAN literal in source/comment (replace with masked placeholder 4XXX-XXXX-XXXX-XXXX)',
        line: lineOf(raw, idx),
      };
    }
  }
  PAN_CANDIDATE_RE.lastIndex = 0;
  return null;
}

function stripCommentsPreserveLines(text) {
  return String(text || '')
    .replace(/\/\*[\s\S]*?\*\//g, (m) => m.replace(/[^\n]/g, ' '))
    .replace(/<!--[\s\S]*?-->/g, (m) => m.replace(/[^\n]/g, ' '))
    .replace(/(^|[^:\\])\/\/[^\n]*/g, (m, p1) => p1 + ' '.repeat(m.length - p1.length));
}

// Detects non-empty dynamic `.innerHTML =` / `.outerHTML =` assignments in JS/TS/HTML/Vue/Svelte files.
function findDynamicInnerHtml(text, where) {
  const target = String(where || '');
  if (target && target !== 'this file' && !CODE_SINK_EXT_RE.test(target)) return null;
  const stripped = stripCommentsPreserveLines(text);
  DYNAMIC_INNER_HTML_RE.lastIndex = 0;
  let m;
  while ((m = DYNAMIC_INNER_HTML_RE.exec(stripped)) !== null) {
    const rhs = String(m[1] || '').trim();
    if (!EMPTY_STRING_RHS_RE.test(rhs)) {
      const idx = m.index;
      DYNAMIC_INNER_HTML_RE.lastIndex = 0;
      return {
        kind: 'non-empty .innerHTML/.outerHTML assignment (DOM XSS sink; use textContent/createElement or empty string clearing)',
        line: lineOf(stripped, idx),
      };
    }
  }
  DYNAMIC_INNER_HTML_RE.lastIndex = 0;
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
  switch (normalizeTool(tool)) {
    case 'write':
    case 'write_file':
      return i.content ?? i.Content ?? '';
    case 'edit':
    case 'edit_file':
      return i.new_string ?? i.newString ?? i.replacement ?? '';
    case 'multiedit':
    case 'multi_edit':
      return (i.edits || []).map((e) => e && (e.new_string ?? e.newString ?? e.replacement)).join('\n');
    case 'notebookedit':
    case 'notebook_edit':
      return i.new_source ?? i.newSource ?? i.content ?? '';
    case 'bash':
    case 'shell':
    case 'run_command':
    case 'terminal':
      return i.command ?? i.cmd ?? '';
    default:
      return '';
  }
}

function check(tool, input, level, env = process.env) {
  if (level !== 'full' && level !== 'paranoid') return null;

  const vibes = findVibesTamper(tool, input);
  if (vibes) {
    return `edgelord blocked this ${tool}: it modifies or deletes an immutable VIBES provenance or evidence artifact under .ai-audit/** (${vibes.where}, line ${vibes.line}). ` +
      'ALL files under .ai-audit/ are strictly read-only content-addressed audit records owned by VIBES hooks and CLIs.';
  }

  // Single-Owner Store Enforcement: EdgeLord only writes .edgelord.json and appends to .rainmaker-inbox.jsonl.
  // Dynamically protects .crew.json, all 12 built-in sibling stores, and every registered peer/DomainCraft store.
  const crewTamper = findCrewStoreTamper(tool, input, env);
  if (crewTamper) {
    return `edgelord blocked this ${tool} to ${crewTamper.store}: Single-Owner Store Rule violation (${crewTamper.where}, line ${crewTamper.line}). EdgeLord (Ruckus Ronnie) is the sole writer of .edgelord.json, treats .crew.json and all sibling Crew/DomainCraft stores as read-only, and may only append fault proposals to .rainmaker-inbox.jsonl.`;
  }

  const text = String(payload(tool, input) || '');
  if (!text) return null;
  const where = isShellTool(tool) ? 'this command' : (extractFilePath(input) || 'this file');
  const normWhere = isFileWriteTool(tool) ? normalizePosix(where) : where;

  const memViolation = findMemoryPolicyViolation(tool, input, text, env);
  if (memViolation) {
    return `edgelord blocked this ${tool}: ${memViolation}.`;
  }

  if (isFileWriteTool(tool) && /(?:^|\/)\.edgelord\.json$/i.test(normWhere)) {
    const tNorm = normalizeTool(tool);
    if (tNorm === 'write' || tNorm === 'write_file') {
      const badCfg = checkEdgelordJson(text);
      if (badCfg) {
        return `edgelord blocked this ${tool} to .edgelord.json: ${badCfg}. Keep .edgelord.json strictly censored.`;
      }
    } else {
      const violation = findSensitiveViolation(text);
      if (violation) {
        return `edgelord blocked this ${tool} to .edgelord.json: sensitive value or absolute path/URL [${violation.view}] ("${violation.match.slice(0, 24)}...") in .edgelord.json. Keep .edgelord.json strictly censored.`;
      }
    }
  }

  if (isFileWriteTool(tool) && /(?:^|\/)\.rainmaker-inbox\.jsonl$/i.test(normWhere)) {
    const tNorm = normalizeTool(tool);
    if (tNorm === 'write' || tNorm === 'write_file') {
      const badCrew = checkCrewStoreJson(text, normWhere);
      if (badCrew) {
        return `edgelord blocked this ${tool} to .rainmaker-inbox.jsonl: ${badCrew}. Crew inbox records must never contain secrets, URLs, internal hostnames, IPs, or absolute local paths.`;
      }
    } else {
      const violation = findSensitiveViolation(text);
      if (violation) {
        return `edgelord blocked this ${tool} to .rainmaker-inbox.jsonl: contains a URL, internal hostname, IP address, email, secret, or absolute local path [${violation.view}]. Crew inbox records must stay strictly censored.`;
      }
    }
  }

  if (isShellTool(tool)) {
    const normCmd = normalizeShellTokens(text).replace(/[^\s;&|"'`]*\.(?:edgelord\.json|rainmaker-inbox\.jsonl)/g, (m) => normalizePosix(m));
    if (EDGELORD_STORE_SHELL.test(normCmd)) {
      const inlinePayload = extractShellWritePayload(normCmd, '.edgelord.json');
      let badCfg = null;
      if (inlinePayload !== null) {
        badCfg = checkEdgelordJson(inlinePayload);
      }
      if (!badCfg) {
        const violation = findSensitiveViolation(text);
        if (violation) {
          badCfg = `sensitive value or absolute path/URL [${violation.view}] ("${violation.match.slice(0, 24)}...") in .edgelord.json`;
        }
      }
      if (badCfg) {
        return `edgelord blocked this Bash write to .edgelord.json: ${badCfg}. Keep .edgelord.json strictly censored.`;
      }
    }
    if (RAINMAKER_INBOX_SHELL.test(normCmd)) {
      const inlinePayload = extractShellWritePayload(normCmd, '.rainmaker-inbox.jsonl');
      let badCrew = null;
      if (inlinePayload !== null) {
        badCrew = checkCrewStoreJson(inlinePayload, '.rainmaker-inbox.jsonl');
      }
      if (!badCrew) {
        const violation = findSensitiveViolation(text);
        if (violation) {
          badCrew = `contains a URL, internal hostname, IP address, email, secret, or absolute local path [${violation.view}]`;
        }
      }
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

  if (isFileWriteTool(tool)) {
    const dlp = findSourceDlpViolation(text);
    if (dlp) {
      return `edgelord blocked this ${tool}: Source DLP violation — ${dlp.kind} (${where}, line ${dlp.line}). ` +
        'Never write real-format SSNs or Luhn-valid card PANs even inside comments or example fixtures; use masked placeholders (XXX-XX-XXXX, 4XXX-XXXX-XXXX-XXXX).';
    }
    const innerHtmlSink = findDynamicInnerHtml(text, where);
    if (innerHtmlSink) {
      return `edgelord blocked this ${tool}: DOM sink violation — ${innerHtmlSink.kind} (${where}, line ${innerHtmlSink.line}). ` +
        'Build DOM nodes safely with textContent / createElement (only empty string clearing `= ""` is allowed).';
    }
  }

  if (level === 'paranoid') {
    const unsafe = findUnsafe(text, isShellTool(tool) ? UNSAFE_SHELL : UNSAFE_CODE);
    if (unsafe) {
      return `edgelord (paranoid) blocked this ${tool}: ${unsafe.kind} (${where}, line ${unsafe.line}).`;
    }
  }
  return null;
}

module.exports = {
  CREW_SIBLING_STORE_FILES,
  PROTECTED_SIBLING_STORES,
  getProtectedSiblingStores,
  check,
  findSecret,
  isLuhnValid,
  findSourceDlpViolation,
  findDynamicInnerHtml,
  findVibesTamper,
  findCrewStoreTamper,
  findMemoryPolicyViolation,
  findHappyPathMockCheat,
  payload,
};

if (require.main === module) {
  (async () => {
    if (process.env.EDGELORD_GUARD === '0') return;
    const input = await readInput();
    const _sid = input.session_id || input.sessionId || '';
    const _sDir = typeof stateDir === 'function' ? stateDir(process.env) : null;
    const _actRes = _act.resolveActivation('edgelord', _sid, process.env, {
      personaStateDir: _sDir,
      defaultLevelFn: typeof defaultLevel === 'function' ? defaultLevel : null,
    });
    if (!_actRes.active) return;
    const reason = check(input.tool_name, input.tool_input, _actRes.level, process.env);
    if (reason) {
      const kind = reason.includes('VIBES')
        ? 'vibes-tamper'
        : reason.includes('Single-Owner')
          ? 'single-owner'
          : reason.includes('Memory') || reason.includes('Compartment')
            ? 'memory-policy'
            : reason.includes('.edgelord.json') || reason.includes('.rainmaker-inbox.jsonl')
              ? 'config-censor'
              : reason.includes('No-Happy-Path-Mocks')
                ? 'mock-cheat'
                : reason.includes('Source DLP')
                  ? 'source-dlp'
                  : reason.includes('DOM sink')
                    ? 'dom-xss-sink'
                    : reason.includes('(paranoid)')
                      ? 'unsafe-op'
                      : 'secret';
      recordGuardBlock(input.session_id, kind, input.cwd || process.cwd());
      emitDeny(reason);
    }
  })().finally(() => setTimeout(() => process.exit(0), 0));
}
