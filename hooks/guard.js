'use strict';
const _act = require('./activation');
// PreToolUse guard for EdgeLord (Ruckus Ron / Ronica).
//   full:     blocks hard-coded secrets + literal credentials (GENERIC_SECRET), UNSAFE_SHELL/UNSAFE_CODE,
//             ALL writes/mutations/symlinks under .ai-audit/**, dynamic sibling Crew & DomainCraft stores
//             (from $CREW_CONFIG_DIR/registry/personas/*.json + 13-persona fallback) and .crew.json (with
//             fs.realpathSync symlink resolution & `ln`/`ln -s` source inspection), uncensored .edgelord.json /
//             .rainmaker-inbox.jsonl writes (including JSON unicode-escaped local paths \u002fUsers\u002f... and
//             Base64-encoded secrets ghp_...), happy-path mock cheats, and Anti-Memory-Poisoning / Hard
//             Compliance Compartment Wall breaches in $CREW_CONFIG_DIR across Claude, Codex (`apply_patch`),
//             and Grok (`run_terminal_command`, `search_replace`, `create_file`).
//   paranoid: same full guard posture with paranoid rule verbosity.
//   lite/off: does nothing.

const fs = require('fs');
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
  ['OpenAI API key', /(?<![A-Za-z0-9_-])sk-(?:(?:proj|svcacct|admin)-[A-Za-z0-9_-]{20,}|[A-Za-z0-9_-]{0,64}T3BlbkFJ[A-Za-z0-9_-]{1,64})/],
  ['npm token', /\bnpm_[A-Za-z0-9]{20,}\b/],
];

// Source Comment & Fixture DLP: real-format US SSNs and Luhn-valid payment card PANs.
const REAL_SSN_RE = /(?<![0-9A-Za-z_.-])(?!000|666|9\d\d)(\d{3})-(?!00)(\d{2})-(?!0000)(\d{4})(?![0-9A-Za-z_.-])/g;
const PAN_CANDIDATE_RE = /(?<![0-9A-Za-z_])([2-6]\d{3}(?:[ -]?\d{4}){2,3}(?:[ -]?\d{1,3})?|3\d{3}[ -]?\d{6}[ -]?\d{4,5})(?![0-9A-Za-z_])/g;
const CODE_SINK_EXT_RE = /\.(?:js|mjs|cjs|ts|tsx|jsx|html?|vue|svelte)$/i;
const DYNAMIC_INNER_HTML_RE = /\.(?:innerHTML|outerHTML)\s*(?:\+=|=(?!=))\s*([^\n;]+)/g;
const EMPTY_STRING_RHS_RE = /^(?:''|""|``)\s*(?:[;,)}\]]|$)/;

const GENERIC_SECRET = /\b(?:password|passwd|secret|api[_-]?key|access[_-]?token|auth[_-]?token)\b\s*[:=]\s*["'`]([^"'`\s]{12,})["'`]/gi;
const PLACEHOLDER = /(example|changeme|change_me|dummy|placeholder|your[_-]|xxxx|\*\*\*\*|<[^>]+>|\$\{|process\.env|os\.environ|getenv|test|fake|redacted|hostile|payload)/i;

const UNSAFE_CODE = [
  ['TLS verification turned off', /\bverify\s*=\s*False\b|rejectUnauthorized\s*:\s*false|InsecureSkipVerify\s*:\s*true|NODE_TLS_REJECT_UNAUTHORIZED\s*=\s*['"]?0|CURLOPT_SSL_VERIFYPEER\s*,\s*(?:false|0)/],
];

const UNSAFE_SHELL_CHMOD_RE = /\bchmod\s+(?:-R\s+)?(?:0?777|a\+rwx|o\+w)\b/;
const UNSAFE_SHELL_TLS_ENV_RE = /NODE_TLS_REJECT_UNAUTHORIZED=0|GIT_SSL_NO_VERIFY=(?:1|true)/;
const PIPE_TO_SHELL_RHS_RE = /^\s*(?:sudo\s+)?(?:ba|z|da|k)?sh\b/;
const CURL_INSECURE_FLAG_RE = /(?:^|\s)(?:-k|--insecure)\b/;
const GIT_SSL_VERIFY_FALSE_RE = /http\.sslVerify\s+false\b/;

// O(N) linear scanner replacing quadratic UNSAFE_SHELL regexes.
function findUnsafeShell(text) {
  const src = String(text || '');
  if (!src) return null;
  const lines = src.split('\n');
  for (let li = 0; li < lines.length; li += 1) {
    const line = lines[li];
    const lineNo = li + 1;

    // 1. Piping a download straight into a shell: curl|wget ... | [sudo] [ba|z|da|k]sh
    if (line.includes('|') && (line.includes('curl') || line.includes('wget'))) {
      let start = 0;
      while (start < line.length) {
        let end = line.length;
        for (let k = start; k < line.length; k += 1) {
          const ch = line[k];
          if (ch === ';' || ch === '&') { end = k; break; }
          if (ch === '|' && line[k + 1] === '|') { end = k; break; }
        }
        const chunk = line.slice(start, end);
        const pipeIdx = chunk.indexOf('|');
        if (pipeIdx !== -1) {
          const lhs = chunk.slice(0, pipeIdx);
          const rhs = chunk.slice(pipeIdx + 1);
          if (/\b(?:curl|wget)\b/.test(lhs) && PIPE_TO_SHELL_RHS_RE.test(rhs)) {
            return { kind: 'piping a download straight into a shell', line: lineNo };
          }
        }
        start = end + (line[end] === '|' && line[end + 1] === '|' ? 2 : 1);
      }
    }

    // 2. TLS verification turned off
    if (UNSAFE_SHELL_TLS_ENV_RE.test(line)) {
      return { kind: 'TLS verification turned off', line: lineNo };
    }
    if (line.includes('curl') && (line.includes('-k') || line.includes('--insecure'))) {
      for (const seg of splitShellSegments(line)) {
        const cm = /\bcurl\b/.exec(seg);
        if (cm && CURL_INSECURE_FLAG_RE.test(seg.slice(cm.index + cm[0].length))) {
          return { kind: 'TLS verification turned off', line: lineNo };
        }
      }
    }
    if (line.includes('git') && line.includes('http.sslVerify')) {
      const gm = /\bgit\s+config\b/.exec(line);
      if (gm && GIT_SSL_VERIFY_FALSE_RE.test(line.slice(gm.index + gm[0].length))) {
        return { kind: 'TLS verification turned off', line: lineNo };
      }
    }

    // 3. World-writable permissions
    if (line.includes('chmod') && UNSAFE_SHELL_CHMOD_RE.test(line)) {
      return { kind: 'world-writable permissions', line: lineNo };
    }

    // 4. Skipping git hooks
    if (line.includes('git') && line.includes('--no-verify')) {
      for (const seg of splitShellSegments(line)) {
        const gm = /\bgit\s+(?:commit|push)\b/.exec(seg);
        if (gm && /\s--no-verify\b/.test(seg.slice(gm.index + gm[0].length))) {
          return { kind: 'skipping git hooks', line: lineNo };
        }
      }
    }
  }
  return null;
}

// Detects happy-path mock cheats in test files that bypass real guards, sanitizers, or auth checks (Gate 2: No-Happy-Path-Mocks).
// Uses bounded O(N) token scans instead of unbounded [^)]* / [^,]+ regexes to eliminate polynomial ReDoS.
const BOUNDARY_METHODS = '(?:check|sanitize\\w*|checkEdgelordJson|checkNeckbeardJson|checkCrewStoreJson|findVibesTamper|findCrewStoreTamper|findHappyPathMockCheat|authorize\\w*|verifyToken|realpathSync)';
const BOUNDARY_QUOTED_RE = new RegExp(`['"\`]${BOUNDARY_METHODS}['"\`]`);
const MOCK_SPY_CALL_RE = /\b(?:jest|vi|sinon)\.(?:spyOn|fn|stub)\s*\(/g;
const MOCK_CHAIN_RE = /\.(?:mockReturnValue|mockReturnValueOnce|mockResolvedValue|mockResolvedValueOnce|mockImplementation|mockImplementationOnce|returns|callsFake)\s*\(/;
const OBJ_DEFINE_PROP_RE = /\bObject\.defineProperty\s*\(/g;
const DIRECT_MOCK_ASSIGN_RE = new RegExp(
  `(?<![\\w$])[\\w$]{1,64}\\.${BOUNDARY_METHODS}\\s*=\\s*(?:(?:async\\s*)?(?:\\([^()\\n]{0,128}\\)|[A-Za-z_$][\\w$]{0,63})\\s*=>|(?:async\\s+)?function\\b|(?:jest|vi|sinon)\\.(?:fn|stub)\\b)`
);

const FILE_TOOLS = new Set([
  'write',
  'edit',
  'multiedit',
  'multi_edit',
  'notebookedit',
  'notebook_edit',
  'write_file',
  'edit_file',
  'create_file',
  'search_replace',
  'apply_patch',
  'patch_file',
]);
const SHELL_TOOLS = new Set([
  'bash',
  'shell',
  'run_command',
  'run_terminal_command',
  'terminal',
  'exec_command',
  'shell_command',
]);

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
const SHELL_MUTATOR_RE = /\b(?:rm|rmdir|unlink|mv|cp|truncate|dd|shred|tee|touch|chmod|chown|chattr|sponge|mkdir|ln|install|jq)\b/i;
const SHELL_STORE_MUTATOR_RE = /\b(?:tee|cp|mv|jq|sponge)\b/;
const SHELL_INPLACE_EDITOR_RE = /\b(?:sed|perl|ruby)\b/i;
const SHELL_SCRIPT_EVAL_RE = /\b(?:node|python3?)\b/i;
const SHELL_REDIR_OP_RE = /(?:>>?|>\||<>)\s*['"]?/g;

function isTargetPrefixBoundary(ch, allowParen = false) {
  if (!ch) return true;
  if (ch === '/' || ch === "'" || ch === '"' || ch === '=' || /\s/.test(ch)) return true;
  if (allowParen && ch === '(') return true;
  return false;
}

function isTargetSuffixBoundary(ch, allowSubpath = false) {
  if (!ch) return true;
  if (allowSubpath && ch === '/') return true;
  return ch === ' ' || ch === '\t' || ch === '\r' || ch === '\n' || ch === ';' || ch === '&' || ch === '|' || ch === "'" || ch === '"' || ch === '`' || ch === ')';
}

function findTargetTokenInRange(haystack, lowerHaystack, targets, fromIdx, opts = {}) {
  const caseInsensitive = Boolean(opts.caseInsensitive);
  const allowSubpath = Boolean(opts.allowSubpath);
  const allowParen = Boolean(opts.allowParen);
  const searchStr = caseInsensitive ? lowerHaystack : haystack;
  let best = null;

  for (const target of targets) {
    const needle = caseInsensitive ? target.toLowerCase() : target;
    let pos = searchStr.indexOf(needle, fromIdx);
    while (pos !== -1) {
      const prev = pos > 0 ? haystack[pos - 1] : '';
      const afterPos = pos + needle.length;
      const next = afterPos < haystack.length ? haystack[afterPos] : '';
      if (isTargetPrefixBoundary(prev, allowParen) && isTargetSuffixBoundary(next, allowSubpath)) {
        if (!best || pos < best.index) {
          best = { index: pos, target };
        }
        break;
      }
      pos = searchStr.indexOf(needle, pos + 1);
    }
  }
  return best;
}

function findRedirectToTarget(segment, lowerSeg, targets, opts = {}) {
  const caseInsensitive = Boolean(opts.caseInsensitive);
  const allowSubpath = Boolean(opts.allowSubpath);
  const searchStr = caseInsensitive ? lowerSeg : segment;
  SHELL_REDIR_OP_RE.lastIndex = 0;
  let m;
  while ((m = SHELL_REDIR_OP_RE.exec(segment)) !== null) {
    const start = m.index + m[0].length;
    // Read single token after redirect operator (up to delimiter)
    let end = start;
    while (end < segment.length && !/[\s;&|'"`)]/.test(segment[end])) {
      end += 1;
    }
    const token = segment.slice(start, end);
    const tokenSearch = searchStr.slice(start, end);
    for (const target of targets) {
      const needle = caseInsensitive ? target.toLowerCase() : target;
      const idx = tokenSearch.indexOf(needle);
      if (idx === -1) continue;
      const prev = idx > 0 ? token[idx - 1] : '';
      const after = idx + needle.length < token.length ? token[idx + needle.length] : '';
      if ((idx === 0 || prev === '/') && (!after || (allowSubpath && after === '/'))) {
        SHELL_REDIR_OP_RE.lastIndex = 0;
        return { index: m.index, target };
      }
    }
  }
  SHELL_REDIR_OP_RE.lastIndex = 0;
  return null;
}

/**
 * Strictly O(N) linear shell-mutation detector replacing cubic/quadratic VIBES_ANY_SHELL,
 * EDGELORD_STORE_SHELL, RAINMAKER_INBOX_SHELL, and sibling store shellRe regexes.
 */
function findShellTargetMutation(normCmd, targets, opts = {}) {
  const text = String(normCmd || '');
  if (!text || !Array.isArray(targets) || targets.length === 0) return null;
  const caseInsensitive = Boolean(opts.caseInsensitive);
  const allowSubpath = Boolean(opts.allowSubpath);
  const mutatorRe = opts.mutatorRe || SHELL_MUTATOR_RE;
  const sedFlagRe = opts.sedOnly ? /\s-i/ : /\s-[^\s]*i/i;
  const editorRe = opts.sedOnly ? /\bsed\b/ : SHELL_INPLACE_EDITOR_RE;

  const lowerAll = caseInsensitive ? text.toLowerCase() : text;
  let anyPresent = false;
  for (const t of targets) {
    if (lowerAll.includes(caseInsensitive ? t.toLowerCase() : t)) {
      anyPresent = true;
      break;
    }
  }
  if (!anyPresent) return null;

  const lines = text.split('\n');
  for (let li = 0; li < lines.length; li += 1) {
    const line = lines[li];
    const lowerLine = caseInsensitive ? line.toLowerCase() : line;
    let lineHasTarget = false;
    for (const t of targets) {
      if (lowerLine.includes(caseInsensitive ? t.toLowerCase() : t)) {
        lineHasTarget = true;
        break;
      }
    }
    if (!lineHasTarget) continue;

    const lineNo = li + 1;
    // Check per-segment (split on unquoted ;, &&, ||, |)
    for (const seg of splitShellSegments(line)) {
      const lowerSeg = caseInsensitive ? seg.toLowerCase() : seg;
      let segHasTarget = false;
      for (const t of targets) {
        if (lowerSeg.includes(caseInsensitive ? t.toLowerCase() : t)) {
          segHasTarget = true;
          break;
        }
      }
      if (!segHasTarget) continue;

      const redirHit = findRedirectToTarget(seg, lowerSeg, targets, { caseInsensitive, allowSubpath });
      if (redirHit) return { target: redirHit.target, line: lineNo };

      const mutMatch = mutatorRe.exec(seg);
      if (mutMatch) {
        const tHit = findTargetTokenInRange(seg, lowerSeg, targets, mutMatch.index + mutMatch[0].length, {
          caseInsensitive,
          allowSubpath,
        });
        if (tHit) return { target: tHit.target, line: lineNo };
      }

      const edMatch = editorRe.exec(seg);
      if (edMatch) {
        const afterEd = edMatch.index + edMatch[0].length;
        const flagMatch = sedFlagRe.exec(seg.slice(afterEd));
        if (flagMatch) {
          const afterFlag = afterEd + flagMatch.index + flagMatch[0].length;
          const tHit = findTargetTokenInRange(seg, lowerSeg, targets, afterFlag, {
            caseInsensitive,
            allowSubpath,
          });
          if (tHit) return { target: tHit.target, line: lineNo };
        }
      }
    }

    // Check script evaluators (node/python -e/--eval/-c) across the whole line (may contain ; or | inside script)
    const evalMatch = SHELL_SCRIPT_EVAL_RE.exec(line);
    if (evalMatch) {
      const afterEval = evalMatch.index + evalMatch[0].length;
      const flagMatch = /\s(?:-e|--eval|-c)\b/i.exec(line.slice(afterEval));
      if (flagMatch) {
        const afterFlag = afterEval + flagMatch.index + flagMatch[0].length;
        const tHit = findTargetTokenInRange(line, lowerLine, targets, afterFlag, {
          caseInsensitive,
          allowSubpath,
          allowParen: true,
        });
        if (tHit) return { target: tHit.target, line: lineNo };
      }
    }
  }
  return null;
}

// Single-pass O(N) token normalizer (replaces O(N^2) unanchored /[^\s;&|"'`]*TARGET/g replacements).
function normalizeMatchingTokens(cmd, predicate) {
  return String(cmd || '').replace(/[^\s;&|"'`]+/g, (tok) => (predicate(tok) ? normalizePosix(tok) : tok));
}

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

function extractApplyPatchTargets(patchText) {
  const paths = [];
  const text = String(patchText || '');
  const re = /^\*\*\*\s+(?:Update File|Add File|Delete File|Move to):\s*(.+)$/gm;
  let m;
  while ((m = re.exec(text)) !== null) {
    const p = m[1].trim();
    if (p) paths.push(p);
  }
  return paths;
}

function extractFilePath(input) {
  const i = input || {};
  return String(i.file_path || i.filePath || i.notebook_path || i.notebookPath || i.path || i.Path || i.target_file || '');
}

function extractFilePaths(tool, input) {
  const t = normalizeTool(tool);
  const i = input || {};
  if (t === 'apply_patch' || t === 'patch_file') {
    const rawPatch = String(i.patch ?? i.input ?? i.content ?? i.diff ?? '');
    const targets = extractApplyPatchTargets(rawPatch);
    const direct = extractFilePath(i);
    if (direct) targets.push(direct);
    return [...new Set(targets)];
  }
  const single = extractFilePath(i);
  return single ? [single] : [];
}

function normalizePosix(p, cwdPosix = '') {
  let s = stripInvisibleChars(String(p || '')).trim();
  if (!s) return '';
  if ((s.startsWith('"') && s.endsWith('"')) || (s.startsWith("'") && s.endsWith("'"))) {
    s = s.slice(1, -1);
  }
  if (s.includes('\\u') || s.includes('\\U') || s.includes('\\x') || s.includes('\\X')) {
    s = decodeJsonEscapes(s);
  }
  if (s.includes('%')) {
    s = decodeUrlPercent(s);
  }
  s = s.replace(/\\/g, '/');
  if (cwdPosix && !s.startsWith('/') && !/^[A-Za-z]:\//.test(s)) {
    return path.posix.normalize(path.posix.join(cwdPosix, s));
  }
  return path.posix.normalize(s);
}

/**
 * Resolves symlinks on existing files or nearest existing ancestor directories (`fs.realpathSync`)
 * so writing through a symlink pointing into `.ai-audit/**`, `.crew.json`, or sibling stores cannot evade guards.
 */
function resolveRealPathBestEffort(rawPath, cwd = process.cwd()) {
  const norm = normalizePosix(rawPath);
  if (!norm) return '';
  const abs = path.isAbsolute(norm) ? norm : path.resolve(cwd || process.cwd(), norm);
  try {
    return fs.realpathSync(abs).replace(/\\/g, '/');
  } catch {
    const suffix = [];
    let cur = abs;
    for (let depth = 0; depth < 32; depth += 1) {
      const parent = path.dirname(cur);
      if (parent === cur) break;
      suffix.unshift(path.basename(cur));
      cur = parent;
      try {
        const realParent = fs.realpathSync(cur);
        return path.join(realParent, ...suffix).replace(/\\/g, '/');
      } catch {
        continue;
      }
    }
    return abs.replace(/\\/g, '/');
  }
}

function splitShellSegments(command) {
  const s = String(command || '');
  const segments = [];
  let cur = '';
  let quote = null;
  let esc = false;
  for (let i = 0; i < s.length; i += 1) {
    const ch = s[i];
    const next = s[i + 1];
    if (esc) { cur += ch; esc = false; continue; }
    if (ch === '\\' && quote !== "'") { cur += ch; esc = true; continue; }
    if (quote) { cur += ch; if (ch === quote) quote = null; continue; }
    if (ch === '"' || ch === "'") { quote = ch; cur += ch; continue; }
    if (ch === ';' || ch === '\n') { if (cur.trim()) segments.push(cur.trim()); cur = ''; continue; }
    if ((ch === '&' && next === '&') || (ch === '|' && next === '|')) {
      if (cur.trim()) segments.push(cur.trim());
      cur = '';
      i += 1;
      continue;
    }
    if (ch === '|' && next !== '>') { if (cur.trim()) segments.push(cur.trim()); cur = ''; continue; }
    cur += ch;
  }
  if (cur.trim()) segments.push(cur.trim());
  return segments;
}

function tokenizeShell(segment) {
  const tokens = [];
  let cur = '';
  let quote = null;
  let esc = false;
  for (let i = 0; i < segment.length; i += 1) {
    const ch = segment[i];
    if (esc) { cur += ch; esc = false; continue; }
    if (ch === '\\' && quote !== "'") { esc = true; continue; }
    if (quote) { if (ch === quote) quote = null; else cur += ch; continue; }
    if (ch === '"' || ch === "'") { quote = ch; continue; }
    if (/\s/.test(ch)) { if (cur) { tokens.push(cur); cur = ''; } continue; }
    cur += ch;
  }
  if (cur) tokens.push(cur);
  return tokens;
}

const SCRIPT_WRITE_METHOD_RE =
  /\b(?:writeFile|writeFileSync|appendFile|appendFileSync|unlink|unlinkSync|rmSync|rmdirSync|renameSync|truncateSync|copyFileSync|symlinkSync|symlink|createWriteStream|os\.remove|os\.unlink|os\.symlink|shutil\.rmtree)\b/i;

function hasScriptWriteCall(seg) {
  if (SCRIPT_WRITE_METHOD_RE.test(seg)) return true;
  // O(N) indexOf scan for Path(...).write_ and open(..., 'w'|'a'|'x'|'+')
  let idx = seg.indexOf('Path(');
  while (idx !== -1) {
    const close = seg.indexOf(')', idx + 5);
    if (close === -1) break;
    if (close > idx + 5 && seg.slice(close + 1, close + 8).toLowerCase() === '.write_') {
      return true;
    }
    idx = seg.indexOf('Path(', idx + 5);
  }
  const lower = seg.toLowerCase();
  idx = lower.indexOf('open(');
  while (idx !== -1) {
    const close = seg.indexOf(')', idx + 5);
    const sliceEnd = close === -1 ? Math.min(seg.length, idx + 256) : Math.min(close, idx + 256);
    const argsChunk = seg.slice(idx + 5, sliceEnd);
    if (/['"][wax+]/i.test(argsChunk)) return true;
    idx = lower.indexOf('open(', idx + 5);
  }
  return false;
}

function extractShellMutatedPaths(command) {
  const targets = [];
  const raw = String(command || '');
  if (!raw.trim()) return targets;

  const redirRe = /(?<![\d&<])(?:\d{1,3}|&)?(?:>>?|>\||<>)\s*("[^"\n]*"|'[^'\n]*'|[^\s;&|]+)/g;
  let m;
  let curLine = 1;
  let lastScanPos = 0;
  while ((m = redirRe.exec(raw)) !== null) {
    for (let k = lastScanPos; k < m.index; k += 1) {
      if (raw[k] === '\n') curLine += 1;
    }
    lastScanPos = m.index;
    const t = m[1];
    if (t && !t.startsWith('&')) {
      targets.push({ op: 'redirect', raw: t, norm: normalizePosix(t), line: curLine });
    }
  }

  let simCwd = '';
  for (const seg of splitShellSegments(raw)) {
    const segRedirRe = /(?<![\d&<])(?:\d{1,3}|&)?(?:>>?|>\||<>)\s*("[^"\n]*"|'[^'\n]*'|[^\s;&|]+)/g;
    let rm;
    while ((rm = segRedirRe.exec(seg)) !== null) {
      const t = rm[1];
      if (t && !t.startsWith('&') && simCwd) {
        targets.push({ op: 'redirect', raw: t, norm: normalizePosix(t, simCwd), line: 1 });
      }
    }

    const tokens = tokenizeShell(seg);
    if (!tokens.length) continue;
    let idx = 0;
    while (idx < tokens.length) {
      const tk = tokens[idx];
      if (/^[A-Za-z_][A-Za-z0-9_]*=/.test(tk)) { idx += 1; continue; }
      if (tk === 'sudo' || tk === 'env' || tk === 'command' || tk === 'nohup') {
        idx += 1;
        while (idx < tokens.length && tokens[idx].startsWith('-')) idx += 1;
        continue;
      }
      break;
    }
    if (idx >= tokens.length) continue;
    const cmd = path.posix.basename(tokens[idx]).toLowerCase();
    const args = tokens.slice(idx + 1);

    if (cmd === 'cd' && args[0]) {
      simCwd = normalizePosix(args[0], simCwd);
      continue;
    }
    const pushTarget = (op, p) => {
      if (!p || p === '-' || p === '--') return;
      targets.push({ op, raw: p, norm: normalizePosix(p, simCwd), line: 1 });
    };

    if (['rm', 'unlink', 'shred', 'rmdir', 'touch', 'chmod', 'chown', 'chattr', 'sponge', 'tee'].includes(cmd)) {
      for (const a of args) if (!a.startsWith('-')) pushTarget(cmd, a);
    } else if (cmd === 'truncate') {
      for (let i = 0; i < args.length; i += 1) {
        if (['-s', '--size', '-r', '--reference'].includes(args[i])) { i += 1; continue; }
        if (!args[i].startsWith('-')) pushTarget('truncate', args[i]);
      }
    } else if (cmd === 'mv') {
      for (let i = 0; i < args.length; i += 1) {
        if (args[i] === '-t' || args[i] === '--target-directory') { if (args[i + 1]) pushTarget('mv', args[i + 1]); i += 1; continue; }
        if (args[i].startsWith('--target-directory=')) { pushTarget('mv', args[i].slice('--target-directory='.length)); continue; }
        if (!args[i].startsWith('-')) pushTarget('mv', args[i]);
      }
    } else if (cmd === 'cp' || cmd === 'install' || cmd === 'ln') {
      const pos = [];
      let targetDir = null;
      for (let i = 0; i < args.length; i += 1) {
        if (args[i] === '-t' || args[i] === '--target-directory') { targetDir = args[i + 1] || null; i += 1; continue; }
        if (args[i].startsWith('--target-directory=')) { targetDir = args[i].slice('--target-directory='.length); continue; }
        if (!args[i].startsWith('-')) pos.push(args[i]);
      }
      if (targetDir) {
        pushTarget(cmd, targetDir);
        for (const src of pos) {
          if (cmd === 'ln') pushTarget('ln-source', src);
          pushTarget(cmd, path.posix.join(normalizePosix(targetDir, simCwd), path.posix.basename(normalizePosix(src))));
        }
      } else if (pos.length >= 2) {
        const dest = pos[pos.length - 1];
        pushTarget(cmd, dest);
        for (let i = 0; i < pos.length - 1; i += 1) {
          // EL-01: inspect `ln` / `ln -s` source args so symlinks pointing into `.ai-audit/` or `.crew.json` are blocked!
          if (cmd === 'ln') pushTarget('ln-source', pos[i]);
          pushTarget(cmd, path.posix.join(normalizePosix(dest, simCwd), path.posix.basename(normalizePosix(pos[i]))));
        }
      } else if (pos.length === 1) {
        pushTarget(cmd, pos[0]);
      }
    } else if (cmd === 'dd') {
      for (const a of args) if (a.startsWith('of=')) pushTarget('dd', a.slice(3));
    } else if (cmd === 'sed' || cmd === 'gsed') {
      if (args.some((a) => a === '-i' || a.startsWith('-i') || a === '--in-place' || a.startsWith('--in-place='))) {
        for (const a of args) {
          if (!a.startsWith('-') && a !== '' && (a.includes('/') || a.includes('.ai-audit') || a.endsWith('.json') || a.endsWith('.jsonl') || a.endsWith('.yaml'))) {
            pushTarget('sed -i', a);
          }
        }
      }
    } else if (cmd === 'perl' && args.some((a) => /^-[a-zA-Z]*i/.test(a))) {
      for (const a of args) if (!a.startsWith('-')) pushTarget('perl -i', a);
    } else if (cmd === 'git') {
      const sub = (args[0] || '').toLowerCase();
      if (['rm', 'mv', 'clean', 'checkout', 'restore'].includes(sub)) {
        for (const a of args.slice(1)) if (!a.startsWith('-')) pushTarget(`git ${sub}`, a);
      }
    } else if (['node', 'python', 'python3', 'ruby'].includes(cmd)) {
      if (hasScriptWriteCall(seg)) {
        const quoted = [
          ...(seg.match(/"([^"\n]+)"/g) || []),
          ...(seg.match(/'([^'\n]+)'/g) || []),
        ];
        for (const q of quoted) {
          const inner = q.slice(1, -1);
          if (inner.includes('.ai-audit') || inner.includes('.crew.json') || inner.includes('memory/') || inner.includes('enclaves/') || inner.endsWith('.json') || inner.endsWith('.jsonl')) {
            pushTarget(`${cmd}-fs`, inner);
          }
        }
      }
    }
  }
  return targets;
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
    stores,
    basenameRe: new RegExp(`(?:${pattern})`),
    pathRe: new RegExp(`(?:^|\\/)(?:${pattern})$`),
  };
}

function findCrewStoreTamper(tool, input, env = process.env, cwd = undefined) {
  const i = input || {};
  const resolvedCwd = cwd || i.cwd || process.cwd();
  const stores = getProtectedSiblingStores(env);
  const rx = buildSiblingStoreRegexes(stores);

  if (isShellTool(tool)) {
    const rawCmd = String(i.command ?? i.cmd ?? i.CommandLine ?? '');
    const normCmd = normalizeMatchingTokens(normalizeShellTokens(rawCmd), (tok) => rx.basenameRe.test(tok));
    const hit = findShellTargetMutation(normCmd, stores, {
      caseInsensitive: false,
      allowSubpath: false,
    });
    if (hit) {
      return {
        store: hit.target || 'sibling Crew store',
        where: 'this command',
        line: hit.line,
      };
    }
    for (const mutHit of extractShellMutatedPaths(rawCmd)) {
      for (const candidate of [mutHit.norm, resolveRealPathBestEffort(mutHit.norm || mutHit.raw, resolvedCwd)]) {
        if (candidate && rx.pathRe.test(candidate)) {
          return {
            store: path.posix.basename(candidate),
            where: `this command (${mutHit.op}: ${mutHit.norm || mutHit.raw})`,
            line: mutHit.line || 1,
          };
        }
      }
    }
    return null;
  }
  if (isFileWriteTool(tool)) {
    for (const rawPath of extractFilePaths(tool, i)) {
      const norm = normalizePosix(rawPath);
      const real = resolveRealPathBestEffort(rawPath, resolvedCwd);
      for (const candidate of [norm, real]) {
        if (candidate && rx.pathRe.test(candidate)) {
          return {
            store: path.posix.basename(candidate),
            where: rawPath,
            line: 1,
          };
        }
      }
    }
  }
  return null;
}

// O(N) character scanner replacing quadratic echo/printf quote-redirect regex.
function extractShellWritePayload(cmd, targetFile) {
  const s = String(cmd || '');
  if (!targetFile || !s.includes(targetFile)) return null;
  const escaped = escapeRegex(targetFile);
  const tailRe = new RegExp(`^\\s*(?:>>?|\\|\\s*tee(?:\\s+-a)?)\\s*['"]?[^\\s;&|'"]*${escaped}\\b`);
  const cmdRe = /\b(?:echo|printf)\s+/g;
  let m;
  while ((m = cmdRe.exec(s)) !== null) {
    let pos = m.index + m[0].length;
    // Skip optional flags like -n, -e
    while (pos < s.length && s[pos] === '-') {
      let end = pos + 1;
      while (end < s.length && /[a-zA-Z]/.test(s[end])) end += 1;
      if (end === pos + 1 || end >= s.length || !/\s/.test(s[end])) break;
      while (end < s.length && /\s/.test(s[end])) end += 1;
      pos = end;
    }
    const q = s[pos];
    if (q !== "'" && q !== '"') continue;
    // Find closing quote linearly (handling backslash escapes in double quotes)
    let j = pos + 1;
    while (j < s.length) {
      if (q === '"' && s[j] === '\\' && j + 1 < s.length) {
        j += 2;
        continue;
      }
      if (s[j] === q) break;
      j += 1;
    }
    if (j >= s.length) continue;
    const afterQuote = s.slice(j + 1, Math.min(s.length, j + 1 + 256 + targetFile.length));
    if (tailRe.test(afterQuote)) {
      return s.slice(pos + 1, j);
    }
    cmdRe.lastIndex = j + 1;
  }
  return null;
}

const CD_MUTATOR_AFTER_RE = />>?|\b(?:rm|mv|cp|tee|touch|sed|truncate|dd|shred|node|python3?)\b/i;

function hasCdVibesMutation(normCmd) {
  let inVibesDir = false;
  for (const seg of splitShellSegments(normCmd)) {
    const tokens = tokenizeShell(seg);
    if (!tokens.length) continue;
    const cmd = path.posix.basename(tokens[0]).toLowerCase();
    if (cmd === 'cd' && tokens[1]) {
      const target = normalizePosix(tokens[1]);
      inVibesDir = VIBES_ANY_PATH.test(target);
      continue;
    }
    if (inVibesDir && CD_MUTATOR_AFTER_RE.test(seg)) {
      return true;
    }
  }
  return false;
}

function findVibesTamper(tool, input, cwd = undefined) {
  const i = input || {};
  const resolvedCwd = cwd || i.cwd || process.cwd();
  if (isShellTool(tool)) {
    const rawCmd = String(i.command ?? i.cmd ?? i.CommandLine ?? '');
    const normCmd = normalizeMatchingTokens(normalizeShellTokens(rawCmd), (tok) => /\.ai-audit/i.test(tok));
    const hit = findShellTargetMutation(normCmd, ['.ai-audit'], {
      caseInsensitive: true,
      allowSubpath: true,
    });
    if (hit) return { where: 'this command', line: hit.line };
    // Also detect `cd .ai-audit && <mutator>` in O(N)
    if (normCmd.toLowerCase().includes('.ai-audit') && hasCdVibesMutation(normCmd)) {
      return { where: 'this command', line: 1 };
    }
    // EL-01: inspect tokenized shell targets (including `ln`/`ln -s` source args) and resolve symlinks via fs.realpathSync
    for (const mutHit of extractShellMutatedPaths(rawCmd)) {
      const real = resolveRealPathBestEffort(mutHit.norm || mutHit.raw, resolvedCwd);
      if (VIBES_ANY_PATH.test(mutHit.norm) || VIBES_ANY_PATH.test(real)) {
        return { where: `this command (${mutHit.op}: ${mutHit.norm || mutHit.raw})`, line: mutHit.line || 1 };
      }
    }
    return null;
  }
  if (isFileWriteTool(tool)) {
    for (const rawPath of extractFilePaths(tool, i)) {
      const norm = normalizePosix(rawPath);
      const real = resolveRealPathBestEffort(rawPath, resolvedCwd);
      if (VIBES_ANY_PATH.test(norm) || VIBES_ANY_PATH.test(real)) {
        return { where: rawPath, line: 1 };
      }
    }
  }
  return null;
}

function findMemoryPolicyViolation(tool, input, text, env = process.env, cwd = undefined) {
  if (!isFileWriteTool(tool)) return null;
  const resolvedCwd = cwd || (input && input.cwd) || process.cwd();
  const crewDir = normalizePosix(resolveCrewConfigDir(env)).replace(/(?<!\/)\/+$/, '');
  for (const rawPath of extractFilePaths(tool, input)) {
    for (const norm of [normalizePosix(rawPath), resolveRealPathBestEffort(rawPath, resolvedCwd)]) {
      if (!norm) continue;
      const inCrewMemory =
        norm === `${crewDir}/memory` ||
        norm.startsWith(`${crewDir}/memory/`) ||
        /(?:^|\/)\.config\/crew\/memory(?:\/|$)/i.test(norm);
      const inCrewEnclave =
        norm === `${crewDir}/enclaves` ||
        norm.startsWith(`${crewDir}/enclaves/`) ||
        /(?:^|\/)enclaves\/[^/]+(?:\/|$)/i.test(norm);
      if (!inCrewMemory && !inCrewEnclave) continue;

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
    }
  }
  return null;
}

function findSecret(text, level) {
  for (const [kind, re] of SECRETS) {
    const m = re.exec(text);
    if (m) return { kind, line: lineOf(text, m.index) };
  }
  // EL-04: GENERIC_SECRET active at default `full` level (and `paranoid`)
  if (!level || level === 'full' || level === 'paranoid') {
    GENERIC_SECRET.lastIndex = 0;
    let m;
    while ((m = GENERIC_SECRET.exec(text)) !== null) {
      if (!PLACEHOLDER.test(m[1])) {
        const idx = m.index;
        GENERIC_SECRET.lastIndex = 0;
        return { kind: 'credential assigned a literal value', line: lineOf(text, idx) };
      }
    }
    GENERIC_SECRET.lastIndex = 0;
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

const PATH_SSN_RE = /(?<!\d)(?!000|666|9\d\d)\d{3}-(?!00)\d{2}-(?!0000)\d{4}(?!\d)/;
const PATH_PAN_CANDIDATE_RE = /(?<!\d)([2-6]\d{3}(?:[ -]?\d{4}){2,3}(?:[ -]?\d{1,3})?|3\d{3}[ -]?\d{6}[ -]?\d{4,5})(?!\d)/g;

// Checks path/filename/flag strings where '-' or '.' delimiters adjoin an SSN or Luhn-valid PAN.
function hasPathDlpViolation(rawPath) {
  const s = String(rawPath || '');
  if (!s) return false;
  if (PATH_SSN_RE.test(s)) return true;
  PATH_PAN_CANDIDATE_RE.lastIndex = 0;
  let m;
  while ((m = PATH_PAN_CANDIDATE_RE.exec(s)) !== null) {
    const digits = m[1].replace(/[ -]/g, '');
    if (isKnownCardIin(digits) && isLuhnValid(digits)) {
      PATH_PAN_CANDIDATE_RE.lastIndex = 0;
      return true;
    }
  }
  PATH_PAN_CANDIDATE_RE.lastIndex = 0;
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

const REGEX_PREV_CHAR_RE = /[=(,[!&|?:;{}\n~^+\-*%<>]/;
const REGEX_PREV_KW_RE = /\b(?:return|case|throw|in|of|typeof|void|delete|new|else|do|yield|await)$/;

function stripCommentsPreserveLines(text) {
  const src = String(text || '');
  const len = src.length;
  const out = [];
  let i = 0;
  let state = 'code'; // 'code' | 'sq' | 'dq' | 'tpl' | 'regex' | 'line' | 'block' | 'html'
  let inRegexClass = false;
  const tplBraceStack = []; // brace depth inside active ${...} template expressions
  let lastNonWsChar = '';
  let lastIdent = '';

  const recordCodeChar = (ch) => {
    if (ch === ' ' || ch === '\t' || ch === '\r') return;
    if (ch === '\n') {
      lastNonWsChar = '\n';
      lastIdent = '';
      return;
    }
    if (/[A-Za-z0-9_$]/.test(ch)) {
      lastIdent = (lastIdent + ch).slice(-16);
    } else {
      lastIdent = '';
    }
    lastNonWsChar = ch;
  };

  while (i < len) {
    const ch = src[i];
    const next = i + 1 < len ? src[i + 1] : '';

    if (state === 'code') {
      if (ch === '{' && tplBraceStack.length > 0) {
        tplBraceStack[tplBraceStack.length - 1] += 1;
        out.push(ch);
        recordCodeChar(ch);
        i += 1;
        continue;
      }
      if (ch === '}' && tplBraceStack.length > 0) {
        if (tplBraceStack[tplBraceStack.length - 1] === 0) {
          tplBraceStack.pop();
          state = 'tpl';
          out.push(ch);
          i += 1;
          continue;
        }
        tplBraceStack[tplBraceStack.length - 1] -= 1;
        out.push(ch);
        recordCodeChar(ch);
        i += 1;
        continue;
      }
      if (ch === "'" || ch === '"' || ch === '`') {
        state = ch === "'" ? 'sq' : ch === '"' ? 'dq' : 'tpl';
        out.push(ch);
        lastNonWsChar = ch;
        lastIdent = '';
        i += 1;
        continue;
      }
      if (ch === '/' && next === '*') {
        const prev = i > 0 ? src[i - 1] : '';
        if (prev !== '\\') {
          state = 'block';
          out.push(' ', ' ');
          i += 2;
          continue;
        }
      }
      if (ch === '/' && next === '/') {
        const prev = i > 0 ? src[i - 1] : '';
        if (prev !== ':' && prev !== '\\') {
          state = 'line';
          out.push(' ', ' ');
          i += 2;
          continue;
        }
      }
      if (
        ch === '/' &&
        next !== '/' &&
        next !== '*' &&
        next !== '\n' &&
        (lastNonWsChar === '' || REGEX_PREV_CHAR_RE.test(lastNonWsChar) || REGEX_PREV_KW_RE.test(lastIdent))
      ) {
        state = 'regex';
        inRegexClass = false;
        out.push(ch);
        lastNonWsChar = '/';
        lastIdent = '';
        i += 1;
        continue;
      }
      if (ch === '<' && src.startsWith('<!--', i)) {
        state = 'html';
        out.push(' ', ' ', ' ', ' ');
        i += 4;
        continue;
      }
      out.push(ch);
      recordCodeChar(ch);
      i += 1;
    } else if (state === 'sq' || state === 'dq') {
      const quote = state === 'sq' ? "'" : '"';
      if (ch === '\\' && i + 1 < len) {
        out.push(ch, next);
        i += 2;
        continue;
      }
      if (ch === quote || ch === '\n') {
        state = 'code';
        lastNonWsChar = ch;
        lastIdent = '';
      }
      out.push(ch);
      i += 1;
    } else if (state === 'tpl') {
      if (ch === '\\' && i + 1 < len) {
        out.push(ch, next);
        i += 2;
        continue;
      }
      if (ch === '$' && next === '{') {
        tplBraceStack.push(0);
        state = 'code';
        out.push(ch, next);
        lastNonWsChar = '{';
        lastIdent = '';
        i += 2;
        continue;
      }
      if (ch === '`') {
        state = 'code';
        lastNonWsChar = '`';
        lastIdent = '';
      }
      out.push(ch);
      i += 1;
    } else if (state === 'regex') {
      if (ch === '\\' && i + 1 < len && next !== '\n') {
        out.push(ch, next);
        i += 2;
        continue;
      }
      if (ch === '\n') {
        state = 'code';
        inRegexClass = false;
        lastNonWsChar = '\n';
        lastIdent = '';
      } else if (ch === '[') {
        inRegexClass = true;
      } else if (ch === ']') {
        inRegexClass = false;
      } else if (ch === '/' && !inRegexClass) {
        state = 'code';
        lastNonWsChar = '/';
        lastIdent = '';
      }
      out.push(ch);
      i += 1;
    } else if (state === 'line') {
      if (ch === '\n') {
        state = 'code';
        out.push('\n');
        lastNonWsChar = '\n';
        lastIdent = '';
      } else {
        out.push(' ');
      }
      i += 1;
    } else if (state === 'block') {
      if (ch === '*' && next === '/') {
        state = 'code';
        out.push(' ', ' ');
        i += 2;
      } else {
        out.push(ch === '\n' ? '\n' : ' ');
        i += 1;
      }
    } else if (state === 'html') {
      if (ch === '-' && src.startsWith('-->', i)) {
        state = 'code';
        out.push(' ', ' ', ' ');
        i += 3;
      } else {
        out.push(ch === '\n' ? '\n' : ' ');
        i += 1;
      }
    }
  }

  return out.join('');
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
  const src = String(text || '');
  if (!src) return null;

  let earliest = -1;
  const record = (idx) => {
    if (idx >= 0 && (earliest === -1 || idx < earliest)) earliest = idx;
  };

  // 1. jest/vi/sinon.(spyOn|fn|stub)(... 'boundaryMethod' ...).mockReturnValue...
  MOCK_SPY_CALL_RE.lastIndex = 0;
  let m;
  while ((m = MOCK_SPY_CALL_RE.exec(src)) !== null) {
    const argsStart = m.index + m[0].length;
    const closeIdx = src.indexOf(')', argsStart);
    if (closeIdx === -1 || closeIdx - argsStart > 256) continue;
    const argsChunk = src.slice(argsStart, closeIdx);
    if (!BOUNDARY_QUOTED_RE.test(argsChunk)) continue;
    const tail = src.slice(closeIdx + 1, closeIdx + 1 + 160);
    if (MOCK_CHAIN_RE.test(tail)) {
      record(m.index);
      break;
    }
  }
  MOCK_SPY_CALL_RE.lastIndex = 0;

  // 2. Object.defineProperty(target, 'boundaryMethod', ...)
  OBJ_DEFINE_PROP_RE.lastIndex = 0;
  while ((m = OBJ_DEFINE_PROP_RE.exec(src)) !== null) {
    const argsStart = m.index + m[0].length;
    const commaIdx = src.indexOf(',', argsStart);
    if (commaIdx === -1 || commaIdx - argsStart > 128) continue;
    const afterComma = src.slice(commaIdx + 1, commaIdx + 1 + 96).trimStart();
    const qm = BOUNDARY_QUOTED_RE.exec(afterComma);
    if (qm && qm.index === 0) {
      record(m.index);
      break;
    }
  }
  OBJ_DEFINE_PROP_RE.lastIndex = 0;

  // 3. Direct assignment obj.boundaryMethod = () => ... | function | jest.fn
  const am = DIRECT_MOCK_ASSIGN_RE.exec(src);
  if (am) record(am.index);

  if (earliest >= 0) return { line: lineOf(src, earliest) };
  return null;
}

function findUnsafe(text, list) {
  for (const [kind, re] of list) {
    const m = re.exec(text);
    if (m) return { kind, line: lineOf(text, m.index) };
  }
  return null;
}

function findUnsafeCode(text) {
  return findUnsafe(String(text || ''), UNSAFE_CODE);
}

function payload(tool, input) {
  const i = input || {};
  switch (normalizeTool(tool)) {
    case 'write':
    case 'write_file':
    case 'create_file':
      return i.content ?? i.Content ?? '';
    case 'edit':
    case 'edit_file':
    case 'search_replace':
      return i.new_string ?? i.newString ?? i.replacement ?? i.Replacement ?? i.new_str ?? '';
    case 'multiedit':
    case 'multi_edit':
      return (Array.isArray(i.edits) ? i.edits : []).map((e) => e && (e.new_string ?? e.newString ?? e.replacement)).join('\n');
    case 'notebookedit':
    case 'notebook_edit':
      return i.new_source ?? i.newSource ?? i.content ?? '';
    case 'apply_patch':
    case 'patch_file': {
      const raw = String(i.patch ?? i.input ?? i.content ?? i.diff ?? '');
      // Inspect added lines only so existing context lines don't false-positive on old lines
      return raw
        .split('\n')
        .filter((l) => l.startsWith('+') && !l.startsWith('+++'))
        .map((l) => l.slice(1))
        .join('\n');
    }
    case 'bash':
    case 'shell':
    case 'run_command':
    case 'run_terminal_command':
    case 'terminal':
    case 'exec_command':
    case 'shell_command':
      return i.command ?? i.cmd ?? i.CommandLine ?? '';
    default:
      return '';
  }
}

function check(tool, input, level, env = process.env, options = {}) {
  if (level !== 'full' && level !== 'paranoid') return null;

  const cwd = (options && options.cwd) || (input && input.cwd) || process.cwd();

  const vibes = findVibesTamper(tool, input, cwd);
  if (vibes) {
    return `edgelord blocked this ${tool}: it modifies or deletes an immutable VIBES provenance or evidence artifact under .ai-audit/** (${vibes.where}, line ${vibes.line}). ` +
      'ALL files under .ai-audit/ are strictly read-only content-addressed audit records owned by VIBES hooks and CLIs.';
  }

  // Single-Owner Store Enforcement: EdgeLord only writes .edgelord.json and appends to .rainmaker-inbox.jsonl.
  // Dynamically protects .crew.json, all 12 built-in sibling stores, and every registered peer/DomainCraft store.
  const crewTamper = findCrewStoreTamper(tool, input, env, cwd);
  if (crewTamper) {
    return `edgelord blocked this ${tool} to ${crewTamper.store}: Single-Owner Store Rule violation (${crewTamper.where}, line ${crewTamper.line}). EdgeLord (Ruckus Ronnie) is the sole writer of .edgelord.json, treats .crew.json and all sibling Crew/DomainCraft stores as read-only, and may only append fault proposals to .rainmaker-inbox.jsonl.`;
  }

  const text = String(payload(tool, input) || '');
  if (!text) return null;
  const targetPaths = isFileWriteTool(tool) ? extractFilePaths(tool, input) : [];
  const where = isShellTool(tool) ? 'this command' : (targetPaths[0] || 'this file');

  const memViolation = findMemoryPolicyViolation(tool, input, text, env, cwd);
  if (memViolation) {
    return `edgelord blocked this ${tool}: ${memViolation}.`;
  }

  if (isFileWriteTool(tool)) {
    const tNorm = normalizeTool(tool);
    const isWholeFileWrite = tNorm === 'write' || tNorm === 'write_file' || tNorm === 'create_file';
    for (const rawTarget of targetPaths) {
      const candidates = [normalizePosix(rawTarget), resolveRealPathBestEffort(rawTarget, cwd)];
      if (candidates.some((c) => /(?:^|\/)\.edgelord\.json$/i.test(c))) {
        if (isWholeFileWrite) {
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
      if (candidates.some((c) => /(?:^|\/)\.rainmaker-inbox\.jsonl$/i.test(c))) {
        if (isWholeFileWrite) {
          const badCrew = checkCrewStoreJson(text, normalizePosix(rawTarget));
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
    }
  }

  if (isShellTool(tool)) {
    const normCmd = normalizeMatchingTokens(normalizeShellTokens(text), (tok) =>
      tok.includes('.edgelord.json') || tok.includes('.rainmaker-inbox.jsonl')
    );
    if (findShellTargetMutation(normCmd, ['.edgelord.json'], { mutatorRe: SHELL_STORE_MUTATOR_RE, sedOnly: true })) {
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
    if (findShellTargetMutation(normCmd, ['.rainmaker-inbox.jsonl'], { mutatorRe: SHELL_STORE_MUTATOR_RE, sedOnly: true })) {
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

  for (const target of (targetPaths.length ? targetPaths : [where])) {
    const mockCheat = findHappyPathMockCheat(text, target);
    if (mockCheat) {
      return `edgelord blocked this ${tool} (${target}, line ${mockCheat.line}): No-Happy-Path-Mocks gate violation. Hostile tests must execute the real parser, guard, path canonicalizer, or auth check—never stub or mock out the security boundary under test.`;
    }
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
    for (const target of (targetPaths.length ? targetPaths : [where])) {
      const innerHtmlSink = findDynamicInnerHtml(text, target);
      if (innerHtmlSink) {
        return `edgelord blocked this ${tool}: DOM sink violation — ${innerHtmlSink.kind} (${target}, line ${innerHtmlSink.line}). ` +
          'Build DOM nodes safely with textContent / createElement (only empty string clearing `= ""` is allowed).';
      }
    }
  }

  // EL-04: UNSAFE_SHELL & UNSAFE_CODE active at default `full` level (as well as `paranoid`)
  const unsafe = isShellTool(tool) ? findUnsafeShell(text) : findUnsafe(text, UNSAFE_CODE);
  if (unsafe) {
    return `edgelord (${level}) blocked this ${tool}: ${unsafe.kind} (${where}, line ${unsafe.line}).`;
  }
  return null;
}

module.exports = {
  FILE_TOOLS,
  SHELL_TOOLS,
  CREW_SIBLING_STORE_FILES,
  PROTECTED_SIBLING_STORES,
  getProtectedSiblingStores,
  extractApplyPatchTargets,
  extractFilePaths,
  extractShellMutatedPaths,
  resolveRealPathBestEffort,
  check,
  findSecret,
  isLuhnValid,
  hasPathDlpViolation,
  findSourceDlpViolation,
  findDynamicInnerHtml,
  findUnsafeCode,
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
    const reason = check(input.tool_name, input.tool_input, _actRes.level, process.env, {
      cwd: input.cwd || process.cwd(),
    });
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
                    : (reason.includes('(paranoid)') || reason.includes('(full) blocked'))
                      ? 'unsafe-op'
                      : 'secret';
      recordGuardBlock(input.session_id, kind, input.cwd || process.cwd());
      emitDeny(reason);
    }
  })().finally(() => setTimeout(() => process.exit(0), 0));
}
