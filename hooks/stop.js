'use strict';
// Stop hook for EdgeLord (Ruckus Ronnie — Layer 2 Activation Enforcement).
// Prevents Claude Code from silently skipping red-team & static source DLP / innerHTML audits
// when source files were created or modified in a multi-plugin ensemble (or full/paranoid session).
// Always exits cleanly when stop_hook_active is true, level is off/lite, or Crew's Rust
// orchestrator is driving an unrelated CREW_SOLO_PERSONA stage.

const fs = require('fs');
const { readInput, readLevel } = require('./lib');

const MAX_TRANSCRIPT_BYTES = 2 * 1024 * 1024;
const CODE_FILE_RE = /(?:^|["'\\/\s])[^\s"'`]*\.(?:js|mjs|cjs|ts|tsx|jsx|py|rs|go|java|rb|php|sh|sql|html?)(?:["'\s,}]|$)/i;
const WRITE_TOOL_RE = /"name"\s*:\s*"(?:Write|Edit|MultiEdit|NotebookEdit|write_file|edit_file)"/i;
const EDGELORD_VERIFIED_RE = /(?:edgelord-redteam|edgelord-fuzz|edgelord-chaos|\[EDGELORD-REPORT\b|innerHTML\s+sink|source\s+comment\s+DLP)/i;

function readTranscriptTail(transcriptPath) {
  if (!transcriptPath || typeof transcriptPath !== 'string') return '';
  try {
    const st = fs.statSync(transcriptPath);
    if (!st.isFile() || st.size === 0) return '';
    if (st.size <= MAX_TRANSCRIPT_BYTES) {
      return fs.readFileSync(transcriptPath, 'utf8');
    }
    const fd = fs.openSync(transcriptPath, 'r');
    try {
      const buf = Buffer.alloc(MAX_TRANSCRIPT_BYTES);
      fs.readSync(fd, buf, 0, MAX_TRANSCRIPT_BYTES, st.size - MAX_TRANSCRIPT_BYTES);
      return buf.toString('utf8');
    } finally {
      fs.closeSync(fd);
    }
  } catch {
    return '';
  }
}

function evaluateStopGate(input = {}, env = process.env) {
  const safeInput = input || {};
  const safeEnv = env || process.env;

  if (safeEnv.EDGELORD_STOP_GATE === '0') return null;
  // Never loop: once Stop hook has triggered once in a turn, allow completion cleanly.
  if (safeInput.stop_hook_active === true) return null;

  // Crew orchestrator runs solo persona stages sequentially with hard stage gates.
  const solo = String(safeEnv.CREW_SOLO_PERSONA || '').trim().toLowerCase();
  if (solo && solo !== 'edgelord') return null;

  const level = readLevel(safeInput.session_id, safeEnv);
  if (level !== 'full' && level !== 'paranoid') return null;

  const transcript = typeof safeInput.transcript_text === 'string'
    ? safeInput.transcript_text
    : readTranscriptTail(safeInput.transcript_path);
  if (!transcript) return null;

  const modifiedCode = WRITE_TOOL_RE.test(transcript) && CODE_FILE_RE.test(transcript);
  if (!modifiedCode) return null;

  if (EDGELORD_VERIFIED_RE.test(transcript)) return null;

  return {
    decision: 'block',
    reason:
      'EdgeLord Red-Team & DLP Gate required before finishing: source files were modified with 0 red-team/DLP audits. ' +
      'Delegate to `edgelord-redteam` (or run a static scan of all modified source files including comments and fixture strings ' +
      'for Luhn-valid PANs, real-format SSNs, raw API keys, and non-empty `.innerHTML =` / `.outerHTML =` sinks, plus boundary/IDOR/injection attacks; ' +
      'enforce masked placeholders `XXX-XX-XXXX` / `4XXX-XXXX-XXXX-XXXX`; max 3 remediation loops) before finishing.',
  };
}

module.exports = {
  evaluateStopGate,
  readTranscriptTail,
};

if (require.main === module) {
  (async () => {
    const input = await readInput();
    const verdict = evaluateStopGate(input, process.env);
    if (verdict) {
      process.stdout.write(JSON.stringify(verdict));
    }
  })().finally(() => setTimeout(() => process.exit(0), 0));
}
