'use strict';
// Unified $CREW_CONFIG_DIR 3-Tier Memory & Self-Improvement Engine for EdgeLord (`hooks/memory.js`)
// Implements Crew/docs/11 §4.3:
//   - Unified root: $CREW_CONFIG_DIR (env CREW_CONFIG_DIR || ~/.config/crew)
//   - Tier 1 (Agent-Local): 4 bounded buckets under memory/agents/edgelord/
//       preferences.jsonl (<=24), insights.jsonl (<=40), learned-skills/<slug>.md (<=20), dead-ends.jsonl (<=32)
//   - Tier 2 (Team / Enclave Shared Memory):
//       commercial -> memory/teams/<team-slug>/{canon-truth.json, causal-graph.jsonl}
//       regulated  -> enclaves/<enclave-id>/team-memory/{canon-truth.json, causal-graph.jsonl}
//   - Tier 3 (Self-Improvement):
//       Training-Free GRPO passive scoring (grpo-signals.jsonl), Anti-Rut decay, Deviation-Driven top-K
//       injection (<= 1,500-2,500 tok), compact digest (<= 800 tok, empty when unused),
//       Hard Compliance Compartment Wall (enclaves/<enclave-id>/ for cmmc|finsec|hipaa),
//       Anti-Memory-Poisoning Gate (Memory Write Authority), and Human Inspector (inspect|pin|edit|forget|reset).
// Zero external dependencies, zero network calls.

const fs = require('fs');
const path = require('path');
const { createHash } = require('crypto');
const {
  assertNoAncestorSymlinks,
  readRegularFileBoundedIfExists,
  appendFileNoFollow,
} = require('../lib/fs-safe');
const {
  resolveCrewConfigDir,
  atomicWriteFile,
  estimateTokens,
  truncateToTokenBudget,
} = require('./lib');

const MAX_MEMORY_JSONL_BYTES = 4 * 1024 * 1024;
const MAX_MEMORY_JSON_BYTES = 256 * 1024;
const MAX_LEARNED_SKILL_BYTES = 256 * 1024;
const {
  sanitizeText,
  findSensitiveViolation,
} = require('./campaign');

const PERSONA_ID = 'edgelord';
const MEMORY_BUCKETS = Object.freeze(['preferences', 'insights', 'learned-skills', 'dead-ends']);
const BUCKET_CAPS = Object.freeze({
  preferences: 24,
  insights: 40,
  'learned-skills': 20,
  'dead-ends': 32,
});

const COMPARTMENTS = Object.freeze(['commercial', 'cmmc', 'finsec', 'hipaa']);
const REGULATED_COMPARTMENTS = new Set(['cmmc', 'finsec', 'hipaa']);
const SAFE_SLUG_RE = /^[a-z0-9](?:[a-z0-9-]{0,62}[a-z0-9])?$/;
const MAX_RECORD_BYTES = 4096;
const DIGEST_TOKEN_BUDGET = 800;
const DEFAULT_INJECTION_TOKEN_BUDGET = 1800;
const MAX_INJECTION_TOKEN_BUDGET = 2500;

const TRUST_TIERS = Object.freeze([
  'verified-human',
  'deterministic-oracle',
  'agent-distilled',
  'untrusted',
]);

const PROTECTED_WRITE_BUCKETS = new Set(['preferences', 'learned-skills']);
const UNTRUSTED_PAYLOAD_RE =
  /<\s*(?:untrusted_external_human_data|untrusted_event_data|untrusted_cross_effort_data)\b[^>]*>|untrusted_data\s*=\s*["']true["']/i;
const UNTRUSTED_SOURCES = new Set([
  'external-human',
  'untrusted-event',
  'cross-effort',
  'webhook',
  'social',
  'support-ticket',
]);
const REGULATED_MARKING_RE =
  /(?:^|[^A-Za-z0-9_])(?:CUI\/\/|(?:ITAR|HIPAA-PHI|PCI-PAN)(?![A-Za-z0-9_]))/i;

const GRPO_SIGNAL_DELTAS = Object.freeze({
  edgelord_bulletproof: 0.15,
  edgelord_fault_verified: 0.2,
  vv_accepted: 0.2,
  vibes_verified: 0.1,
  false_positive_nudge: -0.15,
  guard_bypass: -0.35,
  vibes_risk_spike: -0.25,
  rollback: -0.3,
});

let memIdNonce = 0;

function clamp(num, min, max, fallback = min) {
  const n = Number(num);
  if (!Number.isFinite(n)) return fallback;
  return Math.max(min, Math.min(max, n));
}

function round4(val) {
  return Math.round(Number(val) * 10000) / 10000;
}

function normalizeBucket(raw) {
  const low = String(raw || '').trim().toLowerCase().replace(/[\s_]+/g, '-');
  if (low === 'preferences' || low === 'preference' || low === 'prefs' || low === 'pref') return 'preferences';
  if (low === 'insights' || low === 'insight') return 'insights';
  if (low === 'learned-skills' || low === 'learnedskills' || low === 'learned-skill' || low === 'skills' || low === 'skill') {
    return 'learned-skills';
  }
  if (low === 'dead-ends' || low === 'deadends' || low === 'dead-end' || low === 'deadend') return 'dead-ends';
  return null;
}

function normalizeCompartment(raw) {
  if (raw === undefined || raw === null || raw === '') return null;
  const v = String(raw).trim().toLowerCase().replace(/^regulated:/, '');
  return COMPARTMENTS.includes(v) ? v : null;
}

function validateStrictSlug(raw, label = 'slug') {
  if (typeof raw !== 'string') {
    throw new Error(`Invalid ${label}: expected string matching ${SAFE_SLUG_RE}`);
  }
  if (raw.includes('\0') || /[\r\n/\\]/.test(raw) || raw.includes('..') || !SAFE_SLUG_RE.test(raw)) {
    throw new Error(`Invalid ${label} "${raw}": must match ${SAFE_SLUG_RE}`);
  }
  return raw;
}

function assertContainedPath(parentDir, targetPath, label = 'path', allowEqual = false) {
  const resolvedParent = path.resolve(parentDir);
  const resolvedTarget = path.resolve(targetPath);
  const rel = path.relative(resolvedParent, resolvedTarget);
  if (rel === '') {
    if (!allowEqual) {
      throw new Error(`Path containment violation (${label})`);
    }
  } else if (rel.startsWith('..') || path.isAbsolute(rel)) {
    throw new Error(`Path containment violation (${label}): escapes container`);
  }

  // Check every path segment from resolvedParent down to resolvedTarget with lstatSync
  // (never gated on fs.existsSync, which returns false for dangling symlinks).
  const segments = rel ? rel.split(path.sep).filter(Boolean) : [];
  let current = resolvedParent;
  const toCheck = [resolvedParent];
  for (const seg of segments) {
    current = path.join(current, seg);
    toCheck.push(current);
  }
  for (const candidate of toCheck) {
    let st;
    try {
      st = fs.lstatSync(candidate);
    } catch (err) {
      if (err && err.code === 'ENOENT') continue;
      throw err;
    }
    if (st.isSymbolicLink()) {
      throw new Error(`Symlink containment violation (${label}): symlinks rejected`);
    }
  }

  try {
    if (fs.existsSync(resolvedParent) && fs.existsSync(resolvedTarget)) {
      const realParent = fs.realpathSync(resolvedParent);
      const realTarget = fs.realpathSync(resolvedTarget);
      const realRel = path.relative(realParent, realTarget);
      if (realRel.startsWith('..') || path.isAbsolute(realRel)) {
        throw new Error(`Symlink containment violation (${label}): escapes container`);
      }
    }
  } catch (err) {
    if (err && /containment violation/i.test(err.message)) throw err;
  }
  return resolvedTarget;
}

const MAX_MEMORY_WALK_NODES = 4096;
const MAX_LEARNED_SKILL_SCAN = 128;

function collectStrings(value, out = [], depth = 0, seen = new WeakSet(), state = { nodes: 0 }) {
  if (depth > 8 || value === null || value === undefined || state.nodes >= MAX_MEMORY_WALK_NODES) return out;
  state.nodes += 1;
  if (typeof value === 'string') {
    out.push(value);
    return out;
  }
  if (typeof value !== 'object') return out;
  if (seen.has(value)) return out;
  seen.add(value);
  if (Array.isArray(value)) {
    for (const item of value) {
      if (state.nodes >= MAX_MEMORY_WALK_NODES) break;
      collectStrings(item, out, depth + 1, seen, state);
    }
    return out;
  }
  for (const key of Object.keys(value)) {
    if (state.nodes >= MAX_MEMORY_WALK_NODES) break;
    out.push(key);
    collectStrings(value[key], out, depth + 1, seen, state);
  }
  return out;
}

function findUntrustedPayload(value) {
  for (const s of collectStrings(value)) {
    const m = UNTRUSTED_PAYLOAD_RE.exec(s);
    if (m) return m[0];
  }
  return null;
}

function findRegulatedMarking(value) {
  for (const s of collectStrings(value)) {
    const m = REGULATED_MARKING_RE.exec(s);
    if (m) return m[0].trim();
  }
  return null;
}

function readCrewPolicyReadOnly(root) {
  if (!root) return null;
  const fp = path.join(root, '.crew.json');
  try {
    const raw = readRegularFileBoundedIfExists(fp, MAX_MEMORY_JSON_BYTES, '.crew.json', root);
    if (raw === null) return null;
    const parsed = JSON.parse(raw);
    return parsed && typeof parsed === 'object' && !Array.isArray(parsed) ? parsed : null;
  } catch {
    return null;
  }
}

function resolveMemoryPaths(opts = {}, env = process.env) {
  const cfg =
    typeof opts === 'string'
      ? { root: opts, env: env || process.env }
      : opts && typeof opts === 'object'
        ? opts
        : {};
  const root = cfg.root || process.cwd();
  const safeEnv = cfg.env || env || process.env;
  const baseDir = path.resolve(resolveCrewConfigDir(safeEnv));
  const crewPolicy = readCrewPolicyReadOnly(root);

  let compartment;
  if (cfg.compartment !== undefined && cfg.compartment !== null && cfg.compartment !== '') {
    compartment = normalizeCompartment(cfg.compartment);
    if (!compartment) {
      throw new Error(`Invalid compartment "${cfg.compartment}". Expected one of: ${COMPARTMENTS.join(', ')}`);
    }
  } else {
    compartment = normalizeCompartment(crewPolicy && crewPolicy.compartment) || 'commercial';
  }

  let rawEnclave = cfg.enclaveId !== undefined ? cfg.enclaveId : (crewPolicy && crewPolicy.enclaveId) || null;
  if (cfg.compartment !== undefined && compartment === 'commercial' && cfg.enclaveId === undefined) {
    rawEnclave = null;
  }

  const rawTeam = cfg.teamSlug || (crewPolicy && crewPolicy.teamSlug) || 'default';
  const teamSlug = validateStrictSlug(String(rawTeam), 'teamSlug');
  const isRegulated = REGULATED_COMPARTMENTS.has(compartment) || Boolean(rawEnclave);

  if (isRegulated) {
    const enclaveId = validateStrictSlug(String(rawEnclave || compartment), 'enclaveId');
    const enclaveRoot = assertContainedPath(baseDir, path.join(baseDir, 'enclaves', enclaveId), 'enclaveRoot');
    const agentDir = assertContainedPath(enclaveRoot, path.join(enclaveRoot, 'memory', 'agents', PERSONA_ID), 'agentDir');
    const teamDir = assertContainedPath(enclaveRoot, path.join(enclaveRoot, 'team-memory'), 'teamDir');
    const grpoFile = assertContainedPath(enclaveRoot, path.join(enclaveRoot, 'grpo-signals.jsonl'), 'grpoFile');

    return {
      baseDir,
      compartment: REGULATED_COMPARTMENTS.has(compartment) ? compartment : 'cmmc',
      enclaveId,
      teamSlug,
      isRegulated: true,
      scope: `enclave/${enclaveId}`,
      agentDir,
      preferencesFile: assertContainedPath(agentDir, path.join(agentDir, 'preferences.jsonl'), 'preferencesFile'),
      insightsFile: assertContainedPath(agentDir, path.join(agentDir, 'insights.jsonl'), 'insightsFile'),
      learnedSkillsDir: assertContainedPath(agentDir, path.join(agentDir, 'learned-skills'), 'learnedSkillsDir'),
      deadEndsFile: assertContainedPath(agentDir, path.join(agentDir, 'dead-ends.jsonl'), 'deadEndsFile'),
      teamDir,
      canonTruthFile: assertContainedPath(teamDir, path.join(teamDir, 'canon-truth.json'), 'canonTruthFile'),
      causalGraphFile: assertContainedPath(teamDir, path.join(teamDir, 'causal-graph.jsonl'), 'causalGraphFile'),
      grpoFile,
    };
  }

  const memRoot = assertContainedPath(baseDir, path.join(baseDir, 'memory'), 'memoryRoot');
  const agentDir = assertContainedPath(memRoot, path.join(memRoot, 'agents', PERSONA_ID), 'agentDir');
  const teamDir = assertContainedPath(memRoot, path.join(memRoot, 'teams', teamSlug), 'teamDir');
  const grpoFile = assertContainedPath(memRoot, path.join(memRoot, 'grpo-signals.jsonl'), 'grpoFile');

  return {
    baseDir,
    compartment: 'commercial',
    enclaveId: null,
    teamSlug,
    isRegulated: false,
    scope: `commercial/${teamSlug}`,
    agentDir,
    preferencesFile: assertContainedPath(agentDir, path.join(agentDir, 'preferences.jsonl'), 'preferencesFile'),
    insightsFile: assertContainedPath(agentDir, path.join(agentDir, 'insights.jsonl'), 'insightsFile'),
    learnedSkillsDir: assertContainedPath(agentDir, path.join(agentDir, 'learned-skills'), 'learnedSkillsDir'),
    deadEndsFile: assertContainedPath(agentDir, path.join(agentDir, 'dead-ends.jsonl'), 'deadEndsFile'),
    teamDir,
    canonTruthFile: assertContainedPath(teamDir, path.join(teamDir, 'canon-truth.json'), 'canonTruthFile'),
    causalGraphFile: assertContainedPath(teamDir, path.join(teamDir, 'causal-graph.jsonl'), 'causalGraphFile'),
    grpoFile,
  };
}

function enforceMemoryWriteAuthority(bucket, record, paths) {
  const untrustedTag = findUntrustedPayload(record);
  const trustTier = String(record.trustTier || '').trim().toLowerCase();
  const source = String(record.source || '').trim().toLowerCase();
  const isUntrusted = Boolean(untrustedTag) || trustTier === 'untrusted' || UNTRUSTED_SOURCES.has(source);

  if (PROTECTED_WRITE_BUCKETS.has(bucket) && isUntrusted) {
    throw new Error(
      `Anti-Memory-Poisoning Gate blocked write to ${bucket}: untrusted payload/source cannot mutate ${bucket}`
    );
  }

  const sensitive = findSensitiveViolation(JSON.stringify(record), record);
  if (sensitive) {
    throw new Error(
      `Memory censorship blocked write to ${bucket}: sensitive value or local path detected [${sensitive.view}]`
    );
  }

  if (!paths.isRegulated) {
    const regMark = findRegulatedMarking(record);
    if (regMark) {
      throw new Error(
        `Hard Compliance Compartment Wall blocked regulated marking (${regMark}) in commercial memory`
      );
    }
  }
}

function sanitizeTags(rawTags) {
  if (!Array.isArray(rawTags)) return [];
  const out = [];
  for (const t of rawTags) {
    const clean = sanitizeText(String(t || '').toLowerCase(), 32).replace(/[^a-z0-9._:/-]/g, '');
    if (clean && !out.includes(clean)) out.push(clean);
    if (out.length >= 12) break;
  }
  return out;
}

function readJsonlRecords(filePath) {
  if (!filePath) return [];
  try {
    const raw = readRegularFileBoundedIfExists(filePath, MAX_MEMORY_JSONL_BYTES, 'memory JSONL');
    if (raw === null) return [];
    const lines = raw.split('\n');
    const out = [];
    for (const line of lines) {
      const trimmed = line.trim();
      if (!trimmed.startsWith('{')) continue;
      try {
        const parsed = JSON.parse(trimmed);
        if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) out.push(parsed);
      } catch { /* skip corrupt line */ }
    }
    return out;
  } catch {
    return [];
  }
}

function serializeBoundedJsonlLine(record) {
  const line = JSON.stringify(record).replace(/[\r\n]/g, '') + '\n';
  if (Buffer.byteLength(line, 'utf8') >= MAX_RECORD_BYTES) {
    throw new Error(`Memory JSONL record exceeds ${MAX_RECORD_BYTES - 1}-byte limit`);
  }
  return line;
}

function writeJsonlRecordsAtomic(filePath, records) {
  const lines = records.map(serializeBoundedJsonlLine).join('');
  atomicWriteFile(filePath, lines, { encoding: 'utf8', mode: 0o600 });
}

function computeEffectiveConfidence(record, nowMs = Date.now()) {
  const base = clamp(record && record.confidence, 0, 1, 0.75);
  if (record && record.pinned) return round4(base);
  const ts = Date.parse((record && (record.lastConfirmedIso || record.createdAtIso)) || '');
  if (!Number.isFinite(ts)) return round4(base);
  const ageDays = Math.max(0, (nowMs - ts) / 86400000);
  if (ageDays <= 30) return round4(base);
  const periods = (ageDays - 30) / 30;
  return round4(Math.max(0.1, base * Math.pow(0.9, periods)));
}

function buildEnvelope(bucket, rawRecord, paths) {
  const nowIso = new Date().toISOString();
  const id = sanitizeText(String(rawRecord.id || `el-${bucket.slice(0, 4)}-${Date.now().toString(36)}-${++memIdNonce}`), 48);
  const trustTier = TRUST_TIERS.includes(String(rawRecord.trustTier || '').trim().toLowerCase())
    ? String(rawRecord.trustTier).trim().toLowerCase()
    : 'agent-distilled';
  const summary = sanitizeText(String(rawRecord.summary || rawRecord.rule || rawRecord.text || ''), 280);
  if (!summary) throw new Error(`Memory record for ${bucket} requires a non-empty summary`);

  const rec = {
    id,
    personaId: PERSONA_ID,
    bucket,
    scope: paths.scope,
    trustTier,
    classification: paths.compartment,
    confidence: round4(clamp(rawRecord.confidence, 0, 1, 0.8)),
    grpoScore: round4(clamp(rawRecord.grpoScore, -1, 1, 0)),
    pinned: Boolean(rawRecord.pinned),
    supersedes: rawRecord.supersedes ? sanitizeText(String(rawRecord.supersedes), 48) : null,
    createdAtIso: rawRecord.createdAtIso || nowIso,
    lastConfirmedIso: rawRecord.lastConfirmedIso || nowIso,
    summary,
    tags: sanitizeTags(rawRecord.tags),
  };

  if (bucket === 'insights') {
    if (rawRecord.context) rec.context = sanitizeText(String(rawRecord.context), 160);
    if (rawRecord.hypothesis) rec.hypothesis = sanitizeText(String(rawRecord.hypothesis), 160);
    if (rawRecord.action) rec.action = sanitizeText(String(rawRecord.action), 160);
    if (rawRecord.outcome) rec.outcome = sanitizeText(String(rawRecord.outcome), 160);
  } else if (bucket === 'dead-ends') {
    const hashSrc = String(rawRecord.failureHash || `${rawRecord.boundary || ''}:${summary}`);
    rec.failureHash = createHash('sha256').update(hashSrc).digest('hex').slice(0, 16);
    rec.occurrences = Math.max(1, Math.floor(Number(rawRecord.occurrences) || 1));
  }

  return rec;
}

function readLearnedSkills(paths) {
  if (!fs.existsSync(paths.learnedSkillsDir)) return [];
  let entries;
  try {
    entries = fs.readdirSync(paths.learnedSkillsDir).filter((f) => f.endsWith('.md')).sort();
  } catch {
    return [];
  }
  const out = [];
  for (const fileName of entries.slice(0, MAX_LEARNED_SKILL_SCAN)) {
    const slug = fileName.slice(0, -3);
    if (!SAFE_SLUG_RE.test(slug)) continue;
    const fullPath = assertContainedPath(paths.learnedSkillsDir, path.join(paths.learnedSkillsDir, fileName), 'learnedSkill');
    let raw;
    try {
      raw = readRegularFileBoundedIfExists(fullPath, MAX_LEARNED_SKILL_BYTES, 'learned skill', paths.learnedSkillsDir);
      if (raw === null) continue;
    } catch {
      continue;
    }
    const normalized = raw.replace(/\r\n/g, '\n');
    const fmMatch = normalized.match(/^---\n([\s\S]{0,16384}?)\n---\n?([\s\S]*)$/);
    const meta = {};
    let body = normalized.trim();
    if (fmMatch) {
      for (const line of fmMatch[1].split('\n')) {
        const idx = line.indexOf(':');
        if (idx > 0) {
          meta[line.slice(0, idx).trim()] = line.slice(idx + 1).trim();
        }
      }
      body = fmMatch[2].trim();
    }
    out.push({
      id: slug,
      slug,
      personaId: PERSONA_ID,
      bucket: 'learned-skills',
      scope: paths.scope,
      trustTier: meta.trustTier || 'agent-distilled',
      classification: meta.classification || paths.compartment,
      confidence: round4(clamp(meta.confidence, 0, 1, 0.85)),
      grpoScore: round4(clamp(meta.grpoScore, -1, 1, 0)),
      pinned: meta.pinned === 'true',
      createdAtIso: meta.createdAtIso || '',
      lastConfirmedIso: meta.lastConfirmedIso || '',
      summary: meta.summary || body.split('\n')[0].slice(0, 200),
      tags: meta.tags ? meta.tags.split(',').map((t) => t.trim()).filter(Boolean) : [],
      body,
    });
  }
  return out;
}

function writeLearnedSkillFile(paths, skillRecord) {
  const slug = validateStrictSlug(String(skillRecord.slug || skillRecord.id || ''), 'learned-skill slug');
  const fullPath = assertContainedPath(paths.learnedSkillsDir, path.join(paths.learnedSkillsDir, `${slug}.md`), 'learnedSkill');
  const nowIso = new Date().toISOString();
  const frontmatter = [
    '---',
    `id: ${slug}`,
    `personaId: ${PERSONA_ID}`,
    `scope: ${paths.scope}`,
    `trustTier: ${skillRecord.trustTier || 'agent-distilled'}`,
    `classification: ${paths.compartment}`,
    `confidence: ${round4(clamp(skillRecord.confidence, 0, 1, 0.85))}`,
    `grpoScore: ${round4(clamp(skillRecord.grpoScore, -1, 1, 0))}`,
    `pinned: ${Boolean(skillRecord.pinned)}`,
    `createdAtIso: ${skillRecord.createdAtIso || nowIso}`,
    `lastConfirmedIso: ${skillRecord.lastConfirmedIso || nowIso}`,
    `summary: ${sanitizeText(String(skillRecord.summary || ''), 200)}`,
    `tags: ${sanitizeTags(skillRecord.tags).join(',')}`,
    '---',
  ].join('\n');
  const body = sanitizeText(String(skillRecord.body || skillRecord.summary || ''), 1600);
  const content = `${frontmatter}\n\n${body}\n`;
  atomicWriteFile(fullPath, content, { encoding: 'utf8', mode: 0o600 });
  return { ...skillRecord, id: slug, slug, body };
}

function getBucketFile(paths, bucket) {
  if (bucket === 'preferences') return paths.preferencesFile;
  if (bucket === 'insights') return paths.insightsFile;
  if (bucket === 'dead-ends') return paths.deadEndsFile;
  return null;
}

function addMemoryRecord(opts, rawBucket, rawRecord, env = process.env) {
  const bucket = normalizeBucket(rawBucket);
  if (!bucket) throw new Error(`Invalid memory bucket "${rawBucket}". Expected: ${MEMORY_BUCKETS.join(', ')}`);
  const paths = resolveMemoryPaths(opts, env);
  enforceMemoryWriteAuthority(bucket, rawRecord || {}, paths);

  if (bucket === 'learned-skills') {
    const existing = readLearnedSkills(paths);
    const slug = validateStrictSlug(String(rawRecord.slug || rawRecord.id || ''), 'learned-skill slug');
    const isUpdate = existing.some((s) => s.slug === slug);
    if (!isUpdate && existing.length >= BUCKET_CAPS['learned-skills']) {
      const evictCandidate = existing.find((s) => !s.pinned);
      if (evictCandidate) {
        const evictPath = assertContainedPath(paths.learnedSkillsDir, path.join(paths.learnedSkillsDir, `${evictCandidate.slug}.md`), 'learnedSkill');
        try { fs.unlinkSync(evictPath); } catch { /* ignore */ }
      }
    }
    return writeLearnedSkillFile(paths, { ...rawRecord, slug });
  }

  const filePath = getBucketFile(paths, bucket);
  const existing = readJsonlRecords(filePath);
  const entry = buildEnvelope(bucket, rawRecord, paths);
  const idx = existing.findIndex((r) => r.id === entry.id || (bucket === 'dead-ends' && r.failureHash === entry.failureHash));

  if (idx >= 0) {
    if (bucket === 'dead-ends') {
      entry.occurrences = (Number(existing[idx].occurrences) || 1) + 1;
      entry.createdAtIso = existing[idx].createdAtIso || entry.createdAtIso;
    }
    existing[idx] = entry;
  } else {
    existing.push(entry);
  }

  const cap = BUCKET_CAPS[bucket];
  while (existing.length > cap) {
    const evictIdx = existing.findIndex((r) => !r.pinned);
    if (evictIdx === -1) break;
    existing.splice(evictIdx, 1);
  }

  writeJsonlRecordsAtomic(filePath, existing);
  return entry;
}

function readTeamTruth(opts = {}, env = process.env) {
  const paths = resolveMemoryPaths(opts, env);
  try {
    const raw = readRegularFileBoundedIfExists(paths.canonTruthFile, MAX_MEMORY_JSON_BYTES, 'canon-truth.json', paths.teamDir);
    if (raw === null) return null;
    const parsed = JSON.parse(raw);
    return parsed && typeof parsed === 'object' && !Array.isArray(parsed) ? parsed : null;
  } catch {
    return null;
  }
}

function writeTeamTruth(opts = {}, patch = {}, env = process.env) {
  const paths = resolveMemoryPaths(opts, env);
  enforceMemoryWriteAuthority('insights', patch || {}, paths);
  const existing = readTeamTruth(opts, env) || {
    schemaVersion: 1,
    scope: paths.scope,
    classification: paths.compartment,
    decisions: [],
  };
  const next = {
    ...existing,
    ...patch,
    scope: paths.scope,
    classification: paths.compartment,
    updatedAtIso: new Date().toISOString(),
  };
  atomicWriteFile(paths.canonTruthFile, JSON.stringify(next, null, 2) + '\n', { encoding: 'utf8', mode: 0o600 });
  return next;
}

function appendCausalEdge(opts = {}, edge = {}, env = process.env) {
  const paths = resolveMemoryPaths(opts, env);
  enforceMemoryWriteAuthority('insights', edge || {}, paths);
  const nowIso = new Date().toISOString();
  const record = {
    id: sanitizeText(String(edge.id || `el-cg-${Date.now().toString(36)}-${++memIdNonce}`), 48),
    personaId: PERSONA_ID,
    bucket: 'causal-graph',
    scope: paths.scope,
    trustTier: TRUST_TIERS.includes(edge.trustTier) ? edge.trustTier : 'agent-distilled',
    classification: paths.compartment,
    confidence: round4(clamp(edge.confidence, 0, 1, 0.85)),
    grpoScore: round4(clamp(edge.grpoScore, -1, 1, 0)),
    supersedes: null,
    createdAtIso: nowIso,
    lastConfirmedIso: nowIso,
    from: sanitizeText(String(edge.from || PERSONA_ID), 48),
    to: sanitizeText(String(edge.to || 'propellerhead'), 48),
    summary: sanitizeText(String(edge.summary || ''), 240),
    tags: sanitizeTags(edge.tags),
  };
  if (!record.summary) throw new Error('Causal graph edge requires a non-empty summary');
  const line = serializeBoundedJsonlLine(record);
  const safePath = assertContainedPath(paths.teamDir, paths.causalGraphFile, 'causalGraphFile');
  assertNoAncestorSymlinks(path.dirname(safePath), 'causal-graph dir', paths.baseDir);
  fs.mkdirSync(path.dirname(safePath), { recursive: true, mode: 0o700 });
  appendFileNoFollow(safePath, line, 'causal-graph.jsonl', 0o600, paths.baseDir);
  return record;
}

function recordGrpoSignal(opts = {}, signal = {}, env = process.env) {
  const paths = resolveMemoryPaths(opts, env);
  enforceMemoryWriteAuthority('insights', signal || {}, paths);
  const nowIso = new Date().toISOString();
  const signalType = sanitizeText(String(signal.signalType || 'edgelord_bulletproof'), 48);
  const delta = Number.isFinite(Number(signal.delta))
    ? clamp(Number(signal.delta), -1, 1, 0)
    : (GRPO_SIGNAL_DELTAS[signalType] ?? 0);

  const record = {
    id: sanitizeText(String(signal.id || `el-grpo-${Date.now().toString(36)}-${++memIdNonce}`), 48),
    personaId: PERSONA_ID,
    bucket: 'grpo-signals',
    scope: paths.scope,
    trustTier: TRUST_TIERS.includes(signal.trustTier) ? signal.trustTier : 'deterministic-oracle',
    classification: paths.compartment,
    confidence: round4(clamp(signal.confidence, 0, 1, 0.9)),
    grpoScore: round4(delta),
    supersedes: null,
    createdAtIso: nowIso,
    lastConfirmedIso: nowIso,
    signalType,
    targetMemoryId: signal.targetMemoryId ? sanitizeText(String(signal.targetMemoryId), 48) : null,
    summary: sanitizeText(String(signal.summary || `${signalType} (${delta >= 0 ? '+' : ''}${delta})`), 240),
    tags: sanitizeTags(signal.tags),
  };

  const line = serializeBoundedJsonlLine(record);
  const safeGrpo = assertContainedPath(paths.baseDir, paths.grpoFile, 'grpoFile');
  assertNoAncestorSymlinks(path.dirname(safeGrpo), 'grpo dir', paths.baseDir);
  fs.mkdirSync(path.dirname(safeGrpo), { recursive: true, mode: 0o700 });
  appendFileNoFollow(safeGrpo, line, 'grpo-signals.jsonl', 0o600, paths.baseDir);

  if (record.targetMemoryId) {
    for (const bucket of ['preferences', 'insights', 'dead-ends']) {
      const fp = getBucketFile(paths, bucket);
      const rows = readJsonlRecords(fp);
      const idx = rows.findIndex((r) => r.id === record.targetMemoryId);
      if (idx >= 0) {
        rows[idx].grpoScore = round4(clamp((Number(rows[idx].grpoScore) || 0) + delta, -1, 1, 0));
        rows[idx].lastConfirmedIso = nowIso;
        writeJsonlRecordsAtomic(fp, rows);
        break;
      }
    }
  }
  return record;
}

function inspectMemory(opts = {}, bucketFilter = null, env = process.env) {
  const paths = resolveMemoryPaths(opts, env);
  const nowMs = Date.now();
  const buckets = {
    preferences: readJsonlRecords(paths.preferencesFile).map((r) => ({ ...r, effectiveConfidence: computeEffectiveConfidence(r, nowMs) })),
    insights: readJsonlRecords(paths.insightsFile).map((r) => ({ ...r, effectiveConfidence: computeEffectiveConfidence(r, nowMs) })),
    'learned-skills': readLearnedSkills(paths).map((r) => ({ ...r, effectiveConfidence: computeEffectiveConfidence(r, nowMs) })),
    'dead-ends': readJsonlRecords(paths.deadEndsFile).map((r) => ({ ...r, effectiveConfidence: computeEffectiveConfidence(r, nowMs) })),
  };
  const grpoSignals = readJsonlRecords(paths.grpoFile);
  const grpoNet = round4(grpoSignals.reduce((acc, s) => acc + (Number(s.grpoScore) || 0), 0));
  const canonTruth = readTeamTruth(opts, env);
  const causalGraph = readJsonlRecords(paths.causalGraphFile);

  const normalizedFilter = bucketFilter ? normalizeBucket(bucketFilter) : null;
  return {
    personaId: PERSONA_ID,
    scope: paths.scope,
    compartment: paths.compartment,
    enclaveId: paths.enclaveId,
    isRegulated: paths.isRegulated,
    paths,
    counts: {
      preferences: buckets.preferences.length,
      insights: buckets.insights.length,
      'learned-skills': buckets['learned-skills'].length,
      'dead-ends': buckets['dead-ends'].length,
      causalGraph: causalGraph.length,
      grpoSignals: grpoSignals.length,
    },
    caps: BUCKET_CAPS,
    grpoNet,
    canonTruth,
    causalGraph,
    buckets: normalizedFilter ? { [normalizedFilter]: buckets[normalizedFilter] } : buckets,
  };
}

function pinMemory(opts, rawBucket, id, pinned = true, env = process.env) {
  const bucket = normalizeBucket(rawBucket);
  if (!bucket) throw new Error(`Invalid bucket "${rawBucket}"`);
  const paths = resolveMemoryPaths(opts, env);

  if (bucket === 'learned-skills') {
    const slug = validateStrictSlug(String(id || ''), 'learned-skill slug');
    const skills = readLearnedSkills(paths);
    const found = skills.find((s) => s.slug === slug);
    if (!found) return null;
    found.pinned = Boolean(pinned);
    found.lastConfirmedIso = new Date().toISOString();
    return writeLearnedSkillFile(paths, found);
  }

  const fp = getBucketFile(paths, bucket);
  const rows = readJsonlRecords(fp);
  const idx = rows.findIndex((r) => r.id === id);
  if (idx === -1) return null;
  rows[idx].pinned = Boolean(pinned);
  rows[idx].lastConfirmedIso = new Date().toISOString();
  writeJsonlRecordsAtomic(fp, rows);
  return rows[idx];
}

function editMemory(opts, rawBucket, id, nextSummary, env = process.env) {
  const bucket = normalizeBucket(rawBucket);
  if (!bucket) throw new Error(`Invalid bucket "${rawBucket}"`);
  const paths = resolveMemoryPaths(opts, env);
  enforceMemoryWriteAuthority(bucket, { summary: nextSummary, trustTier: 'verified-human' }, paths);

  const cleanSummary = sanitizeText(String(nextSummary || ''), 280);
  if (!cleanSummary) throw new Error('Edited summary cannot be empty');

  if (bucket === 'learned-skills') {
    const slug = validateStrictSlug(String(id || ''), 'learned-skill slug');
    const skills = readLearnedSkills(paths);
    const found = skills.find((s) => s.slug === slug);
    if (!found) return null;
    found.summary = cleanSummary;
    found.body = cleanSummary;
    found.lastConfirmedIso = new Date().toISOString();
    return writeLearnedSkillFile(paths, found);
  }

  const fp = getBucketFile(paths, bucket);
  const rows = readJsonlRecords(fp);
  const idx = rows.findIndex((r) => r.id === id);
  if (idx === -1) return null;
  rows[idx].summary = cleanSummary;
  rows[idx].lastConfirmedIso = new Date().toISOString();
  writeJsonlRecordsAtomic(fp, rows);
  return rows[idx];
}

function forgetMemory(opts, rawBucket, id, env = process.env) {
  const bucket = normalizeBucket(rawBucket);
  if (!bucket) throw new Error(`Invalid bucket "${rawBucket}"`);
  const paths = resolveMemoryPaths(opts, env);

  if (bucket === 'learned-skills') {
    const slug = validateStrictSlug(String(id || ''), 'learned-skill slug');
    const fullPath = assertContainedPath(paths.learnedSkillsDir, path.join(paths.learnedSkillsDir, `${slug}.md`), 'learnedSkill');
    if (!fs.existsSync(fullPath)) return false;
    fs.unlinkSync(fullPath);
    return true;
  }

  const fp = getBucketFile(paths, bucket);
  const rows = readJsonlRecords(fp);
  const next = rows.filter((r) => r.id !== id);
  if (next.length === rows.length) return false;
  writeJsonlRecordsAtomic(fp, next);
  return true;
}

function resetMemory(opts, rawBucket = null, keepPinned = false, env = process.env) {
  const paths = resolveMemoryPaths(opts, env);
  const targets = rawBucket ? [normalizeBucket(rawBucket)].filter(Boolean) : [...MEMORY_BUCKETS];
  if (targets.length === 0) throw new Error(`Invalid bucket "${rawBucket}"`);

  let removed = 0;
  for (const bucket of targets) {
    if (bucket === 'learned-skills') {
      const skills = readLearnedSkills(paths);
      for (const s of skills) {
        if (keepPinned && s.pinned) continue;
        const fp = assertContainedPath(paths.learnedSkillsDir, path.join(paths.learnedSkillsDir, `${s.slug}.md`), 'learnedSkill');
        try { fs.unlinkSync(fp); removed++; } catch { /* ignore */ }
      }
      continue;
    }
    const fp = getBucketFile(paths, bucket);
    const rows = readJsonlRecords(fp);
    const kept = keepPinned ? rows.filter((r) => r.pinned) : [];
    removed += rows.length - kept.length;
    if (rows.length > 0) writeJsonlRecordsAtomic(fp, kept);
  }
  return { scope: paths.scope, buckets: targets, keepPinned: Boolean(keepPinned), removed };
}

function selectDeviationMemories(opts = {}, queryContext = {}, env = process.env) {
  const inv = inspectMemory(opts, null, env);
  const maxTokens = clamp(
    queryContext.maxTokens ?? DEFAULT_INJECTION_TOKEN_BUDGET,
    200,
    MAX_INJECTION_TOKEN_BUDGET,
    DEFAULT_INJECTION_TOKEN_BUDGET
  );
  const queryTerms = new Set(
    String(queryContext.query || queryContext.boundary || '')
      .toLowerCase()
      .split(/[^a-z0-9_-]+/)
      .filter((t) => t.length >= 2)
  );

  const all = [
    ...inv.buckets.preferences,
    ...inv.buckets.insights,
    ...inv.buckets['learned-skills'],
    ...inv.buckets['dead-ends'],
  ];
  if (all.length === 0) return { scope: inv.scope, items: [], text: '', tokens: 0 };

  const scored = all
    .map((item) => {
      let score = (item.effectiveConfidence || 0.5) + (Number(item.grpoScore) || 0) * 0.5;
      if (item.pinned) score += 1.0;
      const hay = `${item.summary || ''} ${(item.tags || []).join(' ')}`.toLowerCase();
      for (const term of queryTerms) {
        if (hay.includes(term)) score += 0.4;
      }
      return { item, score };
    })
    .sort((a, b) => b.score - a.score);

  const chosen = [];
  const lines = [`EdgeLord 3-Tier Memory (${inv.scope}):`];
  for (const { item } of scored) {
    const pinMark = item.pinned ? '[PIN]' : '';
    const line = `- [${item.bucket}]${pinMark} (${item.id}) ${item.summary}`;
    const candidate = [...lines, line].join('\n');
    if (estimateTokens(candidate) > maxTokens) break;
    lines.push(line);
    chosen.push(item);
  }

  const text = chosen.length > 0 ? truncateToTokenBudget(lines.join('\n'), maxTokens) : '';
  return { scope: inv.scope, items: chosen, text, tokens: estimateTokens(text) };
}

function formatCompactMemoryDigest(root = process.cwd(), opts = {}, env = process.env) {
  const maxTokens = Math.min(DIGEST_TOKEN_BUDGET, Number(opts.maxTokens) || DIGEST_TOKEN_BUDGET);
  const inv = inspectMemory({ ...opts, root }, null, env);
  const totalTier1 =
    inv.counts.preferences + inv.counts.insights + inv.counts['learned-skills'] + inv.counts['dead-ends'];
  if (totalTier1 === 0 && inv.counts.grpoSignals === 0 && !inv.canonTruth) {
    return '';
  }

  const lines = [
    `EdgeLord Memory (${inv.scope}): prefs=${inv.counts.preferences}/${BUCKET_CAPS.preferences} · insights=${inv.counts.insights}/${BUCKET_CAPS.insights} · skills=${inv.counts['learned-skills']}/${BUCKET_CAPS['learned-skills']} · dead-ends=${inv.counts['dead-ends']}/${BUCKET_CAPS['dead-ends']} · grpo=${inv.grpoNet >= 0 ? '+' : ''}${inv.grpoNet}`,
  ];
  const top = selectDeviationMemories({ ...opts, root }, { maxTokens: Math.max(120, maxTokens - 60) }, env);
  for (const item of top.items.slice(0, 6)) {
    lines.push(`  - [${item.bucket}${item.pinned ? ':pin' : ''}] ${item.summary.slice(0, 120)}`);
  }
  return truncateToTokenBudget(lines.join('\n'), maxTokens);
}

function handleMemoryCommand(rawArgs = '', cwd = process.cwd(), env = process.env) {
  const tokens = String(rawArgs || '').trim().split(/\s+/).filter(Boolean);
  const verb = (tokens[0] || 'inspect').toLowerCase();

  try {
    if (verb === 'inspect' || verb === 'status' || verb === 'list') {
      const bucket = tokens[1] ? normalizeBucket(tokens[1]) : null;
      const inv = inspectMemory({ root: cwd }, bucket, env);
      const summary =
        `EDGELORD 3-Tier Memory (${inv.scope}, ${inv.isRegulated ? 'ENCLAVE-ISOLATED' : 'commercial'}): ` +
        `prefs=${inv.counts.preferences}/${BUCKET_CAPS.preferences}, ` +
        `insights=${inv.counts.insights}/${BUCKET_CAPS.insights}, ` +
        `learned-skills=${inv.counts['learned-skills']}/${BUCKET_CAPS['learned-skills']}, ` +
        `dead-ends=${inv.counts['dead-ends']}/${BUCKET_CAPS['dead-ends']}, ` +
        `grpo-signals=${inv.counts.grpoSignals} (net ${inv.grpoNet}).`;
      const digest = formatCompactMemoryDigest(cwd, {}, env);
      return digest ? `${summary}\n${digest}` : summary;
    }

    if (verb === 'pin' || verb === 'unpin') {
      const [, bucket, id] = tokens;
      if (!bucket || !id) return `Usage: /edgelord-memory ${verb} <bucket> <id>`;
      const updated = pinMemory({ root: cwd }, bucket, id, verb === 'pin', env);
      return updated
        ? `EDGELORD memory ${verb}ned: [${bucket}] ${id}.`
        : `EDGELORD memory entry not found: [${bucket}] ${id}.`;
    }

    if (verb === 'edit') {
      const [, bucket, id, ...rest] = tokens;
      if (!bucket || !id || rest.length === 0) return 'Usage: /edgelord-memory edit <bucket> <id> <new text>';
      const updated = editMemory({ root: cwd }, bucket, id, rest.join(' '), env);
      return updated
        ? `EDGELORD memory updated: [${bucket}] ${id} -> "${updated.summary}".`
        : `EDGELORD memory entry not found: [${bucket}] ${id}.`;
    }

    if (verb === 'forget' || verb === 'delete') {
      const [, bucket, id] = tokens;
      if (!bucket || !id) return 'Usage: /edgelord-memory forget <bucket> <id>';
      const ok = forgetMemory({ root: cwd }, bucket, id, env);
      return ok
        ? `EDGELORD memory forgotten: [${bucket}] ${id}.`
        : `EDGELORD memory entry not found: [${bucket}] ${id}.`;
    }

    if (verb === 'reset') {
      const keepPinned = tokens.includes('--keep-pinned');
      const bucketArg = tokens.slice(1).find((t) => !t.startsWith('--')) || null;
      const res = resetMemory({ root: cwd }, bucketArg, keepPinned, env);
      return `EDGELORD memory reset (${res.scope}): removed ${res.removed} record(s) from ${res.buckets.join(', ')}${keepPinned ? ' (pinned preserved)' : ''}.`;
    }

    return 'EDGELORD memory usage: /edgelord-memory [inspect [bucket]|pin <bucket> <id>|unpin <bucket> <id>|edit <bucket> <id> <text>|forget <bucket> <id>|reset [bucket] [--keep-pinned]]';
  } catch (err) {
    return `EDGELORD memory error: ${err && err.message ? err.message : String(err)}`;
  }
}

module.exports = {
  PERSONA_ID,
  MEMORY_BUCKETS,
  BUCKET_CAPS,
  COMPARTMENTS,
  REGULATED_COMPARTMENTS,
  SAFE_SLUG_RE,
  MAX_RECORD_BYTES,
  DIGEST_TOKEN_BUDGET,
  DEFAULT_INJECTION_TOKEN_BUDGET,
  MAX_INJECTION_TOKEN_BUDGET,
  UNTRUSTED_PAYLOAD_RE,
  REGULATED_MARKING_RE,
  GRPO_SIGNAL_DELTAS,
  normalizeBucket,
  normalizeCompartment,
  validateStrictSlug,
  assertContainedPath,
  resolveMemoryPaths,
  computeEffectiveConfidence,
  addMemoryRecord,
  readTeamTruth,
  writeTeamTruth,
  appendCausalEdge,
  recordGrpoSignal,
  inspectMemory,
  pinMemory,
  editMemory,
  forgetMemory,
  resetMemory,
  selectDeviationMemories,
  formatCompactMemoryDigest,
  handleMemoryCommand,
};
