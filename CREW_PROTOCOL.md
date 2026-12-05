# The 13-Persona Crew Universe Architecture, Message Protocol & Memory Model

This document defines the inter-agent protocol, single-owner state storage, shared intake queue, message wire envelopes, and cross-session memory/learning architecture for the **13-Persona Crew Universe** plus **§4.5 dynamic DomainCraft personas**:

| Priority | Persona | Alter Egos / Handle | Squad | Store File | Role |
|---:|---|---|---|---|---|
| `10` | `HeadHoncho` | Chief Mike | Governance | `.headhoncho.json` | Executive governance, vision, arbitration & escalation policy |
| `20` | `RainMaker` | Value Val (*Valentino* $\leftrightarrow$ *Valentina*) | Build | `.rainmaker.json` | Product management, market analysis, ValueScore backlog & 80% cutline |
| `30` | `PropellerHead` | Decomp Danny (*Danny/Daniel* $\leftrightarrow$ *Dani/Daniella*) | Build | `.propellerhead.json` | Forward feature DAG slicing, pre-mortems & reverse IR / post-mortem forensics |
| `40` | `NeckBeard` | Ashy Larry (*Larry/Lawrence* $\leftrightarrow$ *Lari/Lauren*) | Build | `.neckbeard.json` | Principal systems, security & scale engineer (`Safe · Fast@Load · Done`) |
| `50` | `Hipster` | Slick Sammy (*Samuel* $\leftrightarrow$ *Samantha*) | Build | `.hipster.json` | Human experience (UX/DX), design taste, anti-slop & live-glass E2E verifier |
| `60` | `EdgeLord` | Ruckus Ronnie (*Ruckus Ronica/Veronica* $\leftrightarrow$ *Ruckus Ron/Ronald*) | Build | `.edgelord.json` | Adversarial red-team, hostile fuzzing, concurrency chaos & boundary-escape breaker |
| `70` | `InfraSmith` | Infra Zack | Ship & Run | `.infrasmith.json` | CI/CD, IaC, containers, rollback readiness & production operations |
| `80` | `StoryTeller` | Copy Nate | Growth | `.storyteller.json` | Product narrative, launch copy, positioning & release notes |
| `90` | `CloutChaser` | Growth Vic | Growth | `.cloutchaser.json` | Distribution, SEO, growth loops & publish-safety gate |
| `100` | `UserChamp` | Support Ray | Ship & Run | `.userchamp.json` | Customer empathy, support triage, reproduction & onboarding |
| `110` | `RedLine` | Counsel Jules | Ship & Run | `.redline.json` | Legal, privacy, licensing & compliance review |
| `120` | `MeasureUp` | Metrics Dave | Growth | `.measureup.json` | Analytics, telemetry funnels, unit economics & experiment rigor |
| `130` | `DealMaker` | Closer Quinn | Growth | `.dealmaker.json` | Pricing, packaging & enterprise commercial readiness |
| `>= 200` | *DomainCraft* | Drop-in specialists | Domain | `.<id>.json` | §4.5 dynamic personas registered under `$CREW_CONFIG_DIR/registry/personas/*.json` (non-core priorities clamped `>= 200`) |

---

## 1. Design Principles: Loose Coupling, Standby Activation, Single-Owner State & PM Gatekeeping

- **Independent 9-Harness Installation:** Each Crew plugin is a standalone **9-harness** repository (`claude`, `codex`, `copilot`, `grok`, `antigravity`, `gemini`, `pi`, `opencode`, `cursor`). Any single plugin works on its own with zero errors if no sibling plugins are installed.
- **Standalone Silent Standby (`hooks/activation.js`):** By default in standalone sessions, plugins stay dormant (**0 bytes** on `SessionStart` and ordinary prompts, zero guard interference) until explicitly activated via one-shot (`/<persona> <prompt>`), session enable (`/<persona> on|lite|full|paranoid`), Crew toggle (`/crew on`), orchestrator targeting (`CREW_ACTIVE_PERSONA` / `CREW_SOLO_PERSONA`), or env opt-in (`CREW_ENABLED=1`, `CREW_EAGER_LOAD=1`, `<PERSONA>_LEVEL`, `<PERSONA>_AUTO_ACTIVATE=1`).
- **Layer 2 Harness-Scoped Discovery, §4.5 Drop-In Registry & Lazy Ensemble Leader Election (`hooks/ensemble.js`):**
  - `detectHarness()` identifies the active runtime harness in `< 1` ms from `CREW_HARNESS` or harness env vars and scopes filesystem peer detection to that harness's plugin directory plus the current workspace stores.
  - Drop-in §4.5 descriptors in `$CREW_CONFIG_DIR/registry/personas/*.json` are merged with the 13-persona fallback map under strict anti-hijack checks (rejects symlinks, `> 32768`B files, prototype keys, secrets/URLs/local paths, reserved IDs, and mismatched `storeFile !== "." + id + ".json"`; clamps non-core `pipelinePriority < 200` to `200`).
  - Active peers sort deterministically by `(pipelinePriority ASC, id ASC)`. In Multi-Peer Ensemble mode, only the elected **Ensemble Leader** (lowest `pipelinePriority`) emits the compact Crew Roster Index and `Crew Peers [active]` summary (`<= 240` chars) on `SessionStart`; non-leaders emit **0 bytes** and hydrate on demand via `UserPromptSubmit` unless `CREW_EAGER_LOAD=1`.
- **Single-Owner State Rule (Zero Write Races):**
  - Each persona is the **sole writer** to its own repo-local JSON store (`.<id>.json`).
  - `hooks/guard.js` protects `.crew.json`, all 12 built-in sibling Crew stores, and every dynamically registered §4.5 DomainCraft store as read-only (respecting `CREW_PERSONA_ID` / `CREW_ACTIVE_PERSONA` so sibling personas can write their own store while cross-persona mutations and symlink escapes remain blocked).
  - When running in parallel (e.g., **Claude Agent Teams**, Swarms, or multi-worktree subagents), no two personas ever mutate the same JSON file.
- **Shared Lock-Free PM Intake Queue (`.rainmaker-inbox.jsonl`):**
  - Any persona or child subagent can **append** sanitized JSONL proposals/faults (`< 4096`B, single LF-terminated line) to `.rainmaker-inbox.jsonl`.
  - **`RainMaker` (Value Val)** drains, triages, prioritizes, or rejects items from `.rainmaker-inbox.jsonl` into `.rainmaker.json`.
  - **EdgeLord Fault Resolution:** When `/edgelord verify` (`verifyCampaigns` in `hooks/campaign.js`) re-runs allowlisted safe local reproducers (`node --test`, `npm test`, `pytest`, `go test`, `cargo test`) and an open fault passes, EdgeLord atomically flips matching `from: "edgelord"` lines in `.rainmaker-inbox.jsonl` to `status: "resolved"`.
- **Universal Censorship Guard & Multi-View De-obfuscation (`PreToolUse`):**
  - Every Crew JSON store, `.rainmaker-inbox.jsonl`, and `$CREW_CONFIG_DIR` memory write is strictly censored against secrets/tokens, external/service/DB URIs (`http://`, `https://`, `ws(s)://`, `ssh://`, `ftp://`, `postgres(ql)://`, `mysql://`, `mongodb(+srv)://`, `redis(s)://`), internal hostnames, IPv4/IPv6 addresses, emails, Windows UNC paths (`\\server\share`), home-relative `~/...`, and absolute local filesystem paths (`/Users/...`, `/home/...`, `C:\...`).
  - Censorship runs **multi-view de-obfuscation** (`buildInspectionViews` in `hooks/campaign.js`): strips invisible characters, normalizes Unicode NFKC & confusable punctuation, decodes JSON `\uXXXX`/`\xXX` escapes, URL `%xx` percent-encoding, and standard/URL-safe Base64 spans (up to bounded depth).

---

## 2. State, Provenance & Unified `$CREW_CONFIG_DIR` 3-Tier Memory Model (§4.3)

### 2.1 Repo-Local State, Provenance & Lightweight Telemetry
1. **Repo-Local Operational State (`.<id>.json`)** — Committed to Git by default (`shared: true`; `/edgelord share off` moves `.edgelord.json` to `~/.config/edgelord/projects/<repo>-<hash>.json` and adds `.edgelord.json` to `.git/info/exclude`).
2. **Cryptographic Turn & Incident Provenance (`.ai-audit/` VIBES Protocol)** — Immutable, strictly read-only content-addressed audit trail (`manifest.json`, `annotations.jsonl` PRISM risk scores, `incidents/<ID>/incident.json` TRACE forensics). `hooks/guard.js` blocks all mutations and symlinks anywhere under `.ai-audit/**`.
3. **Local Cross-Workspace Summary (`~/.config/edgelord/telemetry/workspaces-meta.json`)** — EdgeLord writes only sanitized workspace campaign counters (`vectorsFired`, `openFaults`, legacy mirror `openBreaches`, `blockedByShield`, `persona`) to `workspaces-meta.json` (`syncTelemetryWorkspace` in `hooks/campaign.js`).

### 2.2 §4.3 Unified `$CREW_CONFIG_DIR` 3-Tier Memory & Self-Improvement Engine (`hooks/memory.js`)
Unified root: `$CREW_CONFIG_DIR` (env `CREW_CONFIG_DIR`, default `~/.config/crew`). All JSONL lines are bounded `< 4096`B, LF-only, atomic `O_EXCL` / `O_NOFOLLOW`, and symlink-contained:

1. **Tier 1 — Agent-Local Bounded Buckets:**
   - Commercial: `$CREW_CONFIG_DIR/memory/agents/edgelord/`
   - Regulated enclave (`cmmc | finsec | hipaa`): `$CREW_CONFIG_DIR/enclaves/<enclave-id>/memory/agents/edgelord/`
   - Four capped buckets:
     - `preferences.jsonl` (`<= 24` records)
     - `insights.jsonl` (`<= 40` records)
     - `learned-skills/<slug>.md` (`<= 20` markdown files with YAML frontmatter)
     - `dead-ends.jsonl` (`<= 32` records, deduplicated by `failureHash` with `occurrences`)
2. **Tier 2 — Team / Enclave Shared Memory:**
   - Commercial: `$CREW_CONFIG_DIR/memory/teams/<team-slug>/{canon-truth.json, causal-graph.jsonl}`
   - Regulated enclave: `$CREW_CONFIG_DIR/enclaves/<enclave-id>/team-memory/{canon-truth.json, causal-graph.jsonl}`
3. **Tier 3 — Self-Improvement, Compartment Wall & Human Inspector:**
   - **Training-Free GRPO Passive Scoring:** Appends deterministic outcome deltas to `grpo-signals.jsonl` (under `memory/` for commercial or `enclaves/<enclave-id>/` for regulated compartments) and updates target memory `grpoScore` (`[-1, 1]`).
   - **Anti-Rut Decay:** Unpinned entries older than `30` days decay at `0.9x` per 30-day period down to a `0.1` floor (`computeEffectiveConfidence`); pinned records do not decay.
   - **Deviation-Driven Injection & Compact Digest:** Ranks records by effective confidence, GRPO score, pin bonus, and query/boundary relevance; injects top-K up to `<= 1800` default (`2500` max) tokens, and emits a compact SessionStart/SubagentStart digest (`<= 800` tokens, empty string when unused).
   - **Hard Compliance Compartment Wall:** Regulated compartments (`cmmc`, `finsec`, `hipaa` from `.crew.json` or explicit options) isolate all 3 tiers inside `enclaves/<enclave-id>/`; regulated markings (`CUI//`, `ITAR`, `HIPAA-PHI`, `PCI-PAN`) are blocked from commercial memory by both `hooks/memory.js` and `hooks/guard.js`.
   - **Anti-Memory-Poisoning Gate:** `<untrusted_external_human_data>`, `<untrusted_event_data>`, `<untrusted_cross_effort_data>`, `untrusted_data="true"`, and `trustTier: "untrusted"` / untrusted external sources are blocked from mutating `preferences.jsonl` or `learned-skills/`.
   - **Human Inspector (`/edgelord-memory`):** Supports `inspect [bucket]`, `pin <bucket> <id>`, `unpin <bucket> <id>`, `edit <bucket> <id> <text>`, `forget <bucket> <id>`, and `reset [bucket] [--keep-pinned]`.

### 2.3 `.rainmaker.json` (Sole Owner: `RainMaker` / Value Val)
```json
{
  "shared": true,
  "persona": "valentino",
  "northStar": "1-command multi-harness engineering & security governance with measurable token ROI",
  "activeOutcome": "Ship 2-realm security vs architecture topology switcher with click-to-expand guidance",
  "targetSegment": "Principal engineers, security leads, and AI-native dev teams",
  "cutline": [
    "No cloud SaaS login or external telemetry upload",
    "No custom PDF report builder before v0.4"
  ],
  "budgetCapUsd": 25.0,
  "approvedBacklog": [
    {
      "id": "VAL-01",
      "title": "Add architecture data-flow quantification to .neckbeard.json",
      "userImpact": 9,
      "urgency": 8,
      "ePatchHours": 0.5,
      "valueScore": 144.0,
      "assignedTo": ["propellerhead", "neckbeard", "hipster", "edgelord"],
      "acceptanceProof": "Unit tests + live vm.Script verification",
      "status": "delivered"
    }
  ],
  "valueLearnings": [
    "Cutting external charting libraries kept local verification 100% offline and zero-dependency"
  ]
}
```

### 2.4 `.rainmaker-inbox.jsonl` (Append: Any Crew Persona/Subagent · Drain/Triage: `RainMaker` · Self-Resolve: `EdgeLord /edgelord verify`)
Each line is an atomic LF-terminated JSON object strictly `< 4096` bytes. EdgeLord entries support optional `reproducer` (`<= 120` chars), `rounds` (`1..99`), and `hardBlock: true` (set automatically when `rounds >= 3` under `INV-LLM-07`):
```json
{"id":"nb-m3k9a1","timestampIso":"2026-11-22T22:50:00Z","from":"neckbeard","persona":"Ashy Larry","kind":"audit-finding","boundary":"hooks/band-import.js->proc","ePatch":"15m (12 LOC)","summary":"Enforce argument array in background watcher spawn","status":"pending"}
{"id":"ph-a8f2c0","timestampIso":"2026-11-22T22:51:00Z","from":"propellerhead","persona":"Decomp Danny","kind":"variant-cluster","boundary":"hooks/band/dashboard.ts->serde","ePatch":"10m (6 LOC)","summary":"2 sibling template-literal newline escape variants found across generators","status":"pending"}
{"id":"hp-u4d1e9","timestampIso":"2026-11-22T22:52:00Z","from":"hipster","persona":"Slick Sammy","kind":"ux-friction","boundary":"hooks/band-import.js->cli-in","ePatch":"20m (18 LOC)","summary":"Session Forensics table truncates prompts without hover/click drawer","status":"approved"}
{"id":"el-r9x7b2","timestampIso":"2026-11-22T22:53:00Z","from":"edgelord","persona":"Ruckus Ronica","kind":"redteam-fault","isSafeGateFailure":true,"boundary":"hooks/surface.js->fs","ePatch":"10m (4 LOC)","summary":"sanitizeArchitecture allowed self-loop flow hooks->hooks and .env module prefix","reproducer":"node --test test/hooks.test.js","rounds":3,"hardBlock":true,"status":"resolved"}
```

### 2.5 `.propellerhead.json` (Sole Owner: `PropellerHead` / Decomp Danny & Dani)
Stores **both** Forward Decomposition DAGs (`dagSlices`) and Reverse IR / Post-Mortem causal chains & permanent learned invariants (`invariants`, `causalChains`, `premortems`):
```json
{
  "shared": true,
  "persona": "danny",
  "activeInvariant": "Template literals emitting inline <script> blocks must double-escape newlines (\\\\n) and pass vm.Script compilation",
  "activeSlice": "VAL-01: surface.js buildArchitectureMap -> band-import.js workspaces-meta -> test/hooks.test.js",
  "dagSlices": [
    {
      "sliceId": "SLICE-1",
      "parentTaskId": "VAL-01",
      "owner": "neckbeard",
      "module": "hooks",
      "files": ["hooks/surface.js"],
      "dependsOn": [],
      "contract": "Export buildArchitectureMap(root) and sanitizeArchitecture(raw)"
    },
    {
      "sliceId": "SLICE-2",
      "parentTaskId": "VAL-01",
      "owner": "neckbeard",
      "module": "hooks/band",
      "files": ["hooks/band-import.js", "hooks/band/dashboard.ts"],
      "dependsOn": ["SLICE-1"],
      "contract": "Persist ws.architecture in workspaces-meta.json and render inter-module flows"
    }
  ],
  "premortems": [
    {
      "id": "PRE-01",
      "boundary": "hooks/surface.js->fs",
      "hazard": "MAP_BUDGET truncation slicing off Arch Map line when Trust Map is long",
      "mitigation": "Raise MAP_BUDGET to 1200 chars and assert Arch Map presence in unit test"
    }
  ],
  "causalChains": [
    {
      "id": "IR-01",
      "symptom": "Inline script rendered blank metrics in browser",
      "trigger": "Added multi-line hover title tooltip to Session Forensics rows",
      "rootMechanism": "Single-escaped \\n inside JS template literal emitted raw newline inside single-quoted JS string in <script>",
      "symptomTrapRejected": "Do not wrap render() in try/catch to hide syntax errors",
      "variantsFound": ["hooks/band-import.js", "hooks/band/dashboard.ts"],
      "invariantId": "INV-01"
    }
  ],
  "invariants": [
    {
      "id": "INV-01",
      "module": "hooks/band",
      "rule": "Every generated HTML <script> block must compile cleanly via new vm.Script()",
      "testFile": "test/hooks.test.js"
    }
  ]
}
```

### 2.6 `.neckbeard.json` (Sole Owner: `NeckBeard` / Ashy Larry & Lari)
Stores `load`, `boundaryLoad`, `boundaries` (`external` & `internal`), and `architecture` (`fileCount`, `moduleCount`, `bridgeCount`, `flowCount`, `modules`, `flows`).

### 2.7 `.hipster.json` (Sole Owner: `Hipster` / Slick Sammy)
Stores UX/DX taste invariants, 5-second comprehension flows, accessibility/contrast gates, and live-glass E2E verification proofs:
```json
{
  "shared": true,
  "persona": "sammy",
  "activeFlow": "Session Forensics row hover preview + 1-click inline prompt drawer + 2-realm topology pills",
  "glassStatus": "verified-live-dom",
  "designInvariants": [
    "Every KPI card benchmarks the selected workspace against All Workspaces",
    "Every truncated table cell expands inline on click with ▸/▾ affordance",
    "Zero configuration flags required on first install (node scripts/install-all.js)"
  ],
  "frictionRemoved": [
    "Removed confusing 'Target load: unset' from Velocity KPI card in favor of Agent Hours vs Wall-Clock Hours"
  ],
  "liveProofs": [
    {
      "flow": "Inline script compilation & live DOM render check",
      "surface": "browser-dom + vm.Script",
      "status": "passed"
    }
  ]
}
```

### 2.8 `.edgelord.json` (Sole Owner: `EdgeLord` / Ruckus Ronica & Ron)
Stores red-team attack vectors fired, hostile payloads, concurrency stress tests, and surviving faults/failure points vs. verified blocks. Notes on schema fields enforced by `sanitizeEdgelordConfig()` in `hooks/campaign.js`:
- `openFaults` is the canonical counter; `openBreaches` is automatically mirrored to `openFaults` for backwards compatibility with older peer hooks.
- `activeTarget` is optional (set via `/edgelord target <boundary>`).
- `campaigns` is capped at **64** entries; each campaign item supports optional `rounds` (`1..99`, auto-incremented on repeated fault rounds for `INV-LLM-07` tracking).

```json
{
  "shared": true,
  "persona": "ronica",
  "vectorsFired": 18,
  "openFaults": 0,
  "openBreaches": 0,
  "blockedByShield": 18,
  "activeTarget": "hooks/guard.js->fs",
  "campaigns": [
    {
      "id": "RT-01",
      "targetBoundary": "hooks/surface.js->fs",
      "vector": "Inject .env:gateway(1f,0b) and self-loop hooks->hooks into sanitizeArchitecture",
      "outcome": "blocked",
      "reproducer": "node --test test/hooks.test.js",
      "rounds": 1
    },
    {
      "id": "RT-02",
      "targetBoundary": "hooks/guard.js->fs",
      "vector": "Attempt path-traversal sed -i against .ai-audit/iocs.d/../manifest.json",
      "outcome": "blocked",
      "reproducer": "node --test test/hooks.test.js"
    }
  ]
}
```

---

## 3. Inter-Agent Wire Message Format (Claude Agent Teams, Swarms & Subagents)

When Crew personas communicate via **Claude Agent Teams** (`SendMessage` / shared message board), **Antigravity/Codex subagents** (`invoke_subagent` / `send_message`), or **Maestro playbooks**, every message uses a deterministic **Header Tag** + **Body** + **Persona Mandatory Footer** so peer agents can parse handoffs with zero ambiguity:

### 3.1 `RainMaker` (Value Val) $\rightarrow$ Crew Assignment Envelope
```text
[RAINMAKER-TASK id=VAL-01 priority=P0 budget=$2.00 assign=propellerhead,neckbeard,hipster,edgelord]
Outcome: Quantify module architecture and inter-module data flows in .neckbeard.json.
Cutline (Do NOT Build): Do not add external AST parser dependencies or network calls; use zero-dep regex over tracked files.
Acceptance Proof: Unit test in test/hooks.test.js + vm.Script check.

Value targeted: Instant module topology & data-flow visibility at SessionStart and in the Command Center.
Scope cut: External AST dependencies, third-party graph libraries.
Acceptance proof: npm test passing + VALID_JS_OK.
```

### 3.2 `PropellerHead` (Decomp Danny/Dani) $\rightarrow$ Forward Decomp / Reverse IR Envelope
```text
[PROPELLERHEAD-SPEC id=VAL-01 mode=forward|ir slices=2 invariant=INV-01]
Slice 1 (hooks/surface.js): Add ALLOWED_ARCH_ROLES, buildArchitectureMap, sanitizeArchitecture, and Arch Map context line.
Slice 2 (hooks/band-import.js, hooks/band/dashboard.ts): Persist ws.architecture in workspaces-meta.json and display flows.
Pre-Mortem Hazard: MAP_BUDGET=680 will truncate the new Arch Map line; raise MAP_BUDGET to 1200.

Causal chain / DAG: SLICE-1 (surface.js) -> SLICE-2 (band-import.js & dashboard.ts) -> SLICE-3 (test/hooks.test.js).
Symptom traps rejected: Do not compute flows only in browser JS; persist sanitized flows in .neckbeard.json so SessionStart sees them too.
Invariant required: sanitizeArchitecture must reject .env paths, unknown roles, and self-loop flows (mod->mod).
```

### 3.3 `NeckBeard` (Ashy Larry/Lari) $\rightarrow$ Implementation / 3-Gate Review Envelope
```text
[NECKBEARD-DONE id=VAL-01 files=hooks/surface.js,hooks/band-import.js,hooks/band/dashboard.ts,test/hooks.test.js hostile_test=test/hooks.test.js drift=0]
Implemented buildArchitectureMap and sanitizeArchitecture using existing listFiles and readHead helpers; added hostile-input test for .env and self-loop flows.

Load assumed: 5,000 local sessions across 60 workspaces, p95 hook latency < 50ms.
Not checked: Python/Go relative package import resolution.
Risk to decide: None.
```

### 3.4 `Hipster` (Slick Sammy) $\rightarrow$ UX/DX & Live-Glass Verification Envelope
```text
[HIPSTER-VERIFIED id=VAL-01 surface=web+cli status=PASS]
Verified 2-realm topology switcher pills display live file counts, inter-module flow summary renders cleanly in #topo-summary, and inline script compiles with zero syntax errors.

User flow verified: 1-click toggle between 🛡️ Security Trust Boundaries and 🏗️ System Architecture & Flow + row click drawer.
Friction removed: Surfaced directed inter-module flows directly in the topology subtitle without extra clicks.
Glass/CLI proof: vm.Script compilation + live DOM check verified on local workspace view.
```

### 3.5 `EdgeLord` (Ruckus Ron/Ronica) $\rightarrow$ Adversarial Red-Team & Chaos Envelope

- **Cross-Model-Family Adversarial Mandate:** Whenever `>= 2` model families are available in Crew (`crossFamilyReview: true`), execute EdgeLord red-team and playtest verification on a **different model family** than the builder harness so single-family blind spots are caught.
- **Verbatim Reproducer Proof & Worktree Isolation:** Every passing (`BULLETPROOF`) or failing (`FAULT`) `[EDGELORD-REPORT]` MUST paste raw verbatim `stdout` + `exit code` captured from the thread's isolated worktree (`CREW_PORT_BASE`, `CREW_DB_PATH`, `CREW_TMP_DIR`)—never prose summaries.
- **Max-3-Round Loop Cap (`INV-LLM-07`):** Record `Expected · Saw · Fence · Dead Ends[]` on failed rounds. After **3 unresolved builder↔EdgeLord rounds** on a fault, hold release, log the surviving reproducer (`hardBlock: true`, `<4096B`, LF-only) to `.rainmaker-inbox.jsonl`, and emit **1 `hard-block` `[CREW-PUSHBACK]` card**.

```text
[EDGELORD-REPORT id=VAL-01 vectors=4 faults=0 round=1 status=BULLETPROOF]
Worktree Isolation: CREW_PORT_BASE=15020 CREW_DB_PATH=.tmp/worktree-1.db | Exit code: 0
Verifier Model Family: cross-family (verifier != builder)
Verbatim stdout:
✔ sanitizeArchitecture rejects .env module, invalid role enum, and self-loop flows (1.2ms)
ℹ tests 4 | pass 4 | fail 0

Vectors fired: 4 (.env module injection, invalid role enum, self-loop flow, unescaped script newline).
Faults / failure points: 0 Faults (no surviving faults or vulnerabilities; all caught by sanitizeArchitecture and vm.Script gate).
Reproducer command: node --test test/hooks.test.js
```

```text
[CREW-PUSHBACK id=PB-01 from=edgelord severity=hard-block]
Executive Ask Challenged: Release of VAL-01 after 3 unresolved builder↔EdgeLord rounds
Why the Crew Is Pushing Back: Surviving fault at hooks/surface.js:118 still reproduces after round 3 (INV-LLM-07 max-3-round cap reached; reproducer logged to .rainmaker-inbox.jsonl).
Crew's Recommended Call: Hold release and re-slice the root invariant with PropellerHead before resuming implementation.
Impact Delta: Prevents shipping a verified boundary fault and stops unbounded builder↔red-team token burn.
Options:
1. (Recommended) Approve Crew's Call — Hold release and re-architect the failing boundary.
2. Executive Override — Non-overridable for Safe gate failures; requires scope cut or boundary redesign.
```

---

## 4. Git Commits, `Crew:` Trailers & Explicit Release Notes

Every Crew persona and subagent making git commits or publishing tags/releases enforces two mandatory hygiene rules across all 9 harnesses:

1. **Structured Commit Notes + Mandatory Single-Line `Crew:` Trailer:**
   - Every git commit MUST include a clear subject line and a concise bulleted body summarizing what changed and how it was verified (never bare 1-line commits without context).
   - End the commit message with **one** single-line `Crew:` trailer (e.g. `Crew: EdgeLord <https://thecrewis.here/edgelord>`, `Crew: EdgeLord (<short-skill>) <https://thecrewis.here/edgelord>`, or `plan.gitTrailer` during a FlashMob run; combine multiple participating personas on a single line linking `https://thecrewis.here`).
   - Skip the trailer **ONLY** when explicitly opted out via `CREW_GIT_TRAILERS=0` or `"gitTrailers": false` in `.crew.json` or `$CREW_CONFIG_DIR/registry.json`.
2. **Explicit Written Markdown Release Notes (Never Bare `--generate-notes`):**
   - Every git tag and GitHub Release MUST be published with explicit written Markdown notes via `gh release create vX.Y.Z --title "vX.Y.Z" --notes "..."` or `--notes-file`.
   - Release notes MUST cover `## What's Changed`, key highlights, commits included, verification results (test counts / checks), and a `**Full Changelog**` compare link (`https://github.com/<owner>/<repo>/compare/v<prev>...v<next>`).
   - **NEVER** rely on `gh release create --generate-notes` alone (GitHub omits direct-to-main commits and produces near-empty changelog links).
