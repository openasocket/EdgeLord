# EdgeLord — Maestro Engineering Specification (`SPEC.md`)

## 1. Goal & Scope

Build **`EdgeLord`** (`openasocket/EdgeLord`), a 100% standalone, zero-dependency, 9-harness AI agent plugin framework starring **`Ruckus Ronnie`** (**Ruckus Ronica / Veronica** $\leftrightarrow$ **Ruckus Ron / Ronald**).

`EdgeLord` shares the 9-harness portability architecture of the Crew Universe (`claude`, `codex`, `copilot`, `grok`, `antigravity`, `gemini`, `pi`, `opencode`, `cursor` — i.e., `Claude Code`, `OpenAI Codex`, `GitHub Copilot CLI`, `Grok CLI`, `Antigravity CLI`, `Gemini CLI`, `Pi / Oh My Pi`, `OpenCode / Kilo Code`, `Cursor`) while owning **Adversarial Input Fuzzing, Concurrency & Load-Spike Chaos Testing, and Trust-Boundary / Prompt-Injection Red-Teaming**.

---

## 2. Target Repository Layout

```text
EdgeLord/
├── AGENTS.md                        # <= 110 line core EdgeLord ruleset (matches skills/edgelord/SKILL.md body)
├── README.md                        # Product documentation, badge, 3 branches, 3 gates, install guide
├── INSTALL.md                       # 9-harness installation, upgrade & troubleshooting guide
├── LICENSE                          # GNU AGPL-3.0-only license
├── SPEC.md                          # This Maestro engineering specification
├── CREW_PROTOCOL.md                 # 13-Persona Crew Universe + §4.5 dynamic DomainCraft personas protocol & memory spec
├── package.json                     # Zero-dependency Node package ("name": "edgelord", "version": "0.2.4")
├── plugin.json                      # Root plugin manifest (skills, agents; no hooks key)
├── crew-persona.json                # §4.5 self-describing persona descriptor (id: edgelord, pipelinePriority: 60)
├── gemini-extension.json            # Gemini CLI manifest (contextFileName: AGENTS.md)
├── .edgelord.json                   # Sanitized repo-local red-team & chaos store (sole writer: EdgeLord)
├── .gitignore                       # Ignores /.crew/graph.json, /.propellerhead-graph/, /rustygraphify-out/, /.sloptimize/, local caches & temp state
├── .claude-plugin/
│   ├── plugin.json                  # Claude Code plugin manifest (declares hooks: ["./hooks/claude-hooks.json"])
│   └── marketplace.json             # Claude Code marketplace descriptor
├── .codex-plugin/
│   └── plugin.json                  # OpenAI Codex plugin manifest (no hooks key)
├── .cursor-plugin/
│   ├── plugin.json                  # Cursor plugin manifest (rules, skills, agents, hooks: "./hooks/cursor-hooks.json")
│   └── marketplace.json             # Cursor marketplace descriptor
├── .crew/
│   └── sparks.example.yaml          # Crew Spark delta-only config template
├── .github/
│   ├── copilot-instructions.md      # GitHub Copilot instructions
│   ├── plugin/plugin.json           # GitHub Copilot CLI plugin manifest (no hooks key)
│   └── workflows/ci.yml             # CI workflow (contents: read, runs npm test)
├── .grok-plugin/
│   └── marketplace.json             # Grok CLI plugin manifest
├── .maestro/                        # Gitignored directory; legacy-tracked playbooks below (excluded from package.json npm pack allowlist & .github/workflows/ci.yml)
│   └── playbooks/
│       ├── EDGELORD-HARDENING-01.md # Legacy-tracked hardening playbook 01 (excluded from npm pack)
│       └── EDGELORD-HARDENING-02.md # Legacy-tracked hardening playbook 02 (excluded from npm pack)
├── .opencode/
│   └── plugins/edgelord.mjs         # OpenCode & Kilo Code adapter
├── pi-extension/
│   ├── index.js                     # Pi & Oh My Pi TUI status bar & /edgelord (/ruckus, /ronnie) commands
│   └── package.json                 # Pi extension package descriptor
├── rules/
│   └── edgelord.mdc                 # Cursor rule file (alwaysApply: false & core EdgeLord directives)
├── agents/
│   ├── edgelord.md                  # Native subagent definition (@edgelord / Ruckus Ron & Ronica, maxTurns: 500)
│   └── edgelord-redteam.md          # Read-only Red-Team & Chaos Auditor subagent (maxTurns: 500)
├── assets/                          # Dual-persona artwork & icons (logo*.png, ron-*, ronica-*, duo-hero.png, hero-character.png, badge.{svg,png}, seal.{svg,png}, favicon.ico, edgelord.icns, apple-touch-icon.png, icon-{16..512}.png)
├── skills/
│   ├── edgelord/
│   │   ├── SKILL.md                 # Core Hostile Escalation Ladder & 3 Gates (Broken-or-Bulletproof, No-Happy-Path-Mocks, Logged-to-Inbox)
│   │   └── agents/openai.yaml       # OpenAI Codex skill metadata
│   ├── edgelord-fuzz/
│   │   ├── SKILL.md                 # Branch 1: Hostile input, path traversal, symlink, prototype-pollution & serializer fuzzing
│   │   └── agents/openai.yaml       # OpenAI Codex skill metadata
│   ├── edgelord-chaos/
│   │   ├── SKILL.md                 # Branch 2: Concurrency races, double-submits, non-idempotent retries & load-envelope spikes
│   │   └── agents/openai.yaml       # OpenAI Codex skill metadata
│   ├── edgelord-redteam/
│   │   ├── SKILL.md                 # Branch 3: Cross-tenant IDOR auth bypass, [ext]->[int] bridge escape, DLP/innerHTML & prompt injection
│   │   └── agents/openai.yaml       # OpenAI Codex skill metadata
│   ├── edgelord-gain/
│   │   ├── SKILL.md                 # Local telemetry: vectors fired, faults found vs. resolved, boundary survival rate
│   │   └── agents/openai.yaml       # OpenAI Codex skill metadata
│   └── edgelord-memory/
│       ├── SKILL.md                 # §4.3 Unified $CREW_CONFIG_DIR 3-Tier Memory Inspector (inspect|pin|unpin|edit|forget|reset)
│       └── agents/openai.yaml       # OpenAI Codex skill metadata
├── lib/
│   └── fs-safe.js                   # Zero-dep symlink rejection, O_NOFOLLOW bounded reads, O_EXCL atomic writes, copyTreeSafe
├── hooks/
│   ├── claude-hooks.json            # 5 Claude hooks: SessionStart, SubagentStart, UserPromptSubmit, PreToolUse, Stop (hooks/stop.js)
│   ├── cursor-hooks.json            # 4 Cursor hooks: sessionStart, subagentStart, beforeSubmitPrompt, preToolUse (hooks/cursor-adapter.js)
│   ├── activation.js                # Standalone Silent Standby, /crew on|off|status, /<persona> on|off|status, one-shot & env opt-in
│   ├── lib.js                       # Level, persona (ron|ronica), rules loader, token budgeting, $CREW_CONFIG_DIR & guard stats helpers
│   ├── ensemble.js                  # 13-persona fallback + §4.5 dynamic registry discovery, Layer 2 harness scoping & lazy leader election
│   ├── corpus.js                    # 7 hostile vector arrays + runHostileCampaign, runConcurrencyChaos, generateLoadSpikePayload
│   ├── campaign.js                  # .edgelord.json store, .neckbeard.json + scanFallbackBridgeTargets() selector, INV-LLM-07 cap, censorship
│   ├── memory.js                    # §4.3 Unified $CREW_CONFIG_DIR 3-Tier Memory, GRPO scoring, Anti-Rut decay, Enclave Wall & Inspector
│   ├── tooling.js                   # Tri-state SlopTimize (`st`) and CrewGraph (`crew-graph`) graph-navigation policy, Option A ownership handoff & lazy prompt loader
│   ├── guard.js                     # PreToolUse guard: secrets/GENERIC_SECRET/UNSAFE_*, .ai-audit/**, sibling stores, censorship, mocks, DLP, innerHTML, memory/enclave walls
│   ├── prompt.js                    # UserPromptSubmit: /|@|$ commands, on|enable|off|disable|status, levels/ultra, persona, target, corpus, verify, share, memory, crew, one-shot, branch slashes
│   ├── session-start.js             # Standalone Standby (0B), lazy ensemble leader election (CREW_EAGER_LOAD=1), rules + targets + PRISM + tooling + memory digest
│   ├── subagent-start.js            # Scoped child subagent injection (EDGELORD_SUBAGENTS=0), skips utility & sibling Crew subagents
│   ├── stop.js                      # Layer 2 Stop gate: enforces red-team/DLP/innerHTML audit before finishing when source files were modified
│   └── cursor-adapter.js            # Cursor hooks.json v1 adapter (shell: false, fail-closed exit code 2 on PreToolUse deny)
├── scripts/
│   ├── install-all.js               # Cross-platform 9-harness installer/updater with selective --harness csv, --antigravity-mode & --sloptimize/--graph-nav
│   ├── antigravity-mode.js          # Reversible Antigravity 1x skills vs 4x custom-agents mode switcher (agents <-> agents.disabled + GEMINI.md)
│   ├── codex-config.js              # Safe Codex config.toml legacy multi_agent migrator via Codex app server
│   ├── cursor-sync.js               # Fail-closed Cursor plugin/skills/rules sync & idempotent ~/.cursor/hooks.json merger
│   └── build-assets.py              # Offline dual-persona icon, badge & seal generator (excluded from npm package allowlist)
└── test/
    ├── activation.test.js           # Standalone standby, /crew, one-shot & env opt-in activation tests
    ├── antigravity-mode.test.js     # Reversible Antigravity 1x/4x mode & symlink-safety tests
    ├── assets-xml.test.js           # SVG/XML integrity & asset parity checks
    ├── cursor.test.js               # Cursor hooks adapter, fail-closed deny & cursor-sync tests
    ├── graph-nav.test.js            # Tri-state tooling policy, lazy prompt loading & zero eager guide bloat tests
    ├── hardening.test.js            # Filesystem safety (lib/fs-safe.js), symlink rejection & installer hardening tests
    ├── harness-targeting.test.js    # Selective --harness csv installer & Layer 2 harness-scoped peer detection tests
    ├── hooks-hardening.test.js      # Guard bypass resistance, DLP/innerHTML sinks, Stop gate & multi-view de-obfuscation tests
    ├── hooks.test.js                # Unit tests for hostile payload corpus, .edgelord.json censorship, memory & inbox fault logging
    └── portable.test.js             # 9-harness manifest parity, AGENTS.md === skills/edgelord/SKILL.md, crew-persona.json & forbidden terms
```

---

## 3. Core Functional Requirements for Maestro Implementation

### 3.1 Single-Owner Red-Team & Chaos Store (`.edgelord.json`)
- **`hooks/campaign.js` & `hooks/corpus.js`:**
  - Manages `.edgelord.json` (shared in Git by default; `/edgelord share off` moves it to `~/.config/edgelord/projects/<repo>-<hash>.json` and adds `.edgelord.json` to `.git/info/exclude`). Caps stored campaigns at 64 entries and mirrors `openFaults` to legacy `openBreaches` for backwards compatibility with sibling Crew hooks.
  - Reads `.neckbeard.json` `boundaries` and `architecture.flows` to automatically select high-priority **Cross-Boundary Bridge Targets (`[ext] ➔ [int]`)** (files appearing in both `boundaries.external` and `boundaries.internal`). When `.neckbeard.json` is absent or has empty boundaries, `selectBridgeTargets()` falls back to **`scanFallbackBridgeTargets()`** (zero-dependency regex scan over tracked source files, bounded `O_NOFOLLOW` head reads).
  - Supports `"persona": "ronica" | "ron"` (default `"ronica"`, toggled via `/edgelord persona ron|ronica` or `/ruckus persona ron`) and optional `"activeTarget"`.
  - Exports all **7** deterministic hostile payload vector arrays in `hooks/corpus.js` (`PATH_TRAVERSAL_VECTORS`, `PROTO_POLLUTION_VECTORS`, `SCRIPT_BREAKOUT_VECTORS`, `SHELL_METACHAR_VECTORS`, `SQL_INJECTION_VECTORS`, `PROMPT_INJECTION_VECTORS`, `IDOR_AUTH_VECTORS`) plus `runHostileCampaign`, `runConcurrencyChaos`, and `generateLoadSpikePayload` for local execution inside ephemeral `os.tmpdir()` sandboxes.
  - Logs surviving faults (`outcome: "fault"`, also accepting legacy `"breach"`) to `.edgelord.json` and appends a `"kind": "redteam-fault"` proposal (`isSafeGateFailure: true`, `< 4096`B LF-only, optional `reproducer <= 120` chars, `rounds 1..99`, `hardBlock: true` at `>= 3`) to `.rainmaker-inbox.jsonl`.
  - Enforces strict multi-view censorship (`checkEdgelordJson` / `checkCrewStoreJson` / `findSensitiveViolation`): strips invisible characters, normalizes NFKC/confusables, decodes JSON unicode/hex escapes, URL `%xx`, and Base64 tokens to block secrets, external/service/DB URIs (`http(s)://`, `ws(s)://`, `ssh://`, `ftp://`, `postgres(ql)://`, `mysql://`, `mongodb(+srv)://`, `redis(s)://`), internal hostnames, IPv4/IPv6 addresses, emails, UNC paths (`\\server\share`), `~/...`, and absolute local paths.
  - Reads `.ai-audit/annotations.jsonl` and `.ai-audit/incidents/` read-only (`readVibesHotspots`) to surface PRISM high-risk hotspots and active incidents, and syncs sanitized workspace totals to `~/.config/edgelord/telemetry/workspaces-meta.json`.
  - **`INV-LLM-07` Max-3-Round Loop Cap & Verification:** `evaluateFaultRoundCap` and `formatHardBlockPushbackCard` enforce the 3-round builder↔EdgeLord cap, setting `hardBlock: true` and emitting a `hard-block` `[CREW-PUSHBACK]` card when unresolved at round 3. `verifyCampaigns` (`/edgelord verify`) executes allowlisted safe local reproducers (`node --test`, `npm test`, `pytest`, `go test`, `cargo test`) with `shell: false` in the isolated worktree (`CREW_PORT_BASE`, `CREW_DB_PATH`, `CREW_TMP_DIR`) and atomically marks resolved `from: "edgelord"` entries in `.rainmaker-inbox.jsonl` as `status: "resolved"`.

### 3.2 `PreToolUse` Guard & `UserPromptSubmit` Commands (`hooks/guard.js`, `hooks/prompt.js`)
- **`hooks/guard.js`** (active at `full` and `paranoid`; no-op at `lite`/`off` or standby):
  - Blocks hard-coded provider secrets (`SECRETS`), literal credential assignments (`GENERIC_SECRET`), `UNSAFE_CODE` (TLS verification disabled), and `UNSAFE_SHELL` (pipe-to-shell, insecure TLS, `chmod 777`, `git --no-verify`).
  - Blocks **all** writes, deletions, and symlink creation/traversal under `.ai-audit/**` (including `ln`/`ln -s` source inspection and `fs.realpathSync` resolution).
  - Enforces the Single-Owner Store Rule across `.crew.json`, all 12 built-in sibling Crew stores, and dynamically registered §4.5 DomainCraft stores (respecting `CREW_PERSONA_ID` / `CREW_ACTIVE_PERSONA` so sibling personas can write their own stores while cross-persona writes remain blocked).
  - Blocks uncensored writes to `.edgelord.json` and `.rainmaker-inbox.jsonl` (file tools, `apply_patch`, and shell redirects/scripts) using multi-view de-obfuscation.
  - Blocks Gate 2 happy-path mock cheats in test files (`findHappyPathMockCheat`).
  - Enforces **Source Comment & Fixture DLP** (`findSourceDlpViolation`: real-format US SSNs and Luhn-valid payment card PANs across full text including comments/fixtures) and **DOM XSS sink blocking** (`findDynamicInnerHtml`: non-empty `.innerHTML =` / `.outerHTML =` assignments in JS/TS/HTML/Vue/Svelte files).
  - Enforces the **Anti-Memory-Poisoning Gate** (blocks `<untrusted_*_data>` / `trustTier: "untrusted"` writes to `preferences.jsonl` or `learned-skills/`) and **Hard Compliance Compartment Wall** (blocks `CUI//`, `ITAR`, `HIPAA-PHI`, `PCI-PAN` outside `enclaves/<enclave-id>/`) in `$CREW_CONFIG_DIR`.
- **`hooks/prompt.js`:**
  - Accepts `/`, `@`, and `$` prefixes with `edgelord`, `edgelord:edgelord`, `ruckus`, and `ronnie` aliases (plus plain `stop edgelord`, `edgelord off`, `ruckus off`, `ronnie off`).
  - Supports `on` / `enable`, `off` / `disable`, `status`, levels (`lite`, `full`, `paranoid`, `ultra` -> `paranoid`), `persona [ron|ronica]`, `target|targets [boundary]`, `corpus [all|path|proto|script|shell|sql|prompt|idor]`, `verify`, `share [on|off]`, `memory [...]`, `crew`, one-shot prompts (`/<alias> [level] <prompt>`), branch slash commands (`/<alias>-{fuzz,chaos,redteam,gain,memory}`), and global `/crew on|off|status` (plus `enable|start|disable|stop crew`).

### 3.3 Unified `$CREW_CONFIG_DIR` 3-Tier Memory & Enclave Wall (`hooks/memory.js` — §4.3)
- Resolves root from `CREW_CONFIG_DIR` (default `~/.config/crew`) with strict slug validation, path/symlink containment, and `< 4096`B LF-only JSONL records:
  - **Tier 1 (Agent-Local):** `memory/agents/edgelord/` with 4 capped buckets — `preferences.jsonl` (`<= 24`), `insights.jsonl` (`<= 40`), `learned-skills/<slug>.md` (`<= 20`), `dead-ends.jsonl` (`<= 32`).
  - **Tier 2 (Team / Enclave Shared):** commercial `memory/teams/<team-slug>/{canon-truth.json, causal-graph.jsonl}` vs. regulated `enclaves/<enclave-id>/{memory/agents/edgelord/, team-memory/{canon-truth.json, causal-graph.jsonl}, grpo-signals.jsonl}` for `cmmc | finsec | hipaa`.
  - **Tier 3 (Self-Improvement & Inspector):** passive GRPO signal scoring (`grpo-signals.jsonl`), Anti-Rut confidence decay (`> 30` days, `0.9x` per 30-day period, floor `0.1`; pinned entries exempt), Deviation-Driven top-K injection (`<= 1800` default / `2500` max tokens), compact digest (`<= 800` tokens, empty when unused), Anti-Memory-Poisoning Gate, Hard Compliance Compartment Wall, and `/edgelord-memory` inspector (`inspect`, `pin`, `unpin`, `edit`, `forget`, `reset [--keep-pinned]`).

### 3.4 Dynamic Presence Registry & Lazy Ensemble Coexistence (`crew-persona.json`, `hooks/ensemble.js` — §4.5)
- `crew-persona.json` defines EdgeLord's locked §4.5 self-describing descriptor (`schemaVersion: 1`, `id: "edgelord"`, `kind: "universal"`, `squad: "build"`, `pipelinePriority: 60`, `storeFile: ".edgelord.json"`, `wireEnvelope: "[EDGELORD-REPORT]"`, `enclaveAware: true`, `installerTargets` for all 9 harnesses).
- `hooks/ensemble.js` merges the 13 built-in Crew personas (`headhoncho:10` .. `dealmaker:130`) with drop-in descriptors in `$CREW_CONFIG_DIR/registry/personas/*.json` (anti-hijack checks: rejects symlinks, `> 32768`B files, prototype keys, sensitive text, reserved IDs, and `storeFile !== "." + id + ".json"`; clamps non-core `pipelinePriority < 200` to `200`).
- Layer 2 `detectHarness()` (`< 1` ms, zero I/O) scopes peer detection to the active harness (`CREW_HARNESS` override or harness env vars). In Multi-Peer Ensemble mode, only the lowest-`pipelinePriority` leader emits the compact Crew Roster Index on `SessionStart`; non-leaders emit `0` bytes and hydrate on demand via `UserPromptSubmit` unless `CREW_EAGER_LOAD=1`.

### 3.5 Standalone Standby Activation, Subagent Scoping & Layer 2 `Stop` Gate (`hooks/activation.js`, `hooks/session-start.js`, `hooks/subagent-start.js`, `hooks/stop.js`)
- **Standalone Silent Standby (`hooks/activation.js`):** Emits **0 bytes** on `SessionStart` and ordinary prompts with zero guard interference until explicitly activated via one-shot (`/<persona> <prompt>`), session enable (`/<persona> on|lite|full|paranoid`), Crew toggle (`/crew on`), orchestrator targeting (`CREW_ACTIVE_PERSONA` / `CREW_SOLO_PERSONA`), or env opt-in (`CREW_ENABLED=1`, `CREW_EAGER_LOAD=1`, `EDGELORD_LEVEL`, `EDGELORD_AUTO_ACTIVATE=1`).
- **`hooks/session-start.js` & `hooks/subagent-start.js`:** When active, inject EdgeLord rules, `.edgelord.json` + bridge targets + PRISM hotspots, tooling policy (`hooks/tooling.js`), and compact memory digest (`<= 800` tokens). `subagent-start.js` skips utility subagents (`Explore`, `Plan`, `research`, etc.) and sibling Crew subagents, and is completely disabled when `EDGELORD_SUBAGENTS=0`.
- **Layer 2 `Stop` Gate (`hooks/stop.js`):** Registered in `hooks/claude-hooks.json` as `Stop`. When active at `full`/`paranoid` and the session transcript shows modified code files without an EdgeLord audit/report marker, emits `{ decision: "block", reason }` to enforce red-team, Source Comment DLP, and `.innerHTML` verification before finishing (always allows clean exit when `stop_hook_active: true`, `EDGELORD_STOP_GATE=0`, `lite`/`off`, or `CREW_SOLO_PERSONA` targets another persona).

### 3.6 Tri-State Tooling Integration (`hooks/tooling.js`)
- Governs optional SlopTimize (`st`) shell prefixing and CrewGraph (`crew-graph`) graph navigation via tri-state modes (`auto | enabled | disabled`, default `auto`) resolved fail-closed from CLI flags, env (`ST_DISABLED=1`, `CREW_SLOPTIMIZE_MODE`, `CREW_GRAPH_NAVIGATION_MODE`, `CREW_SLOPTIMIZE_PROMPT`, `CREW_GRAPH_NAVIGATION_PROMPT`), `~/.config/edgelord/config.json`, and `$CREW_CONFIG_DIR/registry.json`.
- Probes PATH binaries (`crew-graph`, `st`) and local `.crew/graph.json` (with read-only legacy fallback `.propellerhead-graph/graph.json` -> `rustygraphify-out/graph.json`) / `.sloptimize` / `SLOP_SERVER_URL` without symlinks; respects Option A `$CREW_CONFIG_DIR/graph-owner.json` (`owner: "crew-flashmob"` yields writes to `crew-flashmob graph refresh`, solo builds use `crew-graph build --json --owner edgelord --respect-owner`); lazy-loads prompt guides on demand only when active and emits zero `st` prefixing when `st` is absent or disabled.

### 3.7 Cross-Harness Installer, Antigravity 1×/4× Mode & Filesystem Safety (`scripts/install-all.js`, `scripts/antigravity-mode.js`, `lib/fs-safe.js`)
- **`lib/fs-safe.js`:** Shared zero-dep primitives for ancestor/tree symlink rejection, bounded `O_NOFOLLOW` reads, unpredictable `O_EXCL` atomic writes (`writeAtomicNoFollow`, `appendFileNoFollow`), `copyTreeSafe`, and plain JSON object validation.
- **`scripts/install-all.js`:** Installs/updates across all 9 harnesses (`claude`, `codex`, `copilot`, `grok`, `antigravity`, `gemini`, `pi`, `opencode`, `cursor`), supports selective `--harness <csv>` targeting, persists tooling preferences, registers `$CREW_CONFIG_DIR/registry/personas/edgelord.json` (stripping `installerTargets` for Rust serde compatibility), delegates Codex TOML migration to `scripts/codex-config.js`, and delegates Cursor sync + `~/.cursor/hooks.json` merging to `scripts/cursor-sync.js`.
- **`scripts/antigravity-mode.js`:** Reversible Antigravity 1× `skills` (default; moves `agents/` -> `agents.disabled/`, removes dangling `agents` manifest keys, syncs `~/.gemini/GEMINI.md` 1× delegation block) vs. 4× `agents` (`--antigravity-mode=agents` / `CREW_ANTIGRAVITY_MODE=agents`) mode switcher.

### 3.8 Git Commits, `Crew:` Trailers & Explicit Release Notes Policy
- Every commit made by EdgeLord MUST have a clear subject, a concise bulleted body (what changed + verification; never bare 1-line commits), and a single-line `Crew:` trailer (`Crew: EdgeLord <https://thecrewis.here/edgelord>` or FlashMob `plan.gitTrailer`), skipped ONLY when `CREW_GIT_TRAILERS=0` or `"gitTrailers": false`.
- Every git tag / GitHub Release MUST be published with explicit written Markdown release notes (`gh release create --notes` or `--notes-file` covering `## What's Changed`, highlights, commits included, verification results, and a `**Full Changelog**` compare link) — never bare `--generate-notes`.

---

## 4. Verification & Acceptance Criteria

1. `npm test` runs `node --test test/*.test.js` across all 10 test suites with zero external dependencies and 100% pass rate.
2. `AGENTS.md` and `skills/edgelord/SKILL.md` body after YAML frontmatter are identical (`<= 110` lines), with solo empty `hooks/session-start.js` stdout `<= 1100` tokens.
3. Zero hardcoded local paths (`/Users/<name>`, `/home/<name>`) or deprecated post-incident breach framing in any tracked user-facing file.
4. No stray `plugin.json` under `skills/` and no legacy `hooks/hooks.json`; `crew-persona.json` matches all 6 `skills/` directories and all 9 installer harnesses.
