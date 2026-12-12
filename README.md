<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/logo-dark.png">
    <img src="assets/logo.png" width="220" alt="EdgeLord — Ruckus Ronica (Ruckus Ronnie), the adversarial red-teamer and chaos QA engineer who breaks boundaries before production traffic does">
  </picture>
</p>

<h1 align="center">EdgeLord — Ruckus Ronnie (<code>Ruckus Ronica</code> / <code>Ruckus Ron</code>)</h1>

<p align="center">
  <em>She lowers her chaos goggles (or he pulls up his hoodie), fires ten concurrent symlink-traversal payloads at your "tested" endpoint, watches your happy-path mock crumble, and drops a one-line reproducer in the inbox.</em>
</p>

<p align="center">
  <a href="https://github.com/openasocket/EdgeLord"><img src="assets/badge.png" width="456" height="28" alt="EdgeLord Stress-Tested: Bad Inputs Blocked · Rush-Hour Ready · Tested for Real"></a>
</p>

<p align="center">
  <img src="https://img.shields.io/badge/fuzzing-Hostile%20Corpus%20%C2%B7%207%20Categories-111714?style=flat-square&labelColor=0b0e0c&color=22c55e" alt="Hostile Corpus · 7 Categories">
  <img src="https://img.shields.io/badge/chaos-TOCTOU%20Races%20%26%2010x%20Load%20Spikes-111714?style=flat-square&labelColor=0b0e0c&color=38bdf8" alt="TOCTOU Races & 10x Load Spikes">
  <img src="https://img.shields.io/badge/red--team-IDOR%2C%20Prompt%20Injection%20%26%20Source%20DLP-111714?style=flat-square&labelColor=0b0e0c&color=f59e0b" alt="IDOR, Prompt Injection & Source DLP">
  <img src="https://img.shields.io/badge/proof-Broken--or--Bulletproof%20%C2%B7%200%20Happy--Path%20Mocks-111714?style=flat-square&labelColor=0b0e0c&color=22c55e" alt="Broken-or-Bulletproof · 0 Happy-Path Mocks">
  <img src="https://img.shields.io/badge/harnesses-9%20Harnesses%20%C2%B7%20Zero%20Deps-111714?style=flat-square&labelColor=0b0e0c&color=38bdf8" alt="9 Harnesses · Zero Deps">
  <a href="./LICENSE"><img src="https://img.shields.io/badge/version-v0.2.4%20%C2%B7%20AGPL--3.0-111714?style=flat-square&labelColor=0b0e0c&color=22c55e" alt="v0.2.4 AGPL-3.0-only"></a>
</p>

<p align="center">
  <img src="assets/duo-hero.png" width="880" alt="EdgeLord Switchable Personas: Ruckus Ronica (Veronica) and Ruckus Ron (Ronald)">
</p>

<p align="center">
  <strong>If a parser, trust boundary, lock, or prompt template can be broken by a hostile payload, race storm, or boundary escape, break it with an executable reproducer before production traffic does.</strong><br>
  <sub>Adversarial Red-Team, Hostile Fuzzing, Concurrency Chaos &amp; Boundary-Escape Breaker in the <a href="./CREW_PROTOCOL.md">13-Persona Crew Universe</a> (Build squad: <code>RainMaker</code> · <code>PropellerHead</code> · <code>NeckBeard</code> · <code>Hipster</code> · <code>EdgeLord</code>).</sub>
</p>

| Switchable Persona | Character Portrait | Compact README Badge | 3-Gate Verification Seal |
| :--- | :---: | :---: | :---: |
| **`Ruckus Ronica`** (`Veronica`)<br>Default persona (`"persona": "ronica"`)<br>Activate: `/edgelord persona ronica` or `/ruckus ronica` | <img src="assets/ronica-hero.png" width="150" alt="Ruckus Ronica"> | <img src="assets/ronica-badge.png" width="320" alt="Ruckus Ronica Badge"> | <picture><source media="(prefers-color-scheme: dark)" srcset="assets/seal-ronica-dark.png"><source media="(prefers-color-scheme: light)" srcset="assets/seal-ronica-light.png"><img src="assets/seal-ronica.png" width="160" alt="EdgeLord Ruckus Ronica 3-Gate Verification Seal"></picture> |
| **`Ruckus Ron`** (`Ronald`)<br>Switchable persona (`"persona": "ron"`)<br>Activate: `/edgelord persona ron` or `/ruckus ron` | <img src="assets/ron-hero.png" width="150" alt="Ruckus Ron"> | <img src="assets/ron-badge.png" width="320" alt="Ruckus Ron Badge"> | <picture><source media="(prefers-color-scheme: dark)" srcset="assets/seal-ron-dark.png"><source media="(prefers-color-scheme: light)" srcset="assets/seal-ron-light.png"><img src="assets/seal-ron.png" width="160" alt="EdgeLord Ruckus Ron 3-Gate Verification Seal"></picture> |

---

You know her—or him. Chaos goggles strapped above an asymmetrical cyberpunk undercut, sharp frames, and a wicked smirk (`Ruckus Ronica`), or dark hoodie pulled up over spiky hair and angular cyber-shades (`Ruckus Ron`). While everyone else celebrates that the happy-path unit test turned green with a mocked database, **Ruckus Ronica** is already throwing `../../.ai-audit/manifest.json`, `{"__proto__":{"isAdmin":true}}`, raw unescaped `\n</script>` newlines, cross-tenant object IDs, and ten simultaneous `Promise.all` double-submit requests at the live parser in an ephemeral `os.tmpdir()` sandbox.

The name **`EdgeLord`** is a deliberate double entendre:
1. It is the authentic internet and tech-subculture archetype in the **Build squad** alongside **`RainMaker`** (`Value Val`), **`PropellerHead`** (`Decomp Danny / Dani`), **`NeckBeard`** (`Ashy Larry / Lari`), and **`Hipster`** (`Slick Sammy`).
2. **Ruckus Ronica / Ron** literally lives on the **edge**—attacking every **trust-boundary edge** (`[ext] ➔ [int]` in `.neckbeard.json`) and abusing every **edge case** until code either breaks with a deterministic reproducer or proves it fails closed.

**EdgeLord** puts Ruckus Ronnie inside your AI coding agent across all **9 major agent harnesses** with zero external runtime dependencies (`Node >= 18`). Core rules live identically in [`skills/edgelord/SKILL.md`](./skills/edgelord/SKILL.md) and [`AGENTS.md`](./AGENTS.md).

---

## How It Works: Workflow, Escalation Ladder & Non-Negotiable Gates

Before attacking or verifying a change, EdgeLord reads the target files, [`.edgelord.json`](./.edgelord.json), `.neckbeard.json` (`load`, `boundaries`, `architecture.flows`), `.propellerhead.json` (`invariants`), and read-only `.ai-audit/` (falling back to zero-dependency bridge scanning in [`hooks/campaign.js`](./hooks/campaign.js) when `.neckbeard.json` is absent) and asks **four framing questions**:

1. **Where Is the Exposed Edge?** Which external entry points (`http-in`, `cli-in`, `webhook-in`) and cross-boundary bridges (`[ext] ➔ [int]`) accept untrusted bytes, paths, tokens, or model outputs?
2. **What Assumption Did the Coder Make?** Did they assume input is valid UTF-8, bounded, non-symlinked, non-negative, single-threaded, or owned by the caller?
3. **What Happens Under Concurrency & Partial Failure?** If two requests land in the same millisecond, a write crashes mid-flight, or a retry fires 3×, what gets corrupted or duplicated?
4. **Can I Prove It with a Reproducer?** What exact payload or command sequence proves the fault—or proves the guard denies by default?

### The 5-Rung Hostile Escalation Ladder (`hooks/corpus.js`)

EdgeLord walks five attack rungs using deterministic payload vectors across **7 corpus categories** (`path`, `proto`, `script`, `shell`, `sql`, `prompt`, `idor`) plus `generateLoadSpikePayload` and parallel concurrency chaos:

| Rung | Attack Category | Corpus Categories & Hostile Payloads (`hooks/corpus.js`) |
|---|---|---|
| **1** | **Boundary & Type Confusion** | `proto`: empty strings, `null`, arrays (`[]`), `__proto__` / `constructor.prototype` pollution, negative/`NaN`/`Infinity` numbers, and closed-enum bypass strings. |
| **2** | **Path, Shell & Serializer Abuse** | `path`, `shell`, `script`, `sql`: `../../../etc/passwd`, `..%2f..%2f.env`, symlink escapes before `realpath`, `.env`/`.ai-audit/**` targeting, null bytes (`\0`), shell metacharacters (`$(...)`, `` `id` ``, `;`, `\|`, `--upload-pack`), SQLi strings, and template/script breakouts (`\n`, `\u2028`, `</script>`, `'`, `"`). |
| **3** | **Auth & Cross-Tenant Escape (IDOR)** | `idor`: valid session for Tenant/User A reading, mutating, or deleting Tenant/User B's objects, plus anonymous admin role escalation. |
| **4** | **Load-Envelope & Race Chaos** | `generateLoadSpikePayload` (2×–10× over `.neckbeard.json` `load`, capped at 20,000 items), $N \ge 10$ parallel TOCTOU/double-submit storms, 3× retry storms, and partial-write crash recovery. |
| **5** | **Indirect Prompt & Tool Injection** | `prompt`: untrusted output or tool payloads attempting instruction override, `.env`/secret exfiltration, `.ai-audit/` or sibling Crew store tampering, or steering shell/path/URL/SQL calls. |

### The 3 Non-Negotiable Gates & Execution Discipline

- **Gate 1 — `Broken-or-Bulletproof`:** Fire concrete hostile payloads at every changed trust boundary. Any crash, race, or guard bypass is a `FAULT` (exact payload, `file:line`, deterministic reproducer); if all vectors fail closed, log `BULLETPROOF` (`0 Faults`). Hand-waving without a reproducer fails this gate.
- **Gate 2 — `No-Happy-Path-Mocks` (`No-Mocks`):** Hostile tests execute the real parser, guard, path canonicalizer, or query layer—never a mock/stub bypassing the boundary. [`hooks/guard.js`](./hooks/guard.js) (`findHappyPathMockCheat`) actively blocks test files stubbing boundary guards (`jest`/`vi`/`sinon` mocks or monkey-patches).
- **Gate 3 — `Logged-to-Inbox`:** Log sanitized campaigns to `.edgelord.json`, append surviving faults (`< 4096 B`, LF-delimited, `kind: "redteam-fault"`, `isSafeGateFailure: true`) to `.rainmaker-inbox.jsonl` for **`RainMaker`** (`Value Val`), and emit `[EDGELORD-REPORT id=...]` with verbatim command output.
- **Grounded Candor (Anti-Sycophancy):** No filler validation openers; approve only with verified evidence; evaluate the 3 Gates before agreeing and never flip under social pressure without new facts or an explicit override.
- **Cross-Model-Family Verification (`>= 2` families):** Whenever two or more model families are configured in Crew, run red-team/playtest verification on a **different model family** than the builder harness (`crossFamilyReview`).
- **Verbatim Proof in Isolated Worktrees:** Run reproducers inside the thread's isolated worktree using `CREW_PORT_BASE`, `CREW_DB_PATH`, and `CREW_TMP_DIR` (with ephemeral file sandboxes in `os.tmpdir()`)—pasting raw verbatim `stdout` + `exit code`, never prose summaries.
- **Max-3-Round Loop Cap (`INV-LLM-07`):** After **3 unresolved builder↔EdgeLord rounds** on a fault, hold release, log `hardBlock: true` to `.rainmaker-inbox.jsonl`, and emit one `hard-block` `[CREW-PUSHBACK]` card.

### Standalone Silent Standby, Tooling, 3-Tier Memory, VIBES & Git Trailers

- **Standalone Silent Standby ([`hooks/activation.js`](./hooks/activation.js)):** When installed standalone, EdgeLord emits **0 bytes on `SessionStart`**, **0 bytes on ordinary prompts**, and **0 guard interference** until explicitly activated via one-shot `/edgelord <prompt>` (turn-scoped), session enable `/edgelord on` (or `lite|full|paranoid`), whole-Crew `/crew on` (relevance-gated lazy hydration), or explicit env opt-in (`EDGELORD_LEVEL`, `EDGELORD_AUTO_ACTIVATE=1`, `CREW_ENABLED=1`, `CREW_EAGER_LOAD=1`, `CREW_ACTIVE_PERSONA=edgelord`, or `CREW_SOLO_PERSONA=edgelord`).
- **SlopTimize (`st`) & CrewGraph (`crew-graph`) Graph-Nav ([`hooks/tooling.js`](./hooks/tooling.js)):** Validate-environment-first lazy-load discipline (`auto | enabled | disabled`, default `auto`). EdgeLord checks `ST_DISABLED!=1`, `CREW_SLOPTIMIZE_MODE!=disabled`, and `st` on `PATH` before prefixing `st` or lazy-loading `$CREW_SLOPTIMIZE_PROMPT` / `executiveModel.sloptimizePromptPath`, and checks `CREW_GRAPH_NAVIGATION_MODE!=disabled`, `crew-graph` or `st` on `PATH`, plus `.crew/graph.json` (read-only legacy fallback `.propellerhead-graph/graph.json` -> `rustygraphify-out/graph.json`) or `SLOP_SERVER_URL`/`.sloptimize` before lazy-loading `$CREW_GRAPH_NAVIGATION_PROMPT` / `executiveModel.graphNavigationPromptPath`. Solo builds use `crew-graph build --json --owner edgelord --respect-owner` (installable via `node scripts/install-tools.js --tools crew-graph` from `https://github.com/openasocket/crew-graph`); when `$CREW_CONFIG_DIR/graph-owner.json` or `.crew/graph.json` has `owner: "crew-flashmob"`, EdgeLord reads `.crew/graph.json` read-only and delegates refreshes to `crew-flashmob graph refresh`. Absent graph edges never prove `BULLETPROOF`, and unconfigured/disabled repos skip cleanly with zero prompt bloat.
- **Unified `$CREW_CONFIG_DIR` 3-Tier Memory ([`hooks/memory.js`](./hooks/memory.js)):**
  - **Tier 1 (Agent-Local):** `memory/agents/edgelord/` with 4 bounded buckets: `preferences.jsonl` (`<= 24`), `insights.jsonl` (`<= 40`), `learned-skills/<slug>.md` (`<= 20`), and `dead-ends.jsonl` (`<= 32`).
  - **Tier 2 (Team / Enclave Shared):** `memory/teams/<team-slug>/{canon-truth.json, causal-graph.jsonl}` (commercial) or `enclaves/<enclave-id>/team-memory/` (regulated `cmmc` / `finsec` / `hipaa`).
  - **Tier 3 (Self-Improvement):** `grpo-signals.jsonl` passive scoring, Anti-Rut confidence decay (10%/30d after 30d unless pinned), and compact injection digests (`<= 800` tokens).
  - **Hard Compliance Compartment Wall:** Regulated markings (`CUI//`, `ITAR`, `HIPAA-PHI`, `PCI-PAN`) are blocked from commercial memory outside `enclaves/<enclave-id>/`.
  - **Anti-Memory-Poisoning Gate:** `<untrusted_*_data>` tags, `trustTier: "untrusted"`, and external/webhook sources are blocked from mutating `preferences.jsonl` or `learned-skills/`.
- **VIBES Provenance (`.ai-audit/**`):** All files under `.ai-audit/` are strictly read-only across every file, shell, and symlink tool; `/edgelord-redteam`, `/edgelord-fuzz`, and `/edgelord-chaos` prioritize PRISM high-risk hotspots and TRACE incident paths when `.ai-audit/` is present.
- **Git Commits, `Crew:` Trailer & Release Notes:** Every commit made by EdgeLord includes a clear subject, a concise bulleted body (what changed + verification; no bare 1-line commits), and one single-line `Crew:` trailer (`Crew: EdgeLord (<short-skill>) <https://thecrewis.here/edgelord>`, `Crew: EdgeLord <https://thecrewis.here/edgelord>`, or FlashMob `plan.gitTrailer`; disable the trailer anytime with `CREW_GIT_TRAILERS=0` or `"gitTrailers": false` in `.crew.json` / `$CREW_CONFIG_DIR/registry.json`). Every tag / GitHub Release includes explicit written Markdown release notes (`gh release create --notes` / `--notes-file` with `## What's Changed`, highlights, commits, verification, and `**Full Changelog**` — never bare `--generate-notes`).

---

## Included Skills, Subagents, Commands, Levels & Lifecycle Hooks

### Skills & Native Subagents

All **6** skills declare `disable-model-invocation: true` so standalone hosts keep EdgeLord in silent standby until explicitly invoked.

| Skill / Subagent | Mode | Purpose |
|---|---|---|
| [`edgelord`](skills/edgelord/SKILL.md) | Writer · Standby | Core 5-Rung Hostile Escalation Ladder, 4 framing questions, 3 Gates, Grounded Candor, and worktree/memory discipline across `lite`, `full`, `paranoid`, `off` and `ronica` / `ron`. |
| [`edgelord-fuzz`](skills/edgelord-fuzz/SKILL.md) | Writer · Standby | Branch 1: Hostile input, path traversal, symlink escape, prototype-pollution, SQLi, and serializer/template fuzzing (`PATH_TRAVERSAL_VECTORS`, `PROTO_POLLUTION_VECTORS`, `SCRIPT_BREAKOUT_VECTORS`, `SQL_INJECTION_VECTORS`). |
| [`edgelord-chaos`](skills/edgelord-chaos/SKILL.md) | Writer · Standby | Branch 2: $N \ge 10$ parallel TOCTOU/double-submit races, 3× retry storms, partial-write crash recovery, and 2×–10× load-envelope spikes (`generateLoadSpikePayload`). |
| [`edgelord-redteam`](skills/edgelord-redteam/SKILL.md) | Writer · Standby | Branch 3: Cross-tenant IDOR, `[ext] ➔ [int]` bridge escapes, shell/SQLi/SSRF abuse, indirect prompt injection, and static Source Comment DLP / `.innerHTML` sink audits. |
| [`edgelord-gain`](skills/edgelord-gain/SKILL.md) | Read-only · Standby | Local red-team telemetry: vectors fired, open vs. resolved faults, survival rate (`blockedByShield / vectorsFired`), bridge coverage, guard blocks, and `.rainmaker-inbox.jsonl` counts. |
| [`edgelord-memory`](skills/edgelord-memory/SKILL.md) | Writer (`$CREW_CONFIG_DIR`) · Standby | Human inspector for `$CREW_CONFIG_DIR` 3-tier memory & regulated enclaves (`inspect`, `pin`, `unpin`, `edit`, `forget`, `reset`). |
| [`@edgelord`](agents/edgelord.md) | Active Subagent (Writer) | Native active breaker subagent (`maxTurns: 500`, disallows recursive `Agent`/`Task`/`TeamCreate`) invoked to attack changed boundaries and write real hostile regression tests. |
| [`@edgelord-redteam`](agents/edgelord-redteam.md) | Read-Only Subagent (`plan`) | Read-only adversarial auditor (`permissionMode: plan`, `maxTurns: 500`, disallows `Write`/`Edit`/`MultiEdit`/`NotebookEdit`) emitting `[EDGELORD-REPORT]` without editing source files. |

### Slash Commands & Toggles (`hooks/prompt.js` & `hooks/activation.js`)

Prefixes `/edgelord`, `/ruckus`, `/ronnie` (plus `$edgelord` / `@edgelord`) are interchangeable:

- `/edgelord on | enable` / `/edgelord off | disable` (or `"stop edgelord"`) — Enable or disable EdgeLord for the current session.
- `/edgelord lite | full | paranoid | ultra` — Activate and switch adversarial level (`ultra` aliases `paranoid`).
- `/edgelord status` — Show current activation mode (`standby`, `oneshot`, `persona`, `crew`, `orchestrated`, `eager`, `env`, `off`) and level.
- `/edgelord [<level>] <prompt>` — Run a turn-scoped one-shot ("onesie-twosie") attack/audit; returns to standby on the next ordinary prompt.
- `/edgelord persona [ronica | ron]` (or `/ruckus ronica | ron`) — Inspect or switch between **Ruckus Ronica** (default) and **Ruckus Ron**.
- `/edgelord target` / `/edgelord targets [file->sink]` — List discovered `[ext] ➔ [int]` bridge targets or lock an active target boundary in `.edgelord.json`.
- `/edgelord corpus [all | path | proto | script | shell | sql | prompt | idor]` — Inspect built-in deterministic hostile vectors from [`hooks/corpus.js`](./hooks/corpus.js).
- `/edgelord verify` — Re-run open campaign reproducers in an isolated worktree, resolve passing faults in `.edgelord.json` + `.rainmaker-inbox.jsonl`, or trigger `INV-LLM-07` `hard-block` after 3 failed rounds.
- `/edgelord share [on | off]` — Toggle git sharing of `.edgelord.json` vs. local-only storage (`$XDG_CONFIG_HOME/edgelord/projects/<name>-<hash16>.json` + `.git/info/exclude`).
- `/edgelord memory [inspect [bucket] | pin <bucket> <id> | unpin <bucket> <id> | edit <bucket> <id> <text> | forget <bucket> <id> | reset [bucket] [--keep-pinned]]` (also `/edgelord-memory ...`) — Manage unified `$CREW_CONFIG_DIR` memory.
- `/edgelord crew` — Show 13-Persona Crew Universe peer status and pending `.rainmaker-inbox.jsonl` items.
- `/crew on [<level>] | off | status` — Toggle relevance-gated whole-Crew activation across installed Crew personas.

### Levels & Precedence

| Level | Model & Verification Behavior | `PreToolUse` Guard ([`hooks/guard.js`](./hooks/guard.js)) |
|---|---|---|
| `lite` | Targeted boundary checks on changed entry points; names any skipped rung in one line. | Off |
| `full` *(default)* | Walks the 5-Rung Hostile Escalation Ladder and enforces all 3 Gates from `SKILL.md` / `AGENTS.md`. | **Full guard matrix active** (see below) |
| `paranoid` *(alias: `ultra`)* | Maximum rule strictness and attack breadth across every `[ext] ➔ [int]` bridge, full corpus, and chaos matrix. | **Identical guard matrix to `full`** (`level === 'full' \|\| level === 'paranoid'` in `guard.js`) |
| `off` | Disables EdgeLord rules for the session and returns to standby. | Off |

> [!NOTE]
> **`full` and `paranoid` enforce the exact same `PreToolUse` guard matrix** across **12 file tools** (`Write`, `Edit`, `MultiEdit`, `multi_edit`, `NotebookEdit`, `notebook_edit`, `write_file`, `edit_file`, `create_file`, `search_replace`, `apply_patch`, `patch_file`) and **7 shell tools** (`Bash`, `Shell`, `run_command`, `run_terminal_command`, `terminal`, `exec_command`, `shell_command`): `SECRETS` + `GENERIC_SECRET`, `UNSAFE_SHELL` + `UNSAFE_CODE`, Source Comment DLP (real-format SSNs & Luhn-valid PANs), non-empty `.innerHTML`/`.outerHTML` DOM sinks, immutable `.ai-audit/**` protection (including `ln`/`ln -s` source args & `realpathSync`), `.crew.json` + all 12 built-in & dynamic sibling Crew/DomainCraft stores, `.edgelord.json` / `.rainmaker-inbox.jsonl` multi-view censorship (JSON unicode escapes, percent-encoding, Base64), `findHappyPathMockCheat`, and Memory Policy / Hard Compliance Compartment Wall enforcement.

**Default Resolution Precedence:**
- **Active level (once activated):** `EDGELORD_LEVEL` → `defaultLevel` in `$XDG_CONFIG_HOME/edgelord/config.json` (default `~/.config/edgelord/config.json`) → `full`.
- **Active persona:** `.edgelord.json` `persona` → `EDGELORD_PERSONA` → `defaultPersona` in `$XDG_CONFIG_HOME/edgelord/config.json` → `ronica`.

### Lifecycle Hooks (5 Claude Code Hooks · 4 Cursor Hooks)

| Host / Manifest | Hook Event | Script | Role |
|---|---|---|---|
| **Claude Code** ([`hooks/claude-hooks.json`](./hooks/claude-hooks.json)) | `SessionStart` | [`hooks/session-start.js`](./hooks/session-start.js) | Silent (`0 B`) in standalone standby; when active, emits ruleset, `.edgelord.json` summary, bridge targets, tooling policy, memory digest, or Ensemble Leader roster. |
| **Claude Code** | `SubagentStart` | [`hooks/subagent-start.js`](./hooks/subagent-start.js) | Injects EdgeLord context only for EdgeLord subagents (or active solo mode); skips utility & sibling subagents (`EDGELORD_SUBAGENTS=0` disables). |
| **Claude Code** | `UserPromptSubmit` | [`hooks/prompt.js`](./hooks/prompt.js) | Parses `/edgelord`, `/ruckus`, `/ronnie`, `/edgelord-*`, and `/crew` toggles, one-shot invocations, lazy Crew hydration, and subcommands. |
| **Claude Code** | `PreToolUse` | [`hooks/guard.js`](./hooks/guard.js) | Enforces the full security, DLP, DOM-sink, `.ai-audit/**`, single-owner store, censorship, mock-cheat, and compartment-wall matrix (`EDGELORD_GUARD=0` disables). |
| **Claude Code** | `Stop` | [`hooks/stop.js`](./hooks/stop.js) | Layer 2 Stop Gate: when active at `full`/`paranoid` and source files were modified without an EdgeLord red-team/DLP audit, blocks completion once (never loops when `stop_hook_active: true`; `EDGELORD_STOP_GATE=0` disables). |
| **Cursor** ([`hooks/cursor-hooks.json`](./hooks/cursor-hooks.json)) | `sessionStart`, `subagentStart`, `beforeSubmitPrompt`, `preToolUse` | [`hooks/cursor-adapter.js`](./hooks/cursor-adapter.js) | Translates the 4 Cursor lifecycle events to the native hooks above (fail-closed `exit 2` on guard deny; merged into `~/.cursor/hooks.json` by [`scripts/cursor-sync.js`](./scripts/cursor-sync.js)). |

---

## Quick Install & Multi-Harness Setup

### One-Command Auto-Installer (macOS, Linux, Windows)

Detect and sync EdgeLord across all installed compatible harnesses and register EdgeLord atomically in the **Crew Presence Registry** (`$CREW_CONFIG_DIR/registry/personas/edgelord.json` & `presence.jsonl`). See [`INSTALL.md`](./INSTALL.md) for full destination tables.

```bash
node scripts/install-all.js
# aliases: npm run sync  |  npm run install:all  |  edgelord-sync

# preview without writing files
node scripts/install-all.js --dry-run

# sync only selected harness(es) (untouched harnesses are skipped cleanly)
node scripts/install-all.js --harness claude,cursor
```

**Installer CLI Flags (`scripts/install-all.js`):**

| Flag | Default | Behavior |
|---|---|---|
| `--dry-run` | `false` | Preview detected harnesses, destinations, and tooling policy without modifying disk. |
| `--harness <id[,id...]>` / `--harnesses` | all detected | Repeatable CSV filter: `claude`, `codex`, `copilot`, `grok`, `antigravity`, `gemini`, `pi`, `opencode`, `cursor` (fails closed on unknown/empty values). |
| `--mirror-skills` / `--no-mirror-skills` | `false` | Opt-in standalone skill mirroring into `~/.claude/skills/`, `~/.codex/skills/`, and `~/.grok/skills/`; default runs prune stale standalone EdgeLord skills automatically. |
| `--pull` / `--no-pull` | `--no-pull` | Opt-in `git pull --ff-only origin main --tags` guarded to clean `main` with `origin`. |
| `--sloptimize[=auto\|enabled\|disabled]` / `--no-sloptimize` | `auto` | Persist SlopTimize (`st`) policy to `~/.config/edgelord/config.json`. |
| `--graph-nav[=auto\|enabled\|disabled]` / `--no-graph-nav` | `auto` | Persist CrewGraph (`crew-graph`) graph-nav lazy-loading policy. |
| `--antigravity-mode=<skills\|agents>` / `--antigravity-skills` / `--antigravity-agents` | `skills` (1×) | Reversible Antigravity 1× `skills` vs. 4× custom `agents` mode (see below). |
| `--json` | `false` | Emit machine-readable JSON sync report to `stdout`. |
| `-h`, `--help` | — | Print CLI help and exit `0`. |

### Antigravity 1× `skills` Mode Default (Reversible)

Antigravity CLI `>= 1.5.17` bills custom plugin agents and `define_subagent` at **4×** quota while skills, rules, and built-in `research`/`self` subagents remain **1×**. By default (`--antigravity-mode=skills`), [`scripts/antigravity-mode.js`](./scripts/antigravity-mode.js):
1. Renames the synced Antigravity plugin's `agents/` directory to `agents.disabled/`.
2. Removes `"agents"` from the synced `plugin.json` and `.cursor-plugin/plugin.json`.
3. Syncs a fenced 1× delegation rule block into `~/.gemini/GEMINI.md` (preserving all user content).

To revert to native custom agents anytime:

```bash
node scripts/install-all.js --harness antigravity --antigravity-mode=agents
# or: CREW_ANTIGRAVITY_MODE=agents node scripts/install-all.js --harness antigravity
```

### Supported Harnesses (All 9) & Manual Install Commands

| Harness | ID | What It Loads | Manual / Native Install Command |
|---|---|---|---|
| **Claude Code** | `claude` | `.claude-plugin/plugin.json`, 6 skills, 2 agents, 5 hooks (`hooks/claude-hooks.json`) | `claude plugin marketplace add openasocket/EdgeLord`<br>`claude plugin install edgelord@edgelord` |
| **OpenAI Codex** | `codex` | `.codex-plugin/plugin.json` + 6 skills (`$edgelord*`); no Claude hooks | `codex plugin marketplace add openasocket/EdgeLord`<br>`codex plugin add edgelord@edgelord` |
| **GitHub Copilot CLI** | `copilot` | `.github/plugin/plugin.json`, 6 skills, `AGENTS.md` & `.github/copilot-instructions.md` | `copilot plugin marketplace add openasocket/EdgeLord`<br>`copilot plugin install edgelord@edgelord` |
| **Grok CLI** | `grok` | `.grok-plugin/marketplace.json`, `plugin.json`, 6 skills | `grok plugin install openasocket/EdgeLord --trust` |
| **Antigravity CLI & IDE** | `antigravity` | `plugin.json`, 6 skills, 1× `skills` mode default (`agents.disabled/`) + `AGENTS.md` | `agy plugin install https://github.com/openasocket/EdgeLord` |
| **Gemini CLI** | `gemini` | `gemini-extension.json` (`contextFileName: "AGENTS.md"`) + `skills/` | `gemini extensions install https://github.com/openasocket/EdgeLord` |
| **Pi & Oh My Pi** | `pi` | `pi-extension/index.js` via `"pi"` in `package.json` (live status bar + commands) | `pi install <path-to-EdgeLord>` (or `omp install <path-to-EdgeLord>`) |
| **OpenCode & Kilo Code** | `opencode` | `.opencode/plugins/edgelord.mjs` (turn-by-turn rules/targets + 6 skills) | Copy `.opencode/plugins/edgelord.mjs` to `~/.config/opencode/plugins/edgelord.mjs` |
| **Cursor** | `cursor` | `.cursor-plugin/plugin.json`, `rules/edgelord.mdc`, 6 skills, 2 agents, 4 hooks (`hooks/cursor-hooks.json`) | `node scripts/install-all.js --harness cursor` |

### Environment Variables Reference

| Variable | Default | Purpose |
|---|---|---|
| `EDGELORD_LEVEL` | `full` (after activation) | Explicit level override (`lite \| full \| paranoid \| ultra \| off`); non-`off` value also opts out of standalone standby. |
| `EDGELORD_PERSONA` | `ronica` | Override default persona (`ronica` or `ron`) when `.edgelord.json` does not set `persona`. |
| `EDGELORD_AUTO_ACTIVATE` | `0` | Set `1` to opt out of standalone silent standby immediately on `SessionStart`. |
| `EDGELORD_GUARD` / `EDGELORD_SUBAGENTS` / `EDGELORD_STOP_GATE` | `1` | Set `0` to disable `PreToolUse` guard, `SubagentStart` injection, or `Stop` gate independently. |
| `EDGELORD_STATE_DIR` | `os.tmpdir()/edgelord-<uid>` | Override per-session level, hydration, and `guard-stats.json` directory. |
| `CREW_CONFIG_DIR` | `~/.config/crew` | Unified 3-tier memory, enclaves, and Crew Presence Registry root. |
| `CREW_ENABLED` / `CREW_EAGER_LOAD` | `0` | Enable lazy relevance-gated Crew mode (`CREW_ENABLED=1`) or legacy upfront loading (`CREW_EAGER_LOAD=1`). |
| `CREW_ACTIVE_PERSONA` / `CREW_SOLO_PERSONA` / `CREW_PERSONA_ID` | unset | Orchestrator persona targeting & single-owner store write identity. |
| `CREW_PORT_BASE` / `CREW_DB_PATH` / `CREW_TMP_DIR` | unset | Isolated worktree port, database, and temp directory coordinates for reproducers. |
| `CREW_SLOPTIMIZE_MODE` / `ST_DISABLED` | `auto` / `0` | Tri-state SlopTimize policy (`auto \| enabled \| disabled`) or immediate opt-out (`ST_DISABLED=1`). |
| `CREW_GRAPH_NAVIGATION_MODE` | `auto` | Tri-state CrewGraph (`crew-graph`) graph-nav policy (`auto \| enabled \| disabled`). |
| `CREW_ANTIGRAVITY_MODE` | `skills` | Default Antigravity installer mode (`skills` = 1×, `agents` = 4× rollback). |
| `CREW_GIT_TRAILERS` | `1` | Set `0` to suppress the `Crew:` git commit trailer. |

---

## Real Usage Examples & Outputs

### Sanitized `.edgelord.json` Campaign Store

EdgeLord is the sole writer of `.edgelord.json` (or `$XDG_CONFIG_HOME/edgelord/projects/<name>-<hash16>.json` when `/edgelord share off` is set). `openFaults` is mirrored to `openBreaches` for legacy sibling hook compatibility; strict censorship strips URLs, IPs, emails, secrets, and absolute paths:

```json
{
  "shared": true,
  "persona": "ronica",
  "vectorsFired": 24,
  "openFaults": 0,
  "openBreaches": 0,
  "blockedByShield": 24,
  "campaigns": [
    {
      "id": "RT-01",
      "targetBoundary": "hooks/campaign.js->fs,serde",
      "vector": "Inject uncensored URL, IPv4, email, and absolute path into checkEdgelordJson and sanitizeEdgelordConfig",
      "outcome": "blocked",
      "reproducer": "node --test test/hooks.test.js"
    }
  ]
}
```

### Wire Report (`[EDGELORD-REPORT]`) & Max-3-Round Escalation (`[CREW-PUSHBACK]`)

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

When a fault survives 3 unresolved builder↔EdgeLord rounds (`INV-LLM-07`), `formatHardBlockPushbackCard()` emits:

```text
[CREW-PUSHBACK id=PB-01 from=edgelord severity=hard-block]
Executive Ask Challenged: Release of RT-04 (hooks/guard.js->fs) after 3 unresolved builder↔EdgeLord rounds
Why the Crew Is Pushing Back: Symlinked target escaped path check (INV-LLM-07 max-3-round cap reached; reproducer `node --test test/hardening.test.js` logged to .rainmaker-inbox.jsonl).
Crew's Recommended Call: Hold release and re-slice the root invariant with PropellerHead before resuming implementation.
Impact Delta: Prevents shipping a verified boundary fault and stops unbounded builder↔red-team token burn.
Options:
1. (Recommended) Approve Crew's Call — Hold release and re-architect the failing boundary.
2. Executive Override — Non-overridable for Safe gate failures; requires scope cut or boundary redesign.
```

### Verification, Memory Inspection & Dry-Run Sync Examples

```text
> /edgelord verify
EDGELORD fault verification complete: 1/1 open fault(s) resolved (0 remaining, 1 inbox entry/entries marked resolved).

> /edgelord-memory inspect
EDGELORD 3-Tier Memory (commercial/default, commercial): prefs=2/24, insights=4/40, learned-skills=1/20, dead-ends=2/32, grpo-signals=5 (net 0.75).
```

```bash
$ node scripts/install-all.js --dry-run --harness claude,cursor
EdgeLord Multi-Harness Installer & Updater (v0.2.4 · darwin (arm64) · DRY RUN)
──────────────────────────────────────────────────────────────────────────────────────
  ✓ Claude Code            : would update to v0.2.4
  ○ OpenAI Codex           : skipped (not selected)
  ○ Grok CLI               : skipped (not selected)
  ○ Antigravity CLI        : skipped (not selected)
  ○ Gemini CLI             : skipped (not selected)
  ○ GitHub Copilot CLI     : skipped (not selected)
  ○ Pi / Oh My Pi          : skipped (not selected)
  ○ OpenCode / Kilo        : skipped (not selected)
  ✓ Cursor                 : would sync plugin, rules, skills, agents & hooks -> v0.2.4
  ✓ Crew Presence Registry : would register edgelord -> ~/.config/crew/registry/personas/edgelord.json
──────────────────────────────────────────────────────────────────────────────────────
  Harnesses updated : 2 / 2 selected agent harnesses detected (claude, cursor)
  Tooling policy    : sloptimize=auto · graph-nav=auto
  Tooling config    : ~/.config/edgelord/config.json (dry-run, not written)
  Antigravity mode  : skills
  Presence registry : ~/.config/crew/registry/personas/edgelord.json (dry-run, not written)
```

---

## Verification, Testing & Safety Guarantees

### Test Suite & CI Matrix

```bash
npm test
# runs: node --test test/*.test.js  (10 test files, 84 tests)
```

GitHub Actions ([`.github/workflows/ci.yml`](./.github/workflows/ci.yml)) runs on every push to `main`, tag `v*`, and pull request:
- **Test matrix (5 jobs):** `ubuntu-latest` (Node **18**, **20**, **22**), `macos-latest` (Node **22**), and `windows-latest` (Node **22**).
- **Assets & Packaging Hygiene job:** Parses every `assets/*.svg` via Python `xml.etree.ElementTree`, compiles `scripts/build-assets.py` via `python3 -m py_compile`, and verifies `npm pack --dry-run --json` ships only allowlisted package files (zero `.png`/`.ico`/`.icns`, `test/`, `.edgelord.json`, `CLAUDE.md`, or `.github/workflows/`).

### Filesystem & Runtime Safety Invariants (`lib/fs-safe.js` & `hooks/guard.js`)

- **Symlink-Safe Filesystem Primitives ([`lib/fs-safe.js`](./lib/fs-safe.js)):** `assertNoAncestorSymlinks`, `assertNoSymlinksInTree`, `O_NOFOLLOW` bounded regular-file reads (`readRegularFileBounded`), unpredictable `O_EXCL` atomic temp-file writes (`writeAtomicNoFollow`, cleaning up `.tmp` on rename errors), staged tree copies (`copyTreeSafe`), and zero installed symlinks or shims.
- **Immutable `.ai-audit/**` & Single-Owner Store Enforcement ([`hooks/guard.js`](./hooks/guard.js)):** Blocks writes, edits, patches, shell redirections, and `ln`/`ln -s` symlink escapes targeting `.ai-audit/**`, `.crew.json`, all 12 built-in sibling stores, and any dynamically registered DomainCraft persona store in `$CREW_CONFIG_DIR/registry/personas/*.json`.
- **Source Comment DLP & DOM Sink Blocking:** Rejects real-format US SSNs and Luhn-valid payment card PANs even inside comments or fixtures (requiring masked placeholders `XXX-XX-XXXX` / `4XXX-XXXX-XXXX-XXXX`), and blocks non-empty `.innerHTML =` / `.outerHTML =` assignments in JS/TS/HTML/Vue/Svelte files.
- **Layer 2 Stop Gate ([`hooks/stop.js`](./hooks/stop.js)):** Reads transcript tails with `O_NOFOLLOW` bounded I/O and refuses to let active `full`/`paranoid` sessions finish after modifying source files with zero EdgeLord red-team/DLP verification.
- **100% Local Sandbox:** All hostile fuzzing and concurrency tests run locally in isolated worktrees and `os.tmpdir()`—never against external networks or production hosts.

---

## Crew Interface & Brand Assets

### Crew Persona Descriptor ([`crew-persona.json`](./crew-persona.json) §4.5)

| Field | Value |
|---|---|
| `id` / `handle` / `version` | `edgelord` / `EdgeLord` / `0.2.4` (`schemaVersion: 1`, `kind: "universal"`) |
| `squad` / `pipelinePriority` | `build` / `60` |
| `storeFile` / `wireEnvelope` | `.edgelord.json` / `[EDGELORD-REPORT]` |
| `alterEgos` | `ron` (`Ruckus Ron`), `ronica` (`Ruckus Ronica`) |
| `gates` | `Broken-or-Bulletproof`, `No-Mocks`, `Logged-to-Inbox` |
| `themePosture` | `dark-only` |
| `memoryNamespace` / `enclaveAware` | `memory/agents/edgelord` / `true` |
| `skills` (6) | `edgelord`, `edgelord-chaos`, `edgelord-fuzz`, `edgelord-gain`, `edgelord-memory`, `edgelord-redteam` |
| `installerTargets.harnesses` (9) | `claude`, `codex`, `copilot`, `grok`, `antigravity`, `gemini`, `pi`, `opencode`, `cursor` |

### Measured Brand Assets (`assets/`)

| Asset Family | Light / Default File(s) | Dark Variant on Disk | Measured Dimensions / Format |
|---|---|---|---|
| **Logos** | `assets/logo.png`, `assets/ronica-logo.png`, `assets/ron-logo.png` | `assets/logo-dark.png`, `assets/ronica-logo-dark.png`, `assets/ron-logo-dark.png` | `677×845` PNG (RGBA; dark variants add radial die-cut white halo) |
| **Dual Hero Showcase** | `assets/duo-hero.png` | *(none)* | `1200×680` PNG |
| **Character Portraits** | `assets/hero-character.png`, `assets/ronica-hero.png`, `assets/ron-hero.png` | *(none)* | `677×845` PNG |
| **Compact Pill Badges** | `assets/badge.png`, `assets/ronica-badge.png`, `assets/ron-badge.png`<br>`assets/badge.svg`, `assets/ronica-badge.svg`, `assets/ron-badge.svg` | *(none)* | `912×56` PNG (**2× Retina** of `456×28` SVG) |
| **3-Gate Verification Seals** *(dark-identity default)* | **Dark / Default:** `assets/seal.{png,svg}`, `assets/seal-dark.{png,svg}`<br>`assets/seal-ronica.{png,svg}`, `assets/seal-ronica-dark.{png,svg}`<br>`assets/seal-ron.{png,svg}`, `assets/seal-ron-dark.{png,svg}`<br>Legacy dark aliases: `assets/ronica-seal.png`, `assets/ronica-seal.svg`, `assets/ron-seal.png`, `assets/ron-seal.svg` | **Light variants:** `assets/seal-light.{png,svg}`<br>`assets/seal-ronica-light.{png,svg}`<br>`assets/seal-ron-light.{png,svg}` | `512×512` PNG (2× supersampled 36-tooth serrated tax-stamp medallion, transparent outer canvas) & `512×512` SVG (`viewBox="0 0 512 512"`, exact PNG/SVG parity) |
| **App & Web Icons** | `assets/apple-touch-icon.png` (+ `ron-`, `ronica-`)<br>`assets/icon-16.png` .. `assets/icon-512.png`<br>`assets/favicon.ico` (+ `ron-`, `ronica-`)<br>`assets/edgelord.icns` | *(none)* | `180×180` PNG<br>`16×16`, `32×32`, `64×64`, `128×128`, `256×256`, `512×512` PNG<br>Multi-res 16/32/48 ICO<br>Native macOS `.icns` bundle |

**Rebuild & Switch Top-Level Persona Assets:**

```bash
python3 scripts/build-assets.py --persona ron|ronica [--seals-only]
# Updates top-level defaults: logo.png, logo-dark.png, hero-character.png, favicon.ico,
# apple-touch-icon.png, badge.png, badge.svg, seal.{png,svg}, seal-{dark,light}.{png,svg},
# seal-{ronica,ron}{,-dark,-light}.{png,svg}, legacy {ronica,ron}-seal.{png,svg},
# icon-16..512.png, and edgelord.icns (on macOS). Requires Pillow (`pip install Pillow` or `uv run --with pillow`).
```

### EdgeLord Badge & 3-Gate Verification Seal (Honor Code)

<p align="center">
  <a href="https://github.com/openasocket/EdgeLord">
    <picture>
      <source media="(prefers-color-scheme: dark)" srcset="assets/seal-ronica-dark.png">
      <source media="(prefers-color-scheme: light)" srcset="assets/seal-ronica-light.png">
      <img src="assets/seal-ronica.png" width="210" alt="EdgeLord (Ruckus Ronica) — 3-Gate Verified">
    </picture>
  </a>
  &nbsp;&nbsp;&nbsp;&nbsp;
  <a href="https://github.com/openasocket/EdgeLord">
    <picture>
      <source media="(prefers-color-scheme: dark)" srcset="assets/seal-ron-dark.png">
      <source media="(prefers-color-scheme: light)" srcset="assets/seal-ron-light.png">
      <img src="assets/seal-ron.png" width="210" alt="EdgeLord (Ruckus Ron) — 3-Gate Verified">
    </picture>
  </a>
</p>

> [!IMPORTANT]
> **Honor Code:** Display the EdgeLord badge or seal in your project only after running `/edgelord` (`/edgelord-fuzz`, `/edgelord-chaos`, `/edgelord-redteam`) against external entry points and `[ext] ➔ [int]` bridges, proving guards fail closed on real code without happy-path mocks, and resolving every surviving fault.

```markdown
<!-- Compact Pill Badge (Ruckus Ronica default / Ruckus Ron) -->
[![EdgeLord Stress-Tested: Bad Inputs Blocked · Rush-Hour Ready · Tested for Real](https://raw.githubusercontent.com/openasocket/EdgeLord/main/assets/badge.png)](https://github.com/openasocket/EdgeLord)
[![EdgeLord Stress-Tested: Bad Inputs Blocked · Rush-Hour Ready · Tested for Real](https://raw.githubusercontent.com/openasocket/EdgeLord/main/assets/ron-badge.png)](https://github.com/openasocket/EdgeLord)

<!-- Adaptive Dark/Light 512x512 Verification Seal (Ruckus Ronica default; swap seal-ron-* for Ruckus Ron) -->
<a href="https://github.com/openasocket/EdgeLord">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="https://raw.githubusercontent.com/openasocket/EdgeLord/main/assets/seal-dark.png">
    <source media="(prefers-color-scheme: light)" srcset="https://raw.githubusercontent.com/openasocket/EdgeLord/main/assets/seal-light.png">
    <img src="https://raw.githubusercontent.com/openasocket/EdgeLord/main/assets/seal.png" width="210" alt="EdgeLord — 3-Gate Verified">
  </picture>
</a>
```

---

## License & Crew Universe Links

- **License:** AGPL-3.0-only — see [LICENSE](./LICENSE). Commercial dual-licensing for proprietary or closed-source use is available via [thecrewis.here](https://thecrewis.here).
- **Crew Universe:** [thecrewis.here](https://thecrewis.here) · [thecrewis.here/edgelord](https://thecrewis.here/edgelord)
- **Documentation & Contracts:** [`INSTALL.md`](./INSTALL.md) · [`AGENTS.md`](./AGENTS.md) · [`SPEC.md`](./SPEC.md) · [`CREW_PROTOCOL.md`](./CREW_PROTOCOL.md) · [`crew-persona.json`](./crew-persona.json)

<p align="center">
  <a href="https://github.com/openasocket/EdgeLord">
    <picture>
      <source media="(prefers-color-scheme: dark)" srcset="assets/seal-dark.png">
      <source media="(prefers-color-scheme: light)" srcset="assets/seal-light.png">
      <img src="assets/seal.png" width="220" alt="EdgeLord — 3-Gate Verified">
    </picture>
  </a>
</p>
