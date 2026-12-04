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
  <img src="https://img.shields.io/badge/fuzzing-Hostile%20Corpus%20%C2%B7%20Path%2C%20Proto%20%26%20Script%20Abuse-111714?style=flat-square&labelColor=0b0e0c&color=22c55e" alt="Hostile Corpus · Path, Proto & Script Abuse">
  <img src="https://img.shields.io/badge/chaos-Concurrency%20Races%20%26%2010x%20Load%20Spikes-111714?style=flat-square&labelColor=0b0e0c&color=38bdf8" alt="Concurrency Races & 10x Load Spikes">
  <img src="https://img.shields.io/badge/red--team-Cross--Tenant%20IDOR%20%26%20Prompt--Injection%20Breakers-111714?style=flat-square&labelColor=0b0e0c&color=f59e0b" alt="Cross-Tenant IDOR & Prompt-Injection Breakers">
  <img src="https://img.shields.io/badge/proof-Broken--or--Bulletproof%20%C2%B7%200%20Happy--Path%20Mocks-111714?style=flat-square&labelColor=0b0e0c&color=22c55e" alt="Broken-or-Bulletproof · 0 Happy-Path Mocks">
  <a href="https://www.itsavibe.ai"><img src="https://img.shields.io/badge/provenance-VIBES%20Audit%20%26%20Local%20Telemetry-111714?style=flat-square&labelColor=0b0e0c&color=38bdf8" alt="VIBES Audit & Local Telemetry"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/version-v0.1.8%20%C2%B7%20AGPL--3.0-111714?style=flat-square&labelColor=0b0e0c&color=22c55e" alt="v0.1.8 AGPL-3.0-only"></a>
</p>

<p align="center">
  <img src="assets/duo-hero.png" width="880" alt="EdgeLord Switchable Personas: Ruckus Ronica (Veronica) and Ruckus Ron (Ronald)">
</p>

<p align="center">
  <strong>If a parser, trust boundary, lock, or prompt template can be broken by a hostile payload, race storm, or boundary escape, break it with an executable reproducer before production traffic does.</strong><br>
  <sub>Adversarial Red-Team, Hostile Fuzzing, Concurrency Chaos &amp; Boundary-Escape Breaker in the <a href="CREW_PROTOCOL.md">5-Character Crew Universe</a> (<code>RainMaker</code> · <code>PropellerHead</code> · <code>NeckBeard</code> · <code>Hipster</code> · <code>EdgeLord</code>).</sub>
</p>

| Switchable Persona | Character Portrait | Compact README Badge | Real-World Stress & Edge-Case Seal |
| :--- | :---: | :---: | :---: |
| **`Ruckus Ronica`** (`Veronica`)<br>Default persona (`"persona": "ronica"`)<br>Activate: `/edgelord persona ronica` or `/ruckus ronica` | <img src="assets/ronica-hero.png" width="150" alt="Ruckus Ronica"> | <img src="assets/ronica-badge.png" width="320" alt="Ruckus Ronica Badge"> | <img src="assets/ronica-seal.png" width="260" alt="Ruckus Ronica Seal"> |
| **`Ruckus Ron`** (`Ronald`)<br>Switchable persona (`"persona": "ron"`)<br>Activate: `/edgelord persona ron` or `/ruckus ron` | <img src="assets/ron-hero.png" width="150" alt="Ruckus Ron"> | <img src="assets/ron-badge.png" width="320" alt="Ruckus Ron Badge"> | <img src="assets/ron-seal.png" width="260" alt="Ruckus Ron Seal"> |

---

You know her—or him. Chaos goggles strapped above an asymmetrical cyberpunk undercut, sharp frames, and a wicked smirk (`Ruckus Ronica`), or dark hoodie pulled up over spiky hair and angular cyber-shades (`Ruckus Ron`). While everyone else celebrates that the happy-path unit test turned green with a mocked database, **Ruckus Ronica** is already throwing `../../.ai-audit/manifest.json`, `{"__proto__":{"isAdmin":true}}`, raw unescaped `\n</script>` newlines, cross-tenant object IDs, and ten simultaneous `Promise.all` double-submit requests at the live parser in an ephemeral `os.tmpdir()` sandbox.

The name **`EdgeLord`** is a deliberate double entendre:
1. It is the authentic internet and tech-subculture archetype sibling to **`NeckBeard`** (`Ashy Larry / Lari`), **`Hipster`** (`Slick Sammy`), **`PropellerHead`** (`Decomp Danny / Dani`), and **`RainMaker`** (`Value Val`).
2. **Ruckus Ronica / Ron** literally lives on the **edge**—attacking every **trust-boundary edge** (`[ext] ➔ [int]` in `.neckbeard.json`) and abusing every **edge case** until code either breaks with a deterministic reproducer or proves it fails closed.

**EdgeLord** puts Ruckus Ronica inside your AI coding agent across all 9 major agent harnesses.

The full rules, framing questions, Hostile Escalation Ladder, and gates live in [`skills/edgelord/SKILL.md`](skills/edgelord/SKILL.md) and [`AGENTS.md`](AGENTS.md); both files contain the exact same core ruleset.

---

## How it works

Before attacking or verifying a change, EdgeLord reads the target files, [`.edgelord.json`](.edgelord.json), `.neckbeard.json` (`load`, `boundaries`, `architecture.flows`), and `.propellerhead.json` (`invariants`), and asks **four framing questions**:

1. **Where Is the Exposed Edge?** Which `.neckbeard.json` external entry points (`http-in`, `cli-in`, `webhook-in`) and cross-boundary bridges (`[ext] ➔ [int]`) accept untrusted bytes, paths, tokens, or model outputs?
2. **What Assumption did the Coder Make?** Did they assume input is valid UTF-8, single-line, under 64KB, non-symlinked, non-negative, non-concurrent, or owned by the logged-in session?
3. **What Happens Under Concurrency & Partial Failure?** If two requests arrive in the same millisecond, or a write crashes halfway through, or a retry fires three times, what state gets corrupted or duplicated?
4. **Can I Prove It with a Reproducer?** What exact input payload or command sequence triggers the fault, failure point, or vulnerability—or proves the guard denies by default?

### The 5-Rung Hostile Escalation Ladder

EdgeLord walks this five-rung attack ladder against every changed boundary using the built-in deterministic payload generators in [`hooks/corpus.js`](hooks/corpus.js):

| Rung | Attack Category | Hostile Payloads & Edge Cases Fired (`hooks/corpus.js`) |
|---|---|---|
| **1** | **Boundary & Type Confusion** | Empty strings, `null`, `undefined`, arrays instead of objects (`[]`), `__proto__` / `constructor.prototype` pollution, negative/`NaN`/`Infinity` numbers, and closed-enum bypass strings. |
| **2** | **Path, Shell & Serializer Abuse** | `../../../etc/passwd` traversal, symlink escapes before `realpath`, `.env` and `.ai-audit/` protected path targeting, null bytes (`file.txt\0.png`), shell metacharacters (`$(...)`, `` `id` ``, `;`, `\|`, `--upload-pack`), and unescaped template/script delimiters (`\n`, `\u2028`, `</script>`, `'`, `"`). |
| **3** | **Auth & Cross-Tenant Object Escape (IDOR)** | Valid session token for User/Org A requesting, mutating, or deleting an object ID owned by User/Org B, plus anonymous/unprivileged role elevation attempts. |
| **4** | **Load-Envelope & Race Chaos** | Unbounded array/payload growth exceeding `.neckbeard.json` `load` (2x–10x load spikes via `generateLoadSpikePayload`), check-then-write (TOCTOU) races, parallel double-submits, non-idempotent retry storms, and partial-write crash recovery. |
| **5** | **Indirect Prompt & Tool Injection** | Untrusted model output, retrieved document text, or tool results attempting to override system instructions, exfiltrate environment secrets, tamper with `.ai-audit/`, or choose a shell command, file path, URL, or SQL statement. |

### The 3 Gates of `EdgeLord`

- **Broken-or-Bulletproof:** Every tested boundary receives concrete hostile payloads to proactively identify failure points, faults, and vulnerabilities before production traffic hits (some of which may be security vulnerabilities that could lead to a breach, while others are concurrency races, unhandled edge cases, crashes, or retry storms). If a payload triggers an unhandled fault or bypasses a guard where it should fail closed, EdgeLord reports a `FAULT` with the exact payload, file, line number, and deterministic reproducer command; if all fail closed, it records the passing hostile test (`BULLETPROOF` / `0 Faults`). Theoretical hand-waving without a concrete payload fails this gate.
- **No-Happy-Path-Mocks:** Hostile tests execute the real parser, sanitizer, guard, path canonicalizer, or query layer—never a mock or stub that bypasses the boundary under test. Both the skill rules and [`hooks/guard.js`](hooks/guard.js) (`findHappyPathMockCheat`) actively block test files that stub out security guards with `.mockReturnValue(null)` or `.mockReturnValue(true)`.
- **Logged-to-Inbox:** Every campaign is recorded in [`.edgelord.json`](.edgelord.json), any surviving fault, failure point, or vulnerability is automatically appended to `.rainmaker-inbox.jsonl` (`kind: "redteam-fault"`, with surviving reproducer and `isSafeGateFailure: true` for backwards-compatible `RainMaker` P0 triage) for **`RainMaker`** (`Value Val`) to prioritize, and every turn ends with `[EDGELORD-REPORT id=...]` pasting raw verbatim `stdout` + `exit code` from the isolated worktree (`CREW_PORT_BASE`, `CREW_DB_PATH`)—never prose summaries.
- **Cross-Model-Family Review & Max-3-Round Loop Cap (`INV-LLM-07`):** Whenever `>= 2` model families are available in Crew, EdgeLord prefers running red-team/playtest verification on a **different model family** than the builder harness. After **3 unresolved builder↔EdgeLord rounds** on a fault, EdgeLord holds release, logs the surviving reproducer (`hardBlock: true`) to `.rainmaker-inbox.jsonl`, and emits **1 `hard-block` `[CREW-PUSHBACK]` card**.

> [!IMPORTANT]
> **100% Local & Isolated Worktree Sandbox Safety Boundary.** All red-team fuzzing and chaos tests run locally inside the thread's isolated worktree (`CREW_PORT_BASE`, `CREW_DB_PATH`, `CREW_TMP_DIR`) and ephemeral temp directories (`os.tmpdir()`)—never against external networks, shared ports/databases, or production hosts.

---

## The 3 Adversarial Branches (`/edgelord-fuzz`, `/edgelord-chaos`, `/edgelord-redteam`)

### Branch 1 — Hostile Input, Fuzzing & Parser Abuse ([`/edgelord-fuzz`](skills/edgelord-fuzz/SKILL.md))

- Reads `.neckbeard.json` `boundaries.external.ingress` (`http-in`, `cli-in`, `webhook-in`) and `boundaries.internal.data` (`serde`, `sql`, `fs`), prioritizing cross-boundary bridge files (`[ext] ➔ [int]`).
- Executes real parsers, path resolvers, and template generators against `PATH_TRAVERSAL_VECTORS`, `PROTO_POLLUTION_VECTORS`, and `SCRIPT_BREAKOUT_VECTORS` from [`hooks/corpus.js`](hooks/corpus.js).
- Catches symlink escapes before `fs.realpathSync`, raw newline breakouts inside generated `<script>` tags, prototype pollution in config merges, and closed-enum validation bypasses.

### Branch 2 — Concurrency, Race & Load-Spike Chaos ([`/edgelord-chaos`](skills/edgelord-chaos/SKILL.md))

- Reads `.neckbeard.json` `load` and `boundaryLoad` plus `.propellerhead.json` `invariants`.
- Fires \(N \ge 10\) parallel operations against stateful read-modify-write paths, file stores, queues, and counters in the same tick to expose check-then-write (TOCTOU) races, lost updates, and truncated JSON writes.
- Replays mutations 3x back-to-back to verify idempotency and feeds 2x–10x load-envelope spikes (`generateLoadSpikePayload`) to verify hard input caps.

### Branch 3 — Auth-Bypass, Bridge-Escape & Prompt-Injection Red-Teaming ([`/edgelord-redteam`](skills/edgelord-redteam/SKILL.md))

- Targets every `[ext] ➔ [int]` cross-boundary bridge (`selectBridgeTargets` in [`hooks/campaign.js`](hooks/campaign.js)) where external ingress reaches privileged internal sinks (`auth`, `sql`, `fs`, `proc`, `ai`) or `http-out`.
- Executes `IDOR_AUTH_VECTORS` (User/Tenant A accessing User/Tenant B's resource), `SHELL_METACHAR_VECTORS`, `SQL_INJECTION_VECTORS`, SSRF loopback/metadata probes, and `PROMPT_INJECTION_VECTORS`.

---

## Skills & Native Subagents

| Skill / Subagent | What it does |
|---|---|
| `edgelord` | Core Hostile Escalation Ladder, 4 framing questions, and 3 gates in [`skills/edgelord/SKILL.md`](skills/edgelord/SKILL.md) across `lite`, `full`, `paranoid`, and `off` levels and `ronica` / `ron` personas. |
| `edgelord-fuzz` | Branch 1 ([`skills/edgelord-fuzz/SKILL.md`](skills/edgelord-fuzz/SKILL.md)): Hostile input, path traversal, symlink escape, prototype-pollution, and serializer/template fuzzing. |
| `edgelord-chaos` | Branch 2 ([`skills/edgelord-chaos/SKILL.md`](skills/edgelord-chaos/SKILL.md)): Concurrency races, parallel double-submits, non-idempotent retry storms, partial-write crashes, and 2x–10x load-envelope spikes. |
| `edgelord-redteam` | Branch 3 ([`skills/edgelord-redteam/SKILL.md`](skills/edgelord-redteam/SKILL.md)): Cross-tenant IDOR auth bypass, `[ext] ➔ [int]` bridge escape, shell/SSRF abuse, and indirect prompt injection. |
| `edgelord-gain` | Local red-team telemetry report ([`skills/edgelord-gain/SKILL.md`](skills/edgelord-gain/SKILL.md)): vectors fired, open vs. resolved faults, boundary survival rate (`blockedByShield / vectorsFired`), `PreToolUse` guard blocks, and `.rainmaker-inbox.jsonl` pipeline impact. |
| `edgelord-memory` | Unified 3-tier memory & enclave inspector ([`skills/edgelord-memory/SKILL.md`](skills/edgelord-memory/SKILL.md)): inspect, pin, unpin, edit, forget, and reset EdgeLord's `$CREW_CONFIG_DIR` memory buckets (`preferences`, `insights`, `learned-skills`, `dead-ends`) across commercial and regulated enclave scopes. |
| `@edgelord` | Native active breaker subagent ([`agents/edgelord.md`](agents/edgelord.md)) invoked by any lead agent or Crew peer to attack changed boundaries and write hostile regression tests. |
| `@edgelord-redteam` | Read-only adversarial auditor subagent ([`agents/edgelord-redteam.md`](agents/edgelord-redteam.md)) that audits diffs or repositories and emits `[EDGELORD-REPORT]` without modifying application source code. |

---

## Single-Owner Red-Team & Chaos Store (`.edgelord.json`), Censorship & Sharing

EdgeLord is the **sole writer** of [`.edgelord.json`](.edgelord.json). In accordance with the **Single-Owner State Rule** in [`CREW_PROTOCOL.md`](CREW_PROTOCOL.md), EdgeLord never directly mutates `.rainmaker.json`, `.propellerhead.json`, `.neckbeard.json`, or `.hipster.json` (and [`hooks/guard.js`](hooks/guard.js) actively blocks any tool call that attempts to do so).

```json
{
  "shared": true,
  "persona": "ronica",
  "vectorsFired": 24,
  "openFaults": 0,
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

### Automatic Censorship & Git Sharing (`/edgelord share on|off`)

- **Shared by default (`/edgelord share on`):** Writes sanitized red-team campaigns and open fault counts (`openFaults`, mirrored to legacy `openBreaches` for backwards compatibility with older sibling Crew hooks) to `.edgelord.json` at the repository root so teammates, subagents, and CI runs immediately see tested boundaries and surviving faults or vulnerabilities.
- **Strict automatic censorship (`checkEdgelordJson` & `sanitizeEdgelordConfig`):** Both [`hooks/campaign.js`](hooks/campaign.js) and [`hooks/guard.js`](hooks/guard.js) strip and block secrets, external URLs (`http://`, `https://`), internal hostnames, IPv4/IPv6 addresses, emails, and absolute local filesystem paths (`/Users/...`, `/home/...`, `C:\...`). Target boundaries are normalized to `<repo-relative-posix-path>-><closed-sink-enum>`.
- **Local-only mode (`/edgelord share off`):** Moves `.edgelord.json` to `~/.config/edgelord/projects/<repo>-<hash>.json`, untracks `.edgelord.json` via `git rm --cached`, and adds `.edgelord.json` to `.git/info/exclude`.
- **Commands (`/edgelord`, `/ruckus`, or `/ronnie`):**
  - `/edgelord lite | full | paranoid | off` — Switch active adversarial level for this session.
  - `/edgelord persona ronica | ron` — Switch between **Ruckus Ronica** (`Veronica`, default) and **Ruckus Ron** (`Ronald`).
  - `/edgelord target` — List high-priority `[ext] ➔ [int]` cross-boundary bridge targets discovered from `.neckbeard.json`.
  - `/edgelord target <file->sink>` — Lock a priority target boundary in `.edgelord.json`.
  - `/edgelord corpus [all|path|proto|script|shell|sql|prompt|idor]` — Inspect built-in hostile payload vectors from [`hooks/corpus.js`](hooks/corpus.js).
  - `/edgelord crew` — View active 5-Character Crew peer status (`.rainmaker.json`, `.propellerhead.json`, `.neckbeard.json`, `.hipster.json`, and pending `.rainmaker-inbox.jsonl` fault proposals).
  - `/edgelord share on | off` — Toggle Git sharing of `.edgelord.json`.

---

## 5-Character Crew Universe Interop & VIBES Protocol (`.ai-audit/`)

When 2 or more Crew plugins (`RainMaker`, `PropellerHead`, `NeckBeard`, `Hipster`, `EdgeLord`) are active in a workspace, [`hooks/session-start.js`](hooks/session-start.js) and [`hooks/subagent-start.js`](hooks/subagent-start.js) automatically detect sibling stores and inject a compact `Crew Peers [active]` summary (`<= 240` chars):

```text
Crew Peers [active] RainMaker(Val): Ship 2-realm topology [cut: No external deps] (1 inbox) | PropellerHead(Danny): inv:Every generated script compiles via vm.Script | NeckBeard(Larry): load:5000 sessions (3 bridges) | Hipster(Sammy): verified-live-dom
```

Whenever `recordCampaign()` in [`hooks/campaign.js`](hooks/campaign.js) logs a surviving fault, failure point, or vulnerability (`outcome: "fault"`, also accepting legacy `"breach"`), it automatically appends a censored `"kind": "redteam-fault"` record (`isSafeGateFailure: true`) to `.rainmaker-inbox.jsonl` for **`RainMaker`** (`Value Val`) to triage and emits the deterministic wire handoff envelope defined in [`CREW_PROTOCOL.md`](CREW_PROTOCOL.md):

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

### VIBES Protocol Integration ([itsavibe.ai](https://www.itsavibe.ai))

| VIBES Specification | How EdgeLord Integrates When `.ai-audit/` Is Present |
|---|---|
| **[VIBES v1.1](https://www.itsavibe.ai/vibes-agent.md) & [VERIFY v1.0](https://www.itsavibe.ai/verify-agent.md)** (Content-Addressed Provenance & DSSE Attestation) | [`hooks/guard.js`](hooks/guard.js) (`findVibesTamper`) blocks direct `Write`, `Edit`, `MultiEdit`, `NotebookEdit`, and destructive or path-traversed `Bash` commands (`rm`, `mv`, `cp`, `truncate`, `sed -i`, `>`, `>>` targeting `.ai-audit/iocs.d/../manifest.json`, `annotations.jsonl`, `blobs/`, `attestations/`, `incidents/`, `evidence/`, `wal/`, `audit.db`) so SHA-256 content hashes and Ed25519 DSSE envelopes cannot be tampered with during red-team runs. |
| **[PRISM v1.0](https://www.itsavibe.ai/prism-agent.md) & [TRACE v1.0](https://www.itsavibe.ai/trace-agent.md)** (Risk Scoring & Incident Forensics) | `/edgelord-redteam`, `/edgelord-fuzz`, and `/edgelord-chaos` prioritize files and `[ext] ➔ [int]` bridges with elevated PRISM risk scores or prior TRACE incident records under `.ai-audit/`. |

---

## Hosts

| Host | What it loads |
|---|---|
| **Claude Code** | Full plugin: loads [`.claude-plugin/plugin.json`](.claude-plugin/plugin.json), the six skills, [`agents/edgelord.md`](agents/edgelord.md), [`agents/edgelord-redteam.md`](agents/edgelord-redteam.md), and [`hooks/claude-hooks.json`](hooks/claude-hooks.json) (`SessionStart`, `SubagentStart`, `UserPromptSubmit`, and `PreToolUse` guard). |
| **OpenAI Codex** | Loads [`.codex-plugin/plugin.json`](.codex-plugin/plugin.json) and the six skills (`$edgelord`, `$edgelord-fuzz`, `$edgelord-chaos`, `$edgelord-redteam`, `$edgelord-gain`, `$edgelord-memory`) without `hooks/claude-hooks.json`. |
| **GitHub Copilot CLI** | Loads [`.github/plugin/plugin.json`](.github/plugin/plugin.json) (the six skills) and [`AGENTS.md`](AGENTS.md) / [`.github/copilot-instructions.md`](.github/copilot-instructions.md). |
| **Copilot Editor & Antigravity IDE** | Read [`AGENTS.md`](AGENTS.md) from the repository root as always-on workspace instructions. |
| **Antigravity CLI & Grok CLI** | Load the six skills via [`plugin.json`](plugin.json) and [`.grok-plugin/marketplace.json`](.grok-plugin/marketplace.json). |
| **Pi (`pi`) & Oh My Pi (`omp`)** | Load [`pi-extension/index.js`](pi-extension/index.js) via `"pi"` in [`package.json`](package.json) for a live TUI status bar (`● 🧨 edgelord(ronica): FULL · 24 vec`), turn-by-turn rule/target injection, and `/edgelord`, `/ruckus`, `/ronnie` commands. |
| **OpenCode & Kilo Code** | Load [`.opencode/plugins/edgelord.mjs`](.opencode/plugins/edgelord.mjs) to inject the ruleset, active persona, and priority `[ext] ➔ [int]` bridge targets every turn and register the six skills. |
| **Gemini CLI** | Loads [`gemini-extension.json`](gemini-extension.json), setting `contextFileName` to [`AGENTS.md`](AGENTS.md) and discovering `skills/`. |
| **Cursor** | Loads [`.cursor-plugin/plugin.json`](.cursor-plugin/plugin.json), [`rules/edgelord.mdc`](rules/edgelord.mdc), the six skills, [`agents/edgelord.md`](agents/edgelord.md), [`agents/edgelord-redteam.md`](agents/edgelord-redteam.md), and [`hooks/cursor-hooks.json`](hooks/cursor-hooks.json) (merged into `~/.cursor/hooks.json` via [`scripts/cursor-sync.js`](scripts/cursor-sync.js)). |

---

## Install

**One-Command Cross-Platform Auto-Installer & Updater (Windows, macOS, Linux):**

Run one command to automatically detect and install/update **every compatible AI coding agent harness** on your machine (`Claude Code`, `OpenAI Codex`, `GitHub Copilot CLI`, `Grok CLI`, `Antigravity CLI`, `Gemini CLI`, `Pi / Oh My Pi`, `OpenCode / Kilo Code`, `Cursor`) and register EdgeLord in the **Crew Presence Registry** (`$CREW_CONFIG_DIR/registry/personas/edgelord.json` & `presence.jsonl`). See [`INSTALL.md`](INSTALL.md) for the complete flag reference and per-harness destination table.

```bash
node scripts/install-all.js
# or: npm run sync
# preview detected harnesses without changes: node scripts/install-all.js --dry-run
# target specific harness(es): node scripts/install-all.js --harness claude,cursor
```

Key installer flags:
- `--harness <id[,id...]>` / `--harnesses` — Sync only selected harness(es) (`claude`, `codex`, `copilot`, `grok`, `antigravity`, `gemini`, `pi`, `opencode`, `cursor`).
- `--mirror-skills` — Opt-in standalone skill mirroring into `~/.claude/skills/`, `~/.codex/skills/`, and `~/.grok/skills/` (off by default to prevent duplicate skill entries; default runs prune stale standalone EdgeLord skills automatically).
- `--antigravity-mode=<skills|agents>` — Choose 1x `skills` mode (default, `--antigravity-skills`) or 4x native `agents` rollback (`--antigravity-agents`).
- `--pull` / `--no-pull` — Git fast-forward pull is opt-in (`--pull`, guarded to clean `main` with `origin`); `--no-pull` is the default.

**Claude Code:**

```bash
claude plugin marketplace add openasocket/EdgeLord
claude plugin install edgelord@edgelord
```

**OpenAI Codex:**

```bash
codex plugin marketplace add openasocket/EdgeLord
codex plugin add edgelord@edgelord
```

**GitHub Copilot CLI:**

```bash
copilot plugin marketplace add openasocket/EdgeLord
copilot plugin install edgelord@edgelord
```

**Grok CLI (`grok`):**

```bash
grok plugin install openasocket/EdgeLord --trust
```

**Antigravity CLI (`agy`):**

```bash
agy plugin install https://github.com/openasocket/EdgeLord
```

**Gemini CLI:**

```bash
gemini extensions install https://github.com/openasocket/EdgeLord
```

**Cursor:**

```bash
node scripts/install-all.js --harness cursor
```

---

## Levels

Switch levels anytime with `/edgelord`, `/ruckus`, `/ronnie`, `$edgelord`, or `@edgelord` followed by `lite`, `full`, `paranoid` (or `ultra`), or `off` (or say `"stop edgelord"`).

| Level | Model behavior | Guard (`PreToolUse`) |
|---|---|---|
| `lite` | Runs targeted boundary checks on changed entry points and names any skipped rung in one line. | Off |
| `full` (default) | Walks the 5-Rung Hostile Escalation Ladder and enforces all 3 gates from [`skills/edgelord/SKILL.md`](skills/edgelord/SKILL.md) and [`AGENTS.md`](AGENTS.md). | Blocks hardcoded secrets, `.ai-audit/` tampering, single-owner store violations, uncensored `.edgelord.json` writes & happy-path mock cheats |
| `paranoid` (alias: `ultra`) | Executes the full 5-rung hostile corpus (`hooks/corpus.js`) + concurrency/load-spike chaos checks against every `[ext] ➔ [int]` bridge and refuses happy-path mocks. | Blocks all `full` violations + `curl … \| sh`, disabled TLS checks, `chmod 777`, `--no-verify`, and literal credential assignments |
| `off` | Stops applying EdgeLord rules for the current session. | Off |

Default level: `EDGELORD_LEVEL` in the environment, else `defaultLevel` in `~/.config/edgelord/config.json`, else `full`. Default persona: `EDGELORD_PERSONA` (`ronica` or `ron`), else `persona` in `.edgelord.json`, else `ronica`.

---

## Guard and lifecycle hooks

Hosts that load [`hooks/claude-hooks.json`](hooks/claude-hooks.json) run four zero-dependency Node.js lifecycle hooks:

| Hook | Script | What it does |
|---|---|---|
| `SessionStart` | [`hooks/session-start.js`](hooks/session-start.js) | Injects the active level and persona (`Ruckus Ronica` or `Ruckus Ron`) ruleset from [`skills/edgelord/SKILL.md`](skills/edgelord/SKILL.md), `.edgelord.json` campaign metrics, priority `[ext] ➔ [int]` bridge targets from `.neckbeard.json`, and active 5-Character Crew peer context. |
| `SubagentStart` | [`hooks/subagent-start.js`](hooks/subagent-start.js) | Passes the active session's adversarial ruleset, persona, and target bridges to spawned subagents (`EDGELORD_SUBAGENTS=0` disables this). |
| `UserPromptSubmit` | [`hooks/prompt.js`](hooks/prompt.js) | Handles `/edgelord`, `/ruckus`, and `/ronnie` commands (`lite \| full \| paranoid \| off`, `persona ronica\|ron`, `target <boundary>`, `corpus <category>`, `crew`, `share on\|off`). |
| `PreToolUse` | [`hooks/guard.js`](hooks/guard.js) | Inspects `Write`, `Edit`, `MultiEdit`, `NotebookEdit`, and `Bash` calls before execution (`EDGELORD_GUARD=0` disables this). Blocks hardcoded secrets, direct tampering with immutable `.ai-audit/` VIBES provenance files, Single-Owner Store Rule violations against sibling Crew stores (`.rainmaker.json`, `.propellerhead.json`, `.neckbeard.json`, `.hipster.json`), uncensored writes to `.edgelord.json` or `.rainmaker-inbox.jsonl`, and happy-path mock cheats (`findHappyPathMockCheat`) in test files. |

---

## The EdgeLord Badge & Real-World Stress Seal (`Ruckus Ronica` & `Ruckus Ron`)

<p align="center">
  <a href="https://github.com/openasocket/EdgeLord"><img src="assets/badge.png" width="456" height="28" alt="EdgeLord Stress-Tested: Bad Inputs Blocked · Rush-Hour Ready · Tested for Real"></a>
</p>

<p align="center">
  <a href="https://github.com/openasocket/EdgeLord"><img src="assets/ronica-seal.png" width="380" alt="Stress-Tested & Hardened with EdgeLord (Ruckus Ronica)"></a>
  &nbsp;&nbsp;
  <a href="https://github.com/openasocket/EdgeLord"><img src="assets/ron-seal.png" width="380" alt="Stress-Tested & Hardened with EdgeLord (Ruckus Ron)"></a>
</p>

> [!IMPORTANT]
> **The EdgeLord Badge Honor Code:** Display this badge or seal in your project's `README.md` only if you have run **`/edgelord`** (`/edgelord-fuzz`, `/edgelord-chaos`, `/edgelord-redteam`) against your project's external entry points and `[ext] ➔ [int]` bridges, verified that your guards fail closed on real code without happy-path mocks, and resolved any surviving faults, failure points, or vulnerabilities.

**Compact README Pill Badge (`Ruckus Ronica` or `Ruckus Ron` — Markdown):**

```markdown
[![EdgeLord Stress-Tested: Bad Inputs Blocked · Rush-Hour Ready · Tested for Real](https://raw.githubusercontent.com/openasocket/EdgeLord/main/assets/badge.png)](https://github.com/openasocket/EdgeLord)
[![EdgeLord Stress-Tested: Bad Inputs Blocked · Rush-Hour Ready · Tested for Real](https://raw.githubusercontent.com/openasocket/EdgeLord/main/assets/ron-badge.png)](https://github.com/openasocket/EdgeLord)
```

**Full "Stress-Tested & Hardened with EdgeLord" Seal (`Ruckus Ronica` or `Ruckus Ron` — Markdown):**

```markdown
[![Stress-Tested & Hardened with EdgeLord — Real-World Stress & Edge-Case Checked](https://raw.githubusercontent.com/openasocket/EdgeLord/main/assets/ronica-seal.png)](https://github.com/openasocket/EdgeLord)
[![Stress-Tested & Hardened with EdgeLord — Real-World Stress & Edge-Case Checked](https://raw.githubusercontent.com/openasocket/EdgeLord/main/assets/ron-seal.png)](https://github.com/openasocket/EdgeLord)
```

**One-Click AI Agent Prompt (Stress-Test, Fix & Add the Badge):**

```text
Run /edgelord-fuzz, /edgelord-chaos, and /edgelord-redteam across every external entry point and [ext]->[int] bridge in this repository, write real hostile-input and concurrency regression tests without happy-path mocks, fix every surviving fault or vulnerability until npm test passes, and then add the EdgeLord Stress-Tested badge ([![EdgeLord Stress-Tested: Bad Inputs Blocked · Rush-Hour Ready · Tested for Real](https://raw.githubusercontent.com/openasocket/EdgeLord/main/assets/badge.png)](https://github.com/openasocket/EdgeLord)) to README.md.
```

---

## FAQ

**Why does EdgeLord forbid mocking the guard or parser under test (`No-Happy-Path-Mocks`)?**
Because a test that mocks `sanitizePath()`, `verifyToken()`, or `checkCrewStoreJson()` to return `true` tests the mock, not the boundary. When a symlink escape or unescaped `</script>` newline hits production, the mock isn't there to save it. EdgeLord's `PreToolUse` guard actively blocks test edits that stub out the security boundary under test.

**How do `NeckBeard` and `EdgeLord` work together?**
**`NeckBeard`** (`Ashy Larry / Lari`) is the builder and defensive systems architect who maps `.neckbeard.json` (`load`, `boundaries`, `architecture.flows`) and writes the smallest code that passes `Safe`, `Fast at the named load`, and `Done`. **`EdgeLord`** (`Ruckus Ronica / Ron`) reads `.neckbeard.json` to locate the highest-risk `[ext] ➔ [int]` bridges and proactively tries to break them with hostile payloads and concurrency chaos, logging any surviving fault, failure point, or vulnerability to `.edgelord.json` and `.rainmaker-inbox.jsonl`.

**Can I switch between `Ruckus Ronica` and `Ruckus Ron` for repo assets as well as prompts?**
Yes. Run `/edgelord persona ron` (or `/edgelord persona ronica`) in your agent session to switch the active persona in `.edgelord.json`, and run `uv run --with pillow python3 scripts/build-assets.py --persona ron` to switch top-level `assets/logo.png`, `assets/favicon.ico`, `assets/badge.png`, and `assets/seal.png` to `Ruckus Ron` (or `--persona ronica` to restore `Ruckus Ronica` as default).

---

## Tests

```bash
npm test
```

Zero external runtime dependencies. Node 18 or later.

## License

[MIT](LICENSE).

---

<p align="center">
  <a href="https://github.com/openasocket/EdgeLord"><img src="assets/seal.png" width="380" alt="Stress-Tested & Hardened with EdgeLord — Real-World Stress & Edge-Case Checked"></a>
</p>
