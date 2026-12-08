# Installing EdgeLord

EdgeLord (`Ruckus Ronica` / `Ruckus Ron`) ships as a zero-dependency multi-harness plugin for proactive adversarial red-teaming, hostile fuzzing, and concurrency chaos testing—surfacing faults, failure points, and vulnerabilities with deterministic reproducers before production traffic hits.

## Prerequisites

- **Node.js `>= 18`** (zero external runtime dependencies)
- **Git** (only required if you pass `--pull` for opt-in fast-forward updates on `main`)

## Quick Install & Entry Points

Run the cross-platform multi-harness installer (`macOS`, `Linux`, `Windows`) to detect installed harnesses, sync EdgeLord into each detected harness, persist tooling policy, and register EdgeLord in the §4.5 Crew Presence Registry:

```bash
node scripts/install-all.js
# equivalent npm scripts (package.json):
npm run sync
npm run install:all
# or via the linked package binary:
edgelord-sync
```

Preview every detected harness, destination, and policy without modifying files:

```bash
node scripts/install-all.js --dry-run
```

Target one or more specific harnesses without probing or touching unselected harnesses:

```bash
node scripts/install-all.js --harness claude,cursor
```

## Installer CLI Flags (`scripts/install-all.js`)

Unknown flags and invalid or empty option values fail closed with exit code `1`.

| Flag | Default | Description |
|---|---|---|
| `--dry-run` | `false` | Preview detected harnesses, destinations, tooling policy, Antigravity mode, and Crew Presence Registry without writing files (also skips `--pull`). |
| `--json` | `false` | Emit a machine-readable JSON sync report to `stdout`. |
| `-h`, `--help` | — | Print CLI usage and exit `0`. |
| `--harness <csv>` / `--harnesses <csv>` / `--harness=<csv>` / `--harnesses=<csv>` | all detected | Sync only the selected comma-separated harness IDs (repeatable): `claude`, `codex`, `copilot`, `grok`, `antigravity`, `gemini`, `pi`, `opencode`, `cursor`. Unselected harnesses are neither probed nor modified. |
| `--pull` / `--no-pull` | `--no-pull` (`false`) | Opt-in `git pull --ff-only origin main --tags` before syncing. Guarded to a git repository on branch `main` with an `origin` remote and a clean working tree; skipped on `--dry-run`. |
| `--mirror-skills` / `--no-mirror-skills` | `--no-mirror-skills` (`false`) | Opt-in mirroring of EdgeLord's 6 skills into `$CLAUDE_CONFIG_DIR/skills/`, `$CODEX_HOME/skills/`, and `~/.grok/skills/`. Off by default to avoid duplicate skill entries; default runs prune only stale standalone EdgeLord skill directories while preserving third-party skills and symlinks. |
| `--sloptimize[=auto\|enabled\|disabled]` / `--no-sloptimize` | `auto` | Configure SlopTimize (`st`) token-savings policy. Bare `--sloptimize` sets `enabled`; `--no-sloptimize` sets `disabled` (also accepts `true`/`on`/`1`/`yes` and `false`/`off`/`0`/`no`). Precedence: CLI > `CREW_SLOPTIMIZE_MODE` > `ST_DISABLED=1` (`disabled`) > `$CREW_CONFIG_DIR/registry.json` > `auto`. Persisted to `$XDG_CONFIG_HOME/edgelord/config.json` (`0o600`). |
| `--graph-nav[=auto\|enabled\|disabled]` / `--no-graph-nav` | `auto` | Configure CrewGraph (`crew-graph`) graph navigation lazy-loading policy. Bare `--graph-nav` sets `enabled`; `--no-graph-nav` sets `disabled` (accepts the same boolean aliases). Precedence: CLI > `CREW_GRAPH_NAVIGATION_MODE` > `$CREW_CONFIG_DIR/registry.json` > `auto`. Persisted to `$XDG_CONFIG_HOME/edgelord/config.json` (`0o600`). |
| `--antigravity-mode=<skills\|agents>` / `--antigravity-mode <skills\|agents>` | `skills` | Configure Antigravity delegation mode. Precedence: CLI > `CREW_ANTIGRAVITY_MODE` > `skills`. Accepted aliases: `skills`/`skill`/`1x`/`off`/`disabled`/`false`/`0` (1× default) and `agents`/`agent`/`custom`/`4x`/`on`/`enabled`/`true`/`1` (4× custom-agents rollback). |
| `--antigravity-skills` | default | Shorthand for `--antigravity-mode=skills` (1× default). |
| `--antigravity-agents` | off | Shorthand for `--antigravity-mode=agents` (4× native custom-agents rollback). |

## Sync Mechanism & Filesystem Safety

- **No symlinks or executable shims:** `scripts/install-all.js` and `scripts/cursor-sync.js` **never** create symlinks or executable shims.
- **Symlink-refusing staged tree copies:** Directories and files are copied via `copyTreeFiltered` / `copyTreeSafe` (`lib/fs-safe.js`), which reject symlinks in ancestor paths, source trees, and destination trees, stage into a randomized sibling directory, and rename into place. Synced copies explicitly exclude `.crew/flashmob`, `.github/workflows`, and `scripts/build-assets.py`.
- **Atomic `O_EXCL` / `O_NOFOLLOW` writes:** JSON, TOML, rule, and registry files are read via bounded `O_NOFOLLOW` reads (`readRegularFileBounded` / `readRegularFileBoundedIfExists`) and written via `writeAtomicNoFollow` using unpredictable temporary files created with `O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW` before atomic rename (`0o600` for configs/hooks/registry; `0o644` for copied plugin manifests/rules/agents).
- **Binary detection (`findBinaryOnPath` / `findCursorBinary`):** Checks `PATH` plus standard platform directories (`~/.grok/bin`, `~/.local/bin`, `/opt/homebrew/bin`, `/usr/local/bin` on POSIX; `%USERPROFILE%\.grok\bin`, `AppData\Roaming\npm`, `AppData\Local\Programs` and Cursor's `AppData\Local\Programs\cursor\resources\app\bin` on Windows), enforces POSIX `X_OK` execute permissions, and filters Windows `PATHEXT` to executable extensions (`.exe`, `.cmd`, `.bat`, plus `.com` for Cursor—never `.ps1`). If `PATH=""` is explicitly empty, binary probing returns `null` without scanning extra directories.
- **Per-harness isolation:** Each harness sync runs inside `runIsolatedHarness`; a failure (such as corrupt JSON in one harness) is recorded in the report without aborting sibling harnesses.

## Supported Harnesses (All 9) & Crew Presence Registry

A harness is detected when **either** its executable binary is found on `PATH`/platform dirs **or** its config directory already exists.

| Harness | ID | Detection Rule | Sync Behavior & Destination(s) | Native / Manual Install |
|---|---|---|---|---|
| **Claude Code** | `claude` | `claude` binary **or** `$CLAUDE_CONFIG_DIR` (default `~/.claude`) | Invokes `claude plugin marketplace add/update` & `plugin update/install` if binary exists; copies tree to `plugins/marketplaces/edgelord`, `plugins/cache/edgelord/edgelord/<version>`, and refreshes all other existing cached version dirs; atomically updates `plugins/known_marketplaces.json`, `plugins/installed_plugins.json`, and `settings.json` (`0o600`); mirrors/prunes `$CLAUDE_CONFIG_DIR/skills/` per `--mirror-skills`. | `claude plugin marketplace add openasocket/EdgeLord && claude plugin install edgelord@edgelord` |
| **OpenAI Codex** | `codex` | `codex` binary **or** `$CODEX_HOME` (default `~/.codex`) | Auto-migrates legacy `features.multi_agent` in `config.toml` via `codex app-server` JSON-RPC (`scripts/codex-config.js`, skipped on `--dry-run`); invokes `codex plugin marketplace add` & `plugin add` if binary exists; copies tree to `plugins/cache/edgelord/edgelord/<version>` and refreshes existing cached version dirs under `plugins/cache/edgelord/edgelord/`; updates `config.toml` with `[marketplaces.edgelord]` and `[plugins."edgelord@edgelord"] enabled = true` (loads `.codex-plugin/plugin.json` + 6 skills; no `hooks/claude-hooks.json`); mirrors/prunes `$CODEX_HOME/skills/` per `--mirror-skills`. | `codex plugin marketplace add openasocket/EdgeLord && codex plugin add edgelord@edgelord` |
| **GitHub Copilot CLI** | `copilot` | `copilot` binary **or** `$COPILOT_HOME` (default `~/.copilot`) | Invokes `copilot plugin marketplace add` & `plugin update/install` if binary exists; copies tree to `$COPILOT_HOME/plugins/edgelord` (loads `.github/plugin/plugin.json` + `.github/copilot-instructions.md` / `AGENTS.md`). | `copilot plugin marketplace add openasocket/EdgeLord && copilot plugin install edgelord@edgelord` |
| **Grok CLI** | `grok` | `grok` binary **or** `~/.grok` | Invokes `grok plugin install openasocket/EdgeLord --trust` if binary exists; copies tree to `~/.grok/installed-plugins/edgelord*` (existing `edgelord`/`edgelord-*` folder or `edgelord-local`), updates `installed-plugins/registry.json`, performs a lexical multiline-safe `[plugins].enabled` TOML merge in `~/.grok/config.toml` (preserving sibling arrays/comments and failing closed on malformed TOML), and mirrors/prunes `~/.grok/skills/` per `--mirror-skills`. | `grok plugin install openasocket/EdgeLord --trust` |
| **Antigravity CLI & IDE** | `antigravity` | `agy` binary **or** `~/.gemini/config/plugins` | Invokes `agy plugin install https://github.com/openasocket/EdgeLord` if binary exists; copies tree to `~/.gemini/config/plugins/edgelord` and applies the selected Antigravity mode (see below). Antigravity IDE also reads repo-root `AGENTS.md`. | `agy plugin install https://github.com/openasocket/EdgeLord` |
| **Gemini CLI** | `gemini` | `gemini` binary **or** `~/.gemini/extensions` | Copies directly into `~/.gemini/extensions/edgelord` (`gemini-extension.json` sets `contextFileName: "AGENTS.md"` and loads `skills/`). | `gemini extensions install https://github.com/openasocket/EdgeLord` |
| **Pi / Oh My Pi** | `pi` | `pi` / `omp` binary **or** `~/.pi/agent/extensions` / `~/.omp/agent/extensions` | When `pi` or `omp` is on `PATH`, runs `pi install <repo-root>` / `omp install <repo-root>` (registering `"pi": "./pi-extension/index.js"`). If only an extensions directory exists without a binary, reports detection without copying files. | `pi install <path-to-EdgeLord>` (or `omp install <path-to-EdgeLord>`) |
| **OpenCode / Kilo Code** | `opencode` | `opencode` / `kilo` binary **or** `$XDG_CONFIG_HOME/opencode` (default `~/.config/opencode`) | Atomically copies `.opencode/plugins/edgelord.mjs` into `$XDG_CONFIG_HOME/opencode/plugins/edgelord.mjs` (`0o644`). | Copy `.opencode/plugins/edgelord.mjs` to `~/.config/opencode/plugins/edgelord.mjs` |
| **Cursor** | `cursor` | `cursor` / `cursor-agent` binary **or** `$CURSOR_CONFIG_DIR` (default `~/.cursor`) | `scripts/cursor-sync.js` copies the plugin tree to `plugins/edgelord`, 6 skills to `skills/<skill>/`, 2 agents (`edgelord.md`, `edgelord-redteam.md`) to `agents/`, `rules/edgelord.mdc` to `rules/edgelord.mdc`, and idempotently merges 4 hooks (`sessionStart`, `subagentStart`, `beforeSubmitPrompt`, `preToolUse`) into `hooks.json` (`0o600`, preserving sibling personas and user hooks; fails closed on corrupt JSON). | `node scripts/install-all.js --harness cursor` |
| **Crew Presence Registry (§4.5)** | *(always)* | Always executed (skipped write on `--dry-run`) | Validates `crew-persona.json` against §4.5 schema/anti-hijack checks, strips `installerTargets` for Rust `#[serde(deny_unknown_fields)]` compatibility, atomically writes `$CREW_CONFIG_DIR/registry/personas/edgelord.json` (`0o600`), and appends an `installed` record (`< 4096 B`, LF) via `O_APPEND \| O_NOFOLLOW` to `$CREW_CONFIG_DIR/registry/presence.jsonl` (default `$CREW_CONFIG_DIR`: `~/.config/crew`). | Written automatically by `scripts/install-all.js` |

### Antigravity 1× Skills Mode vs. 4× Custom-Agents Rollback (`scripts/antigravity-mode.js`)

Antigravity CLI `>= 1.5.17` bills custom plugin agents and `define_subagent` at **4×** quota per token while skills, rules, and built-in `research`/`self` subagents remain **1×**.

- **Default `skills` (1×) mode:** Renames synced `~/.gemini/config/plugins/edgelord/agents/` to `agents.disabled/`, removes `"agents"` from synced `plugin.json` and `.cursor-plugin/plugin.json`, and atomically writes a fenced `<!-- crew-antigravity-1x:start -->` ... `<!-- crew-antigravity-1x:end -->` guidance block into `~/.gemini/GEMINI.md` (`0o600`, preserving existing user content).
- **Reversible `agents` (4×) rollback:** Re-run with `--antigravity-mode=agents`, `--antigravity-agents`, or `CREW_ANTIGRAVITY_MODE=agents` to rename `agents.disabled/` back to `agents/`, restore `"agents": "./agents"` in synced `plugin.json` and `.cursor-plugin/plugin.json`, and strip the fenced block cleanly from `~/.gemini/GEMINI.md`.

## Standalone Silent Standby & Activation

When installed standalone, EdgeLord starts in **silent standby**: `SessionStart` emits **0 bytes**, ordinary prompts emit **0 bytes**, and `PreToolUse` / `Stop` hooks apply **0 guard interference** until explicitly activated.

### Slash Commands & Toggles

Aliases `/ruckus` and `/ronnie` (and `@`/`$` prefixes) are accepted alongside `/edgelord`.

- **One-shot (turn-scoped; returns to standby on the next ordinary prompt):**
  - `/edgelord <prompt>` or `/edgelord [lite|full|paranoid] <prompt>`
  - Branch skills: `/edgelord-fuzz`, `/edgelord-chaos`, `/edgelord-redteam`, `/edgelord-gain`, `/edgelord-memory`
- **Session-scoped single persona:**
  - `/edgelord` or `/edgelord on|enable|lite|full|paranoid` (`ultra` normalizes to `paranoid`)
  - `/edgelord off` (or `/edgelord disable`, `stop edgelord`) — returns to standby for the session
  - `/edgelord status` — reports current activation mode and level
- **Session-scoped whole-Crew (lazy relevance-gated across installed peers):**
  - `/crew on` (or `/crew enable|start [lite|full|paranoid]`)
  - `/crew off` (or `/crew disable|stop`, `stop crew`)
  - `/crew status` (or bare `/crew`)
- **Additional EdgeLord subcommands:**
  - `/edgelord persona [ronica|ron]` · `/edgelord target [boundary]` · `/edgelord corpus [category]` · `/edgelord verify` · `/edgelord share [on|off]` · `/edgelord crew` · `/edgelord memory [cmd]`
- **Environment opt-in (immediate activation without slash commands):**
  - `CREW_ACTIVE_PERSONA=edgelord`, `CREW_SOLO_PERSONA=edgelord`, `CREW_ENABLED=1`, `CREW_EAGER_LOAD=1`, `EDGELORD_LEVEL=lite|full|paranoid|ultra`, or `EDGELORD_AUTO_ACTIVATE=1`

All campaigns report proactive **fault / failure-point** results (`[EDGELORD-REPORT id=... vectors=... faults=... round=... status=BULLETPROOF|FAULT]`) executed locally inside isolated worktrees (`CREW_PORT_BASE`, `CREW_DB_PATH`, `CREW_TMP_DIR`) and ephemeral temp directories.

## Environment Variable Reference

| Variable | Default | Purpose |
|---|---|---|
| `CLAUDE_CONFIG_DIR` | `~/.claude` | Claude Code configuration root for installer sync and ensemble detection. |
| `CODEX_HOME` | `~/.codex` | OpenAI Codex configuration root for plugin cache, `config.toml`, and legacy config migration. |
| `COPILOT_HOME` | `~/.copilot` | GitHub Copilot CLI configuration root for `plugins/edgelord`. |
| `CURSOR_CONFIG_DIR` | `~/.cursor` | Cursor configuration root for `plugins/`, `skills/`, `agents/`, `rules/`, and `hooks.json`. |
| `XDG_CONFIG_HOME` | `~/.config` | Base config directory for `$XDG_CONFIG_HOME/edgelord/config.json` and `$XDG_CONFIG_HOME/opencode/plugins/edgelord.mjs`. |
| `CREW_CONFIG_DIR` | `~/.config/crew` | Unified Crew config root for §4.5 `registry/`, `session-state/`, `memory/agents/edgelord/`, and `enclaves/`. |
| `CREW_ANTIGRAVITY_MODE` | `skills` | Antigravity delegation posture (`skills`/`1x` or `agents`/`4x`); overridden by `--antigravity-*` CLI flags. |
| `CREW_SLOPTIMIZE_MODE` | `auto` | SlopTimize (`st`) mode (`auto`, `enabled`, `disabled`); overridden by `--sloptimize` / `--no-sloptimize`. |
| `CREW_SLOPTIMIZE_PROMPT` | *(unset)* | Path to a regular `.md` file (`<= 64 KB`, symlink-refusing) lazy-loaded only when SlopTimize is active. |
| `CREW_GRAPH_NAVIGATION_MODE` | `auto` | CrewGraph (`crew-graph`) graph navigation mode (`auto`, `enabled`, `disabled`); overridden by `--graph-nav` / `--no-graph-nav`. |
| `CREW_GRAPH_NAVIGATION_PROMPT` | *(unset)* | Path to a regular `.md` file (`<= 64 KB`, symlink-refusing) lazy-loaded only when graph navigation is active. |
| `ST_DISABLED` | *(unset)* | Set to `1` to hard-disable SlopTimize (`st`) prefixing (takes precedence at runtime and as installer fallback). |
| `SLOP_SERVER_URL` | *(unset)* | Marks a configured graph/SlopTimize server during runtime tooling environment probing (`hooks/tooling.js`). |
| `CREW_ACTIVE_PERSONA` | *(unset)* | Orchestrator/Studio target persona ID (activates only when set to `edgelord`; keeps non-target personas in standby). |
| `CREW_SOLO_PERSONA` | *(unset)* | Solo-stage persona ID (activates only when set to `edgelord`; suppresses EdgeLord Stop gate on unrelated stages). |
| `CREW_ENABLED` | *(unset)* | Set to `1`/`true`/`yes`/`on` to enable whole-Crew lazy relevance-gated mode immediately. |
| `CREW_EAGER_LOAD` | *(unset)* | Set to `1`/`true`/`yes` for legacy upfront full-context loading on `SessionStart`. |
| `EDGELORD_LEVEL` | `full` *(when active)* | Explicit enforcement level (`lite`, `full`, `paranoid`, `ultra` -> `paranoid`, or `off`). Non-`off` values auto-activate standalone mode. |
| `EDGELORD_PERSONA` | `ronica` | Default alter ego (`ronica` -> `Ruckus Ronica`; `ron` -> `Ruckus Ron`). |
| `EDGELORD_AUTO_ACTIVATE` | *(unset)* | Set to `1`/`true`/`yes`/`on` to auto-activate EdgeLord standalone without a slash command. |
| `EDGELORD_GUARD` | *(enabled)* | Set to `0` to disable `hooks/guard.js` (`PreToolUse` guard). |
| `EDGELORD_SUBAGENTS` | *(enabled)* | Set to `0` to disable `hooks/subagent-start.js` (`SubagentStart` injection). |
| `EDGELORD_STOP_GATE` | *(enabled)* | Set to `0` to disable `hooks/stop.js` (`Stop` Red-Team & DLP gate). |
| `EDGELORD_STATE_DIR` | `<tmpdir>/edgelord-<uid>` | Directory for per-session EdgeLord level files, hydration markers, and `guard-stats.json`. |
| `CREW_SESSION_STATE_DIR` | `$CREW_CONFIG_DIR/session-state` or `<tmpdir>/crew-sessions-<uid>` | Directory for shared per-session Crew activation state (`<hash>.crew.json`). |
| `CREW_HARNESS` | *(auto-detected)* | Explicit active harness override for ensemble peer discovery (`hooks/ensemble.js`). |
| `CREW_GIT_TRAILERS` | *(enabled)* | Set to `0` to omit the single-line `Crew: EdgeLord ...` git commit trailer. |
| `CREW_PORT_BASE` | *(unset)* | Isolated worktree port base recorded by campaign verification reproducers (`hooks/campaign.js`). |
| `CREW_DB_PATH` | *(unset)* | Isolated worktree database path recorded by campaign verification reproducers (`hooks/campaign.js`). |
| `CREW_TMP_DIR` | *(unset)* | Isolated worktree temp directory recorded by campaign verification reproducers (`hooks/campaign.js`). |

## Verify Installation

Run the full zero-dependency test suite (`10` test files, `84` tests):

```bash
npm test
```

Preview multi-harness detection and sync targets without writing files:

```bash
node scripts/install-all.js --dry-run
```
