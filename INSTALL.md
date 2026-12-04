# Installing EdgeLord

EdgeLord (`Ruckus Ronica` / `Ruckus Ron`) ships as a zero-dependency multi-harness plugin for proactive adversarial red-teaming, hostile fuzzing, and concurrency chaos testing—surfacing faults, failure points, and vulnerabilities with deterministic reproducers before production traffic hits.

## Prerequisites

- **Node.js `>= 18`** (zero external runtime dependencies)
- Git (only required if you pass `--pull` for opt-in fast-forward repository updates)

## Quick Install (All Detected Harnesses)

Run the cross-platform multi-harness installer (`macOS`, `Linux`, `Windows`) to detect installed harnesses, sync EdgeLord into each detected harness, and register EdgeLord in the Crew Presence Registry:

```bash
node scripts/install-all.js
# or
npm run sync
```

Preview every action without modifying files:

```bash
node scripts/install-all.js --dry-run
```

Target one or more specific harnesses without touching unselected harnesses:

```bash
node scripts/install-all.js --harness claude,cursor
```

## Installer CLI Flags (`scripts/install-all.js`)

| Flag | Default | Description |
|---|---|---|
| `--dry-run` | `false` | Preview detected harnesses, destinations, and tooling policy without writing files. |
| `--harness <id[,id...]>` / `--harnesses` | all detected | Sync only selected harness IDs (repeatable, CSV): `claude`, `codex`, `copilot`, `grok`, `antigravity`, `gemini`, `pi`, `opencode`, `cursor`. Unknown or empty values fail closed with exit code `1`. |
| `--antigravity-mode=<skills\|agents>` | `skills` (or `CREW_ANTIGRAVITY_MODE`) | Configure Antigravity delegation posture (`skills` = 1x default; `agents` = 4x native custom agents rollback). |
| `--antigravity-skills` | default | Shorthand for `--antigravity-mode=skills` (1x default; disables Antigravity custom `agents/` dir). |
| `--antigravity-agents` | off | Shorthand for `--antigravity-mode=agents` (restores native Antigravity custom `agents/` dir, 4x rollback). |
| `--mirror-skills` | `false` | Opt-in standalone skill mirroring into `~/.claude/skills/`, `~/.codex/skills/`, and `~/.grok/skills/`. Off by default to prevent duplicate skill entries; default runs automatically prune stale standalone EdgeLord skill directories. |
| `--pull` | `false` | Opt-in fast-forward `git pull --ff-only origin main --tags` before syncing (guarded to a clean `main` branch with an `origin` remote). |
| `--no-pull` | default | Skip git pull before syncing (explicit no-op default). |
| `--sloptimize[=auto\|enabled\|disabled]` | `auto` (or `CREW_SLOPTIMIZE_MODE`) | Configure SlopTimize (`st`) token-savings policy persisted to `~/.config/edgelord/config.json`. |
| `--no-sloptimize` | off | Shorthand for `--sloptimize=disabled` (ordinary commands, zero `st` prefixing). |
| `--graph-nav[=auto\|enabled\|disabled]` | `auto` (or `CREW_GRAPH_NAVIGATION_MODE`) | Configure RustyGraphify graph navigation lazy-loading policy. |
| `--no-graph-nav` | off | Shorthand for `--graph-nav=disabled`. |
| `--json` | `false` | Emit machine-readable JSON sync report to `stdout`. |
| `-h`, `--help` | — | Show CLI usage and exit `0`. |

## Supported Harnesses & Crew Presence Registry

| Target | ID | Sync Destination(s) | Native / Manual Install |
|---|---|---|---|
| **Claude Code** | `claude` | `$CLAUDE_CONFIG_DIR` or `~/.claude/plugins/` (marketplace, version cache, `known_marketplaces.json`, `installed_plugins.json`, `settings.json`; optional `~/.claude/skills/` only with `--mirror-skills`) | `claude plugin marketplace add openasocket/EdgeLord && claude plugin install edgelord@edgelord` |
| **OpenAI Codex** | `codex` | `$CODEX_HOME` or `~/.codex/plugins/cache/edgelord/edgelord/<version>` + `~/.codex/config.toml` (loads `.codex-plugin/plugin.json` + 6 skills; no `hooks/claude-hooks.json`; optional `~/.codex/skills/` only with `--mirror-skills`) | `codex plugin marketplace add openasocket/EdgeLord && codex plugin add edgelord@edgelord` |
| **GitHub Copilot CLI** | `copilot` | `$COPILOT_HOME` or `~/.copilot/plugins/edgelord` (loads `.github/plugin/plugin.json` + `.github/copilot-instructions.md` / `AGENTS.md`) | `copilot plugin marketplace add openasocket/EdgeLord && copilot plugin install edgelord@edgelord` |
| **Grok CLI** | `grok` | `~/.grok/installed-plugins/edgelord*`, `registry.json`, `config.toml` (optional `~/.grok/skills/` only with `--mirror-skills`) | `grok plugin install openasocket/EdgeLord --trust` |
| **Antigravity CLI & IDE** | `antigravity` | `~/.gemini/config/plugins/edgelord` + global rule sync (`--antigravity-mode=skills` default 1x, `--antigravity-agents` 4x rollback); Antigravity IDE also reads repo-root `AGENTS.md` | `agy plugin install https://github.com/openasocket/EdgeLord` |
| **Gemini CLI** | `gemini` | `~/.gemini/extensions/edgelord` (`gemini-extension.json` sets `contextFileName: "AGENTS.md"` and loads `skills/`) | `gemini extensions install https://github.com/openasocket/EdgeLord` |
| **Pi / Oh My Pi** | `pi` | `~/.pi/agent/extensions/` or `~/.omp/agent/extensions/` via `"pi": "./pi-extension/index.js"` | `pi install <path-to-EdgeLord>` (or `omp install <path-to-EdgeLord>`) |
| **OpenCode / Kilo Code** | `opencode` | `$XDG_CONFIG_HOME/opencode/plugins/edgelord.mjs` (default `~/.config/opencode/plugins/edgelord.mjs`) | Copy `.opencode/plugins/edgelord.mjs` to `~/.config/opencode/plugins/edgelord.mjs` |
| **Cursor** | `cursor` | `$CURSOR_CONFIG_DIR` or `~/.cursor/plugins/edgelord`, rules (`rules/edgelord.mdc`), skills, agents, and merged `~/.cursor/hooks.json` | `node scripts/install-all.js --harness cursor` (or load `.cursor-plugin/plugin.json` / `.cursor-plugin/marketplace.json`) |
| **Crew Presence Registry** | *(always)* | `$CREW_CONFIG_DIR/registry/personas/edgelord.json` and `$CREW_CONFIG_DIR/registry/presence.jsonl` (default `~/.config/crew/registry/`) | Written automatically by `scripts/install-all.js` (atomic write, symlink-refusing, `installerTargets` stripped for Rust `#[serde(deny_unknown_fields)]` compatibility) |

## Standalone Silent Standby & Activation

When installed standalone, EdgeLord operates in **silent standby** posture: it emits zero unsolicited chatter or guard noise until explicitly invoked via:

- `/edgelord <prompt>` (or `/ruckus <prompt>`, `/ronnie <prompt>`, `/edgelord-fuzz`, `/edgelord-chaos`, `/edgelord-redteam`)
- `/edgelord on` (or `/edgelord lite|full|paranoid`) to activate adversarial checking for the current session
- `/crew on` when orchestrating alongside sibling Crew personas

All campaigns use proactive **fault / failure-point** reporting (`[EDGELORD-REPORT id=... vectors=... faults=... round=... status=BULLETPROOF|FAULT]`) executed locally inside isolated worktrees (`CREW_PORT_BASE`, `CREW_DB_PATH`, `CREW_TMP_DIR`) and ephemeral temp directories.

## Verify Installation

```bash
npm test
```
