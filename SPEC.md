# EdgeLord — Maestro Engineering Specification (`SPEC.md`)

## 1. Goal & Scope

Build **`EdgeLord`** (`openasocket/EdgeLord`), a 100% standalone, zero-dependency, 8-harness AI agent plugin framework starring **`Ruckus Ronnie`** (**Ruckus Ronica / Veronica** $\leftrightarrow$ **Ruckus Ron / Ronald**).

`EdgeLord` shares the 8-harness portability architecture of `NeckBeard` (`Claude Code`, `OpenAI Codex`, `GitHub Copilot CLI`, `Grok CLI`, `Antigravity CLI`, `Gemini CLI`, `Pi / Oh My Pi`, `OpenCode / Kilo Code`) while owning **Adversarial Input Fuzzing, Concurrency & Load-Spike Chaos Testing, and Trust-Boundary / Prompt-Injection Red-Teaming**.

---

## 2. Target Repository Layout

```text
EdgeLord/
├── AGENTS.md                        # <= 110 line core EdgeLord ruleset (matches skills/edgelord/SKILL.md body)
├── README.md                        # Product documentation, badge, 3 branches, 3 gates, install guide
├── SPEC.md                          # This Maestro build specification
├── CREW_PROTOCOL.md                 # 5-Character Crew wire protocol & state/memory specification
├── package.json                     # Zero-dependency Node package ("name": "edgelord", "version": "0.1.0")
├── plugin.json                      # Root plugin manifest
├── gemini-extension.json            # Gemini CLI manifest
├── .claude-plugin/
│   ├── plugin.json                  # Claude Code plugin manifest (skills, agents, hooks)
│   └── marketplace.json             # Claude Code marketplace descriptor
├── .codex-plugin/
│   └── plugin.json                  # OpenAI Codex plugin manifest
├── .github/
│   ├── copilot-instructions.md      # GitHub Copilot instructions
│   └── plugin/plugin.json           # GitHub Copilot CLI plugin manifest
├── .grok-plugin/
│   └── marketplace.json             # Grok CLI plugin manifest
├── .opencode/
│   └── plugins/edgelord.mjs         # OpenCode & Kilo Code adapter
├── pi-extension/
│   └── index.js                     # Pi & Oh My Pi TUI status bar & /edgelord (/ruckus, /ronnie) commands
├── agents/
│   ├── edgelord.md                  # Native subagent definition (@edgelord / Ruckus Ron & Ronica)
│   └── edgelord-redteam.md          # Read-only Red-Team & Chaos Auditor subagent
├── skills/
│   ├── plugin.json
│   ├── edgelord/SKILL.md            # Core Hostile Escalation Ladder & 3 Gates (Broken-or-Bulletproof, No-Happy-Path-Mocks, Logged-to-Inbox)
│   ├── edgelord-fuzz/SKILL.md       # Branch 1: Hostile input, path traversal, symlink, prototype-pollution & serializer fuzzing
│   ├── edgelord-chaos/SKILL.md      # Branch 2: Concurrency races, double-submits, non-idempotent retries & load-envelope spikes
│   ├── edgelord-redteam/SKILL.md    # Branch 3: Cross-tenant IDOR auth bypass, [ext]->[int] bridge escape & indirect prompt injection
│   └── edgelord-gain/SKILL.md       # Local telemetry: vectors fired, faults found vs. resolved, boundary survival rate
├── hooks/
│   ├── claude-hooks.json            # SessionStart, SubagentStart, UserPromptSubmit, PreToolUse
│   ├── lib.js                       # Level, persona (ron|ronica), rules loader, telemetry helpers
│   ├── corpus.js                    # Built-in hostile payload generators (paths, symlinks, UTF-8, proto, SQLi, shell, prompt-injection)
│   ├── campaign.js                  # .edgelord.json reader/writer, target selector from .neckbeard.json bridges, censorship
│   ├── guard.js                     # PreToolUse guard: blocks secrets, uncensored .edgelord.json writes, and happy-path mock cheats
│   ├── prompt.js                    # UserPromptSubmit: /edgelord, /ruckus, /ronnie, target, persona, share, crew
│   ├── session-start.js             # Injects EdgeLord rules + open fault count + priority [ext]->[int] targets + Crew peer summary
│   └── subagent-start.js            # Injects compact hostile-verification requirements into spawned child subagents
├── scripts/
│   └── install-all.js               # 1-command cross-platform installer/updater across all 8 agent harnesses
└── test/
    ├── hooks.test.js                # Unit tests for hostile payload corpus, .edgelord.json censorship, inbox fault logging
    └── portable.test.js             # Parity tests for manifests, AGENTS.md === skills/edgelord/SKILL.md, forbidden terms
```

---

## 3. Core Functional Requirements for Maestro Implementation

### 3.1 Single-Owner Red-Team & Chaos Store (`.edgelord.json`)
- **`hooks/campaign.js` & `hooks/corpus.js`:**
  - Manages `.edgelord.json` (shared in Git by default; `/edgelord share off` moves it to `~/.config/edgelord/projects/<repo>-<hash>.json`).
  - Supports `"persona": "ronica" | "ron"` (default `"ronica"`, toggled via `/edgelord persona ron|ronica` or `/ruckus persona ron`).
  - Reads `.neckbeard.json` `boundaries` to automatically identify high-priority **Cross-Boundary Bridge Targets (`[ext] ➔ [int]`)** (files that appear in both `boundaries.external` and `boundaries.internal`).
  - Provides deterministic hostile payload generators in `hooks/corpus.js` (`PATH_TRAVERSAL_VECTORS`, `PROTO_POLLUTION_VECTORS`, `SCRIPT_BREAKOUT_VECTORS`, `SHELL_METACHAR_VECTORS`, `PROMPT_INJECTION_VECTORS`) for automated boundary testing inside ephemeral `os.tmpdir()` sandboxes.
  - Logs any surviving fault, failure point, or vulnerability (`outcome: "fault"`, also accepting legacy `"breach"`) to `.edgelord.json` (`openFaults`, mirrored to legacy `openBreaches` for sibling Crew peer compatibility) and appends a `"kind": "redteam-fault"` proposal (`isSafeGateFailure: true`) to `.rainmaker-inbox.jsonl`.
  - Enforces strict censorship (`checkEdgelordJson`): strips and blocks any real secrets, external URLs, internal hostnames, IPv4/IPv6 addresses, emails, or absolute local paths.

---

## 4. Verification & Acceptance Criteria

1. `npm test` runs `node --test test/*.test.js` with zero external dependencies and 100% pass rate.
2. `AGENTS.md` and `skills/edgelord/SKILL.md` body after YAML frontmatter are identical (`<= 110` lines).
3. Zero local paths (`/Users/...`, `/home/...`) in any tracked file.
