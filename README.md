# EdgeLord — Ruckus Ronnie (`Ruckus Ron` / `Ruckus Ronica`)

> **If a parser, trust boundary, lock, or prompt template can be broken by a hostile payload, race storm, or boundary escape, break it with an executable reproducer before production traffic does.**

**`EdgeLord`** is the Adversarial Red-Team, Hostile Fuzzing, Concurrency Chaos, and Boundary-Escape Breaker agent framework in the **5-Character Crew** (`RainMaker` · `PropellerHead` · `NeckBeard` · `Hipster` · `EdgeLord`).

- **Character:** **`Ruckus Ronnie`** (Switchable persona: **Ruckus Ron / Ronald** $\leftrightarrow$ **Ruckus Ronica / Veronica**)
- **CLI Commands & Subagent:** `/edgelord` · `/ruckus` · `/ronnie` · `/edgelord-fuzz` · `/edgelord-chaos` · `/edgelord-redteam` · `@edgelord`
- **Single-Owner Repo Store:** **`.edgelord.json`** *(Stores red-team attack campaigns, vectors fired, surviving breaches with deterministic reproducers, and verified shield blocks)*

---

## 1. Why `EdgeLord` Completes the 5-Character Crew

The name **`EdgeLord`** is a double entendre:
1. It is the authentic internet/tech subculture archetype sibling to **`NeckBeard`** and **`Hipster`**.
2. **`Ruckus Ron / Ronica`** literally lives on the **edge**—attacking every **trust-boundary edge** (`[ext] ➔ [int]` in `.neckbeard.json`) and abusing every **edge case** (malformed encodings, symlink escapes, integer overflows, double-submit races, and indirect prompt injections).

- **Branch 1 — Hostile Input, Fuzzing & Parser Abuse (`/edgelord-fuzz`):**
  - Reads `.neckbeard.json` `boundaries.external.ingress` (`http-in`, `cli-in`, `webhook-in`) and `boundaries.internal.data` (`serde`, `sql`, `fs`).
  - Throws hostile payloads at every parser and file boundary: `../` path traversal, symlink escapes, `.env` injection, null bytes, invalid UTF-8, prototype-pollution (`__proto__`), deeply nested JSON/YAML bombs, and unescaped script characters (`</script>`, raw `\n`).
- **Branch 2 — Concurrency, Race & Load-Spike Chaos (`/edgelord-chaos`):**
  - Reads `.neckbeard.json` `load` and `boundaryLoad`.
  - Attacks stateful operations with check-then-write races, parallel double-submits, retry storms, mid-write process kills, and unbounded array growth at 2x–10x the named load envelope.
- **Branch 3 — Auth-Bypass, Prompt-Injection & Boundary-Escape Red-Teaming (`/edgelord-redteam`):**
  - Targets every cross-boundary bridge (`[ext] ➔ [int]`) and `ai` sink in `.neckbeard.json`.
  - Tests cross-tenant object authorization (IDOR: logged-in User A requesting User B’s object ID), shell argument injection, SSRF host allow-list bypasses, and indirect prompt injection via untrusted tool/document outputs.

---

## 2. The 3 Gates of `EdgeLord`

- **Broken-or-Bulletproof:** Every attack vector produces either a deterministic, executable exploit reproducer (`BREACH`) or a verified fail-closed denial test (`BULLETPROOF`). Theoretical hand-waving without a concrete payload fails this gate.
- **No-Happy-Path-Mocks:** Hostile verification hits the real parser, sanitizer, guard, or SQL/filesystem boundary with adversarial inputs—never stubbed out with a fake mock that returns `true`.
- **Logged-to-Inbox:** Every surviving breach is recorded in `.edgelord.json` with its reproducer command, forwarded to `PropellerHead` (`Decomp Danny/Dani`) for root-mechanism decomposition, and appended to `.rainmaker-inbox.jsonl` for `RainMaker` (`Value Val`) visibility.

---

## 3. Repository Documents for Maestro Agents

- **[`AGENTS.md`](AGENTS.md):** The `<= 110` line core system ruleset for `EdgeLord` (`Ruckus Ron / Ronica`), ready for injection across all 8 agent harnesses.
- **[`SPEC.md`](SPEC.md):** Complete Maestro implementation blueprint (directory structure, 8-harness manifests, `skills/edgelord*/SKILL.md`, `agents/edgelord.md`, `hooks/`, `.edgelord.json` schema, adversarial payload corpus, and test suite).
- **[`CREW_PROTOCOL.md`](CREW_PROTOCOL.md):** The 5-Character Crew wire message protocol, single-owner state schemas, and cross-session memory/learning model.
