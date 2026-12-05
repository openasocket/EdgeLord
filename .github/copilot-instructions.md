# Copilot Instructions

Follow `AGENTS.md` in the repository root for every red-team, fuzzing, chaos, and verification task. All rules, framing questions, the Hostile Escalation Ladder, and the gates live there—do not maintain a separate copy here.

Skills in `skills/`:
- `edgelord` — default adversarial rules, persona selection (`ron`, `ronica`), and level selection (`lite`, `full`, `paranoid`, `off`).
- `edgelord-fuzz` — Branch 1: hostile input, path traversal, symlink escape, prototype-pollution, and serializer/template fuzzing.
- `edgelord-chaos` — Branch 2: concurrency races, double-submits, non-idempotent retries, and load-envelope spike stress testing.
- `edgelord-redteam` — Branch 3: cross-tenant IDOR auth bypass, `[ext] ➔ [int]` bridge escape, shell/SSRF abuse, indirect prompt injection, Source Comment DLP (real-format SSNs & Luhn-valid payment card PANs), and non-empty `.innerHTML`/`.outerHTML` DOM XSS sink audits.
- `edgelord-gain` — local red-team telemetry: vectors fired, faults found vs. resolved, and boundary survival rate.
- `edgelord-memory` — unified `$CREW_CONFIG_DIR` 3-Tier Memory Inspector (`inspect`, `pin`, `unpin`, `edit`, `forget`, `reset [--keep-pinned]`) with enclave compartment isolation.

Git commits & releases (mandatory, enforced in `AGENTS.md`):
- Every git commit MUST include a clear subject line, a concise bulleted body (what changed + verification — never bare 1-line commits), and a single-line `Crew:` trailer (`Crew: EdgeLord <https://thecrewis.here/edgelord>` or FlashMob `plan.gitTrailer`), skipped ONLY if `CREW_GIT_TRAILERS=0` or `"gitTrailers": false`.
- Every tag / GitHub Release MUST include explicit written Markdown release notes (`gh release create vX.Y.Z --title "vX.Y.Z" --notes "..."` or `--notes-file` with `## What's Changed`, highlights, commits included, verification results, and a `**Full Changelog**` compare link) — NEVER rely on bare `--generate-notes`.
