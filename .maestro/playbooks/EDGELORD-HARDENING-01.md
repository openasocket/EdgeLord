# EdgeLord Hardening Phase 1: Self-Breach Patches & Atomic Store Guarantees

<!-- MAESTRO:MODEL tier="high" effort="high" reason="Security guard regex hardening, atomic filesystem concurrency, and hostile red-team test construction require high precision to avoid false positives or regressions." -->

- [x] Patch the `Bash` and `NotebookEdit` Single-Owner Store Rule bypasses and expand `No-Happy-Path-Mocks` detection in `hooks/guard.js`:
  - Add a `findCrewStoreTamper(tool, input)` helper in `hooks/guard.js` that blocks `Write`, `Edit`, `MultiEdit`, `NotebookEdit`, and `Bash` tool calls attempting to modify, overwrite, delete, or redirect output (`>`, `>>`, `tee`, `sed -i`, `jq`, `cp`, `mv`, `rm`, `unlink`, `truncate`, `node -e`) into sibling Crew stores (`.rainmaker.json`, `.propellerhead.json`, `.neckbeard.json`, `.hipster.json`), returning a clear Single-Owner Store Rule denial message.
  - Extend `hooks/guard.js` so `Bash` commands that redirect or write directly to `.edgelord.json` or `.rainmaker-inbox.jsonl` are checked against `checkEdgelordJson` / `checkCrewStoreJson` or blocked if they contain uncensored URLs, IPs, secrets, or local paths.
  - Expand `HAPPY_PATH_MOCK_CHEAT` in `hooks/guard.js` across multi-line chains (`[\s\S]{0,120}`) to detect `.mockImplementation(...)`, `.mockReturnValueOnce(...)`, `Object.defineProperty(..., '(?:check|sanitize\w*|authorize\w*|verifyToken)', ...)`, and direct property stub assignments (e.g. `guard.check = () => null`) in test files (`test/`, `tests/`, `*.test.*`, `*.spec.*`).

- [ ] Expand `SENSITIVE_TEXT` censorship in `hooks/campaign.js` and enforce atomic temp-file + rename writes in `hooks/campaign.js` and `hooks/lib.js`:
  - Update `SENSITIVE_TEXT` in `hooks/campaign.js` to detect and censor IPv6 literals (including `[::1]`, `fe80::...`, `::ffff:169.254.169.254`, `2001:db8:...`), non-HTTP connection URIs (`(?:https?|wss?|ssh|ftp|postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis(?:s)?):\/\/\S+`), and Windows UNC paths (`\\\\[A-Za-z0-9_.-]+\\[A-Za-z0-9_.$ -]+`) in addition to existing IPv4, email, internal hostname, secret token, and `/Users/...` or `/home/...` checks.
  - Update `writeEdgelordConfig()` in `hooks/campaign.js` to write to an atomic process/nonce temp file (`${targetFile}.${process.pid}.${Date.now()}.tmp`) and atomically `fs.renameSync` into place for both shared (`.edgelord.json`) and local (`~/.config/edgelord/projects/`) stores.
  - Update `recordGuardBlock()` in `hooks/lib.js` to write `guard-stats.json` via an atomic temp file + `fs.renameSync` so concurrent hook invocations never leave a truncated JSON file.

- [ ] Add hostile regression tests for Phase 1 self-breach patches in `test/hooks.test.js` and run `npm test`:
  - Add test cases in `test/hooks.test.js` verifying that `hooks/guard.js` blocks `Bash` redirects (`echo '{}' > .rainmaker.json`, `sed -i 's/a/b/' .neckbeard.json`) and `NotebookEdit` against sibling Crew stores.
  - Add test cases in `test/hooks.test.js` verifying that `checkEdgelordJson` and `sanitizeEdgelordConfig` block and redact IPv6 addresses (`[::1]`, `fe80::1`), database/service URIs (`postgres://user:pass@db/prod`, `redis://cache:6379`), and UNC paths (`\\\\corp-fs\\secrets\\key.pem`).
  - Add test cases in `test/hooks.test.js` verifying that `findHappyPathMockCheat` catches `.mockImplementation(() => null)` and direct guard method reassignment in test files, and that 10 concurrent `recordCampaign()` calls in `os.tmpdir()` produce valid, uncorrupted JSON in `.edgelord.json`.
  - Run `npm test` and confirm all tests in `test/hooks.test.js` and `test/portable.test.js` pass with zero errors.
