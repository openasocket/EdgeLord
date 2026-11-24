# EdgeLord Hardening Phase 2: Standalone Bridge Scanner, Executable Chaos Runner, Fault Verifier & Telemetry

<!-- MAESTRO:MODEL tier="high" effort="high" reason="Building the standalone multi-language bridge detector, ephemeral os.tmpdir() chaos/fuzz runner, closed-loop reproducer verifier, and VIBES/telemetry integration requires end-to-end systems work across hooks and adapters." -->

- [x] Add standalone `[ext] ➔ [int]` cross-boundary bridge discovery to `hooks/campaign.js` when `.neckbeard.json` is absent:
  - Implement `scanFallbackBridgeTargets(root)` in `hooks/campaign.js` using zero-dependency regex detectors over tracked source files (`git ls-files` or bounded directory walk, skipping `node_modules`, `.git`, `test`, `dist`) for external ingress (`http-in`, `cli-in`, `webhook-in`), egress (`http-out`), and internal sinks (`auth`, `sql`, `fs`, `serde`, `proc`, `crypto`, `env`, `ai`).
  - Update `selectBridgeTargets(root)` in `hooks/campaign.js` so that when `.neckbeard.json` is missing or has empty boundaries, it falls back to `scanFallbackBridgeTargets(root)` and populates `bridges` (files touching both external and internal sinks), `ingress`, and `internalSinks`.

- [x] Add an executable sandbox fuzz and concurrency chaos runner to `hooks/corpus.js`:
  - Implement `runHostileCampaign(options)` in `hooks/corpus.js` that creates an isolated `os.tmpdir()` sandbox directory, executes a target function against the selected hostile payload categories (including optional broken/escaping symlink fixture creation inside the temp sandbox), catches unexpected successes vs. fail-closed rejections, cleans up the temp directory, and returns `{ vectorsFired, faults, blockedByShield, status, results }` (plus legacy `breaches` alias).
  - Implement `runConcurrencyChaos(taskFn, options)` in `hooks/corpus.js` that fires `concurrency` (default `10`) parallel asynchronous invocations of `taskFn` via `Promise.allSettled`, optionally runs an invariant checker afterwards, and returns deterministic race/corruption diagnostics.

- [x] Implement closed-loop fault re-verification (`verifyCampaigns`) and `/edgelord verify` in `hooks/campaign.js`, `hooks/prompt.js`, and `pi-extension/index.js`:
  - Add `verifyCampaigns(root, env)` in `hooks/campaign.js` that iterates over campaigns with `outcome === 'fault'` (and legacy `'breach'`) in `.edgelord.json`, executes each campaign's local test `reproducer` command via `spawnSync` (strictly rejecting shell metacharacters and allowing only safe test runner commands such as `node --test ...` or `npm test`), flips passing campaigns from `'fault'` to `'blocked'`, updates `openFaults` (mirrored to legacy `openBreaches`) and `blockedByShield`, and marks matching `from: "edgelord"` entries in `.rainmaker-inbox.jsonl` as `"status": "resolved"`.
  - Wire `/edgelord verify` (and `/ruckus verify`, `/ronnie verify`) in `hooks/prompt.js` and `pi-extension/index.js`.

- [x] Integrate Tier-2 `.ai-audit/` VIBES hotspot targeting and Tier-3 `~/.config/edgelord/telemetry/workspaces-meta.json` persistence in `hooks/campaign.js` and `hooks/session-start.js`:
  - Add `readVibesHotspots(root)` in `hooks/campaign.js` to read `.ai-audit/annotations.jsonl` and `.ai-audit/incidents/` when present, extracting high-risk PRISM file paths and active incident IDs to surface in `formatEdgelordContext(root, env)`.
  - Add `syncTelemetryWorkspace(root, env)` in `hooks/campaign.js` (invoked on `writeEdgelordConfig` and `SessionStart`) that writes sanitized workspace campaign totals (`vectorsFired`, `openFaults`, mirrored `openBreaches`, `blockedByShield`, `persona`, `updatedAtIso`) to `${configBase(env)}/edgelord/telemetry/workspaces-meta.json`.

- [x] Add unit and integration tests for Phase 2 capabilities in `test/hooks.test.js` and run `npm test`:
  - Test `selectBridgeTargets(tmp)` in a workspace without `.neckbeard.json` to confirm `scanFallbackBridgeTargets` discovers `[ext] ➔ [int]` bridges from source files.
  - Test `runHostileCampaign()` and `runConcurrencyChaos()` in `hooks/corpus.js` against both a vulnerable parser (`FAULT`) and a fail-closed sanitizer (`BULLETPROOF`).
  - Test `verifyCampaigns()` and `/edgelord verify` transitioning an open fault in `.edgelord.json` to `'blocked'` and updating `.rainmaker-inbox.jsonl` to `'resolved'`.
  - Test `readVibesHotspots()` with a fixture `.ai-audit/annotations.jsonl` and `syncTelemetryWorkspace()` writing to a temp `XDG_CONFIG_HOME`, then run `npm test` and verify 100% pass rate.
