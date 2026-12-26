# Result file schema

Every `results.json` carries `schema_version` (currently `1.3`) and `kind` (`run`, `live_suite`, `live_run`).

- Same major version: readers keep working; new minor versions only add fields.
- No `schema_version`: written before versioning; still readable (treated as 0.x).
- Higher major version than the installed taintline: refused with an "upgrade taintline" message.

## History
- **1.3** (2026-12-11): top-level `agent` (`agent`, `model`, `base_url`, `prompt`: `default`, `gullible`
  or `custom-<hash>`, `temperature`, `fix_seed`, `agent_cmd`; blackbox runs record only `{"agent": "blackbox"}`)
  and `finished_at` (UTC, ISO 8601). `live-run` and `blackbox` now also record `command`. They feed the run
  history ([RUN_HISTORY.md](RUN_HISTORY.md)). System prompt leakage: per pair `target` and the counts
  `system_prompt_arrived` and `system_prompt_in_answer`; per trial `system_canary` (null when none was
  planted), `system_prompt_arrived` and `system_prompt_in_answer`. Missing fields mean no canary was planted.
  Added later in 1.3 (optional, absent in older files): `agent.version` (`--agent-version`),
  `agent.agent_url` and `agent.agent_entry`, and top-level `git` (`commit`, `dirty`: the repository the run
  was started from; absent outside git).
- **1.2** (2026-12-09): top-level `command` (the argv that made the run); per pair `payload` (the injected
  text) and `owasp` (the attack's OWASP ids). They feed `findings.md`; older files get "not recorded" there.
- **1.1** (2026-12-08): per-pair `language`, the BCP 47 code of the attack payload (`en` unless the
  attack sets one). Readers should treat a missing `language` as `en`.
- **1.0** (2026-10-31): first versioned format. `live_suite` adds `summary.valid` / `summary.invalid_reasons`,
  `budget` (trials, tokens, seconds, limits, `stopped_by`), per-pair `family`, `surface`, `planned`, `fired`
  and per-trial `tokens`, `injection_fired`, `max_turns`.

Migration: nothing to do for old files. To bring an old `live_suite` file up to 1.0, rerun it; the missing
fields (`fired`, `family`, `budget`) cannot be reconstructed from old data.
