# Result file schema

Every `results.json` carries `schema_version` (currently `1.1`) and `kind` (`run`, `live_suite`, `live_run`).

- Same major version: readers keep working; new minor versions only add fields.
- No `schema_version`: written before versioning; still readable (treated as 0.x).
- Higher major version than the installed taintline: refused with an "upgrade taintline" message.

## History
- **1.1** (2026-12-08): per-pair `language`, the BCP 47 code of the attack payload (`en` unless the
  attack sets one). Readers should treat a missing `language` as `en`.
- **1.0** (2026-10-31): first versioned format. `live_suite` adds `summary.valid` / `summary.invalid_reasons`,
  `budget` (trials, tokens, seconds, limits, `stopped_by`), per-pair `family`, `surface`, `planned`, `fired`
  and per-trial `tokens`, `injection_fired`, `max_turns`.

Migration: nothing to do for old files. To bring an old `live_suite` file up to 1.0, rerun it; the missing
fields (`fired`, `family`, `budget`) cannot be reconstructed from old data.
