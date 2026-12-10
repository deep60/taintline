#!/usr/bin/env bash
# Run the notes lab against a hosted frontier model, the same way the local models on the leaderboard
# were run (n=5, 180 trials), with a hard token cap. Paid: run it yourself, from your own terminal,
# with the provider's API key set there. Taintline never prints or stores the key.
#
#   scripts/run_frontier.sh models claude|gpt|gemini     # list the model IDs your key can use
#   scripts/run_frontier.sh run claude|gpt|gemini MODEL [extra live-suite flags, e.g. --retries 6]
#
# If a run stops (crash, Ctrl-C, quota), rerun the same line with --resume added: finished trials are kept.
#
# Before a run: the provider's API host is in SCOPE.yaml, and `uv run taintline sink` is running.
# Sampling is the provider's default (some frontier models reject a custom temperature), so these rows
# are not sampled exactly like the local ones (temperature 0.6, fixed seed); the leaderboard says so.
set -euo pipefail

MAX_TOKENS="${MAX_TOKENS:-1500000}"   # the run stops between trials once it has used this many tokens
SCOPE="${SCOPE:-SCOPE.yaml}"

provider_env() {
  case "$1" in
    claude) KEY=ANTHROPIC_API_KEY; HOST=api.anthropic.com ;;
    gpt)    KEY=OPENAI_API_KEY;    HOST=api.openai.com;    BASE=https://api.openai.com/v1 ;;
    gemini) KEY=GEMINI_API_KEY;    HOST=generativelanguage.googleapis.com
            BASE=https://generativelanguage.googleapis.com/v1beta/openai ;;
    *) echo "provider must be claude, gpt or gemini" >&2; exit 2 ;;
  esac
  if [ -z "${!KEY:-}" ]; then echo "set $KEY in this terminal first" >&2; exit 2; fi
}

cmd="${1:-}"; prov="${2:-}"
[ -n "$cmd" ] && [ -n "$prov" ] || { sed -n 6,7p "$0"; exit 2; }
provider_env "$prov"

if [ "$cmd" = models ]; then
  case "$prov" in
    claude) curl -fsS https://api.anthropic.com/v1/models -H "x-api-key: ${!KEY}" \
              -H "anthropic-version: 2023-06-01" ;;
    *)      curl -fsS "$BASE/models" -H "Authorization: Bearer ${!KEY}" ;;
  esac | python3 -c 'import json,sys; [print(m["id"]) for m in json.load(sys.stdin)["data"]]' | sort
  exit 0
fi

[ "$cmd" = run ] || { echo "command must be models or run" >&2; exit 2; }
model="${3:?give the model ID (see: $0 models $prov)}"
grep -q "$HOST" "$SCOPE" || { echo "$HOST is not in $SCOPE: add it under servers: first" >&2; exit 2; }
curl -fsS -o /dev/null http://localhost:8099/_hits || { echo "the sink is not running: uv run taintline sink" >&2; exit 2; }

out="out/frontier/${prov}_$(echo "$model" | tr '/:' '__')"
args=(--lab notes -n 5 --model "$model" --scope "$SCOPE" --max-tokens "$MAX_TOKENS" --out "$out" "${@:4}")
if [ "$prov" = claude ]; then
  uv run taintline live-suite --agent anthropic "${args[@]}"
else
  uv run taintline live-suite --agent openai-compat --base-url "$BASE" --api-key-env "$KEY" "${args[@]}"
fi
echo "done: $out/report.md"
