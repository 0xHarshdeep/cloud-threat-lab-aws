#!/usr/bin/env bash
# Run a Pacu command non-interactively twice the first time (session create, then exec).
# Usage: run_pacu.sh "<pacu command>" [<second command> ...]
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
bash "$ROOT/scripts/safety_check.sh"
if ! command -v pacu >/dev/null 2>&1; then
  echo "pacu not found (see scripts/install_tools.sh)" >&2
  exit 1
fi
session="${PACU_SESSION:-lab}"
# Pacu reads commands from stdin; the first run creates the session.
printf '%s\n' "set_keys --profile ${AWS_PROFILE}" "set_region ${AWS_REGION:-ap-south-1}" "$@" "exit" \
  | pacu --session "$session"
