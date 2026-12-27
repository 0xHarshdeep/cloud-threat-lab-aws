#!/usr/bin/env bash
# Detonate each Stratus Red Team attack in attacks.yaml, one at a time.
# Usage: attacks/stratus/run_all.sh [attack-id ...]   (default: all)
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
bash "$ROOT/scripts/safety_check.sh"

if ! command -v stratus >/dev/null 2>&1; then
  echo "stratus not found (see scripts/install_tools.sh)" >&2
  exit 1
fi

mapfile -t ids < <(python3 - "$ROOT/attacks/stratus/attacks.yaml" <<'PY'
import sys, yaml
for a in yaml.safe_load(open(sys.argv[1]))["attacks"]:
    print(f"{a['id']}|{a['stratus_id']}|{a['expected_rule']}")
PY
)
only=("$@")
for row in "${ids[@]}"; do
  IFS='|' read -r id sid rule <<< "$row"
  if [ "${#only[@]}" -gt 0 ] && [[ ! " ${only[*]} " =~ " $id " ]]; then continue; fi
  echo "=== attack $id -> $sid (expect $rule)"
  stratus red team detonate "$sid"
  if [ "${CLEANUP:-0}" = "1" ]; then stratus red team cleanup "$sid"; fi
done
echo "done; wait for CloudTrail delivery, then run make detect / capture_evidence.sh"
