#!/usr/bin/env bash
# Pacu privilege-escalation scan without exploitation (add --exploit manually for attack 9).
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
bash "$HERE/run_pacu.sh" "run iam__privesc_scan"
