#!/usr/bin/env bash
# Pacu IAM enumeration -> expected rule DET-11 (IAM enumeration burst).
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
bash "$HERE/run_pacu.sh" \
  "run iam__enum_users_roles_policies_groups" \
  "run iam__enum_permissions"
