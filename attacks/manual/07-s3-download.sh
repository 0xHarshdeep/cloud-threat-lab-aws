#!/usr/bin/env bash
# Attack 16: download objects from the victim bucket -> DET-16 (GetObject burst).
# NOTE: GetObject is an S3 data event; the lab does NOT enable data events (paid),
# so this rule is a documented free-tier gap on real CloudTrail.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
bash "$ROOT/scripts/safety_check.sh"

: "${LAB_VICTIM_BUCKET:?set LAB_VICTIM_BUCKET to the terraform output victim_bucket}"
REPEAT="${REPEAT:-1}"
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

mapfile -t keys < <(aws s3api list-objects-v2 --bucket "$LAB_VICTIM_BUCKET" --query 'Contents[].Key' --output text | tr '\t' '\n')
[ "${#keys[@]}" -gt 0 ] || { echo "no objects in $LAB_VICTIM_BUCKET" >&2; exit 1; }

count=0
for ((r = 0; r < REPEAT; r++)); do
  for key in "${keys[@]}"; do
    aws s3api get-object --bucket "$LAB_VICTIM_BUCKET" --key "$key" "$TMP/blob" >/dev/null
    count=$((count + 1))
  done
done
echo "Downloaded $count objects from $LAB_VICTIM_BUCKET (DET-16 threshold: >=20 in 5 minutes)."
