#!/usr/bin/env bash
# Pull CloudTrail events and trail status into docs/evidence/exports/ (scrubbed output only).
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
bash "$ROOT/scripts/safety_check.sh"
OUT="$ROOT/docs/evidence/exports"
mkdir -p "$OUT"
aws cloudtrail describe-trails > "$OUT/trails.json"
aws cloudtrail get-trail-status --name "${PROJECT_NAME:-lab}-trail" > "$OUT/trail-status.json" 2>/dev/null || true
for event in CreateAccessKey CreateUser CreateLoginProfile AttachUserPolicy UpdateAssumeRolePolicy \
             ConsoleLogin AssumeRole CreatePolicyVersion SetDefaultPolicyVersion PutUserPolicy \
             AddUserToGroup PassRole CreateFunction InvokeFunction UpdateFunctionCode PutBucketAcl \
             PutBucketPolicy DeletePublicAccessBlock StopLogging DeleteTrail UpdateTrail \
             DeleteFlowLogs GetSecretValue ListSecrets; do
  aws cloudtrail lookup-events \
    --lookup-attributes "AttributeKey=EventName,AttributeValue=$event" \
    --max-results 10 > "$OUT/event-$event.json" 2>&1 || true
  # Empty result is an expected outcome if the attack was not run yet.
done
if ! command -v jq >/dev/null 2>&1; then
  echo "note: jq not installed; outputs are raw JSON (scrub account IDs/keys before commit)"
fi
echo "evidence written to $OUT (scrub before committing; see docs/evidence/README.md)"
