#!/usr/bin/env bash
# Attack 12: lab-dev passes lab-lambda-role (AdministratorAccess) to a new Lambda
# function and invokes it -> DET-12 (PassRole + CreateFunction), DET-13 if code updated.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
bash "$ROOT/scripts/safety_check.sh"

ACCOUNT="$(aws sts get-caller-identity --query Account --output text)"
FN="${LAB_FN_NAME:-lab-attacker-fn}"
ROLE_ARN="arn:aws:iam::${ACCOUNT}:role/lab-lambda-role"
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

cat >"$TMP/handler.py" <<'PY'
def handler(event, _context):
    return {"statusCode": 200, "body": "lab-attacker-function"}
PY
( cd "$TMP" && zip -q function.zip handler.py )

aws lambda create-function \
  --function-name "$FN" \
  --runtime python3.12 \
  --role "$ROLE_ARN" \
  --handler handler.handler \
  --zip-file "fileb://$TMP/function.zip"
echo "Created function $FN with role $ROLE_ARN -> DET-12."
aws lambda invoke --function-name "$FN" "$TMP/out.json" >/dev/null
echo "Invoked $FN -> DET-12 (InvokeFunction). Response: $(cat "$TMP/out.json")"

if [ "${KEEP:-0}" != "1" ]; then
  aws lambda delete-function --function-name "$FN"
  echo "Cleanup: deleted function $FN"
fi
