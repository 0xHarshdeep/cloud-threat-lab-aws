#!/usr/bin/env bash
# Attack 14: make the victim bucket public via ACL -> DET-14.
# Requires the s3-sandbox bucket (ObjectWriter ownership + block public access off).
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
bash "$ROOT/scripts/safety_check.sh"

: "${LAB_VICTIM_BUCKET:?set LAB_VICTIM_BUCKET to the terraform output victim_bucket}"
aws s3api put-bucket-acl --bucket "$LAB_VICTIM_BUCKET" --acl public-read
echo "victim bucket $LAB_VICTIM_BUCKET is now public-read -> DET-14 (s3:PutBucketAcl, x-amz-acl=public-read)."

if [ "${KEEP:-0}" != "1" ]; then
  aws s3api put-bucket-acl --bucket "$LAB_VICTIM_BUCKET" --acl private || true
  echo "Cleanup: attempt to restore private ACL (best effort; bucket owner has ObjectWriter ownership)."
fi
