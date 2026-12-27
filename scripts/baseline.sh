#!/usr/bin/env bash
# Benign API activity for the false-positive baseline corpus.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
bash "$ROOT/scripts/safety_check.sh"

aws sts get-caller-identity >/dev/null
aws s3 ls >/dev/null
aws ec2 describe-vpcs >/dev/null
aws ec2 describe-security-groups >/dev/null
aws iam list-users >/dev/null
aws iam list-roles >/dev/null
aws iam list-groups >/dev/null
aws iam list-policies --scope Local >/dev/null
aws cloudtrail describe-trails >/dev/null
aws logs describe-log-groups --log-group-name-prefix /aws/cloudtrail/lab >/dev/null
echo "baseline: benign API calls completed; wait for CloudTrail delivery before querying"
