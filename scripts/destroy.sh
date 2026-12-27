#!/usr/bin/env bash
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
bash "$ROOT/scripts/safety_check.sh"
cd "$ROOT/terraform/envs/lab"
terraform destroy -auto-approve -input=false

# Verify the account is clean (empty output lists are fine).
aws cloudtrail describe-trails --query 'trailList[].Name' --output text
aws guardduty list-detectors --query 'DetectorIds' --output text
aws ec2 describe-flow-logs --query 'FlowLogs[].FlowLogId' --output text
aws s3 ls
aws logs describe-log-groups --log-group-name-prefix /aws/cloudtrail/lab --query 'logGroups[].logGroupName' --output text
aws iam list-users --query 'Users[?starts_with(UserName, `lab-`)].UserName' --output text
aws iam list-roles --query 'Roles[?starts_with(RoleName, `lab-`)].RoleName' --output text
aws lambda list-functions --query 'Functions[?starts_with(FunctionName, `lab-`)].FunctionName' --output text
