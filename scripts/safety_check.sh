#!/usr/bin/env bash
# Refuse to run any mutating command unless the credentials belong to LAB_ACCOUNT_ID.
set -euo pipefail

: "${LAB_ACCOUNT_ID:?LAB_ACCOUNT_ID must be set to the dedicated lab account ID}"
: "${AWS_PROFILE:?AWS_PROFILE must be set (use the lab profile, never default)}"

if ! command -v aws >/dev/null 2>&1; then
  echo "safety_check: aws CLI not found" >&2
  exit 1
fi

account="$(aws sts get-caller-identity --query Account --output text 2>&1 || true)"
if [[ ! "$account" =~ ^[0-9]{12}$ ]]; then
  echo "safety_check: could not resolve an AWS account: $account" >&2
  exit 1
fi
if [[ "$account" != "$LAB_ACCOUNT_ID" ]]; then
  echo "safety_check: resolved account $account != LAB_ACCOUNT_ID $LAB_ACCOUNT_ID; refusing" >&2
  exit 1
fi
echo "safety_check: account $account matches LAB_ACCOUNT_ID"
