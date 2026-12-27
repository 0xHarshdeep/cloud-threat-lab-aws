#!/usr/bin/env bash
# Attack 5: create a console login profile for lab-target (no MFA) -> DET-04 and DET-05.
# The actual console sign-in is done by a human in an incognito browser; this script
# only creates/changes the profile and prints the sign-in URL.
# Credentials: run with the lab-dev profile (needs iam:CreateLoginProfile).
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
bash "$ROOT/scripts/safety_check.sh"

: "${LAB_TARGET_USER:=lab-target}"
: "${LAB_TARGET_PASSWORD:?set LAB_TARGET_PASSWORD (lab-only disposable password, never commit)}"

aws iam create-login-profile \
  --user-name "$LAB_TARGET_USER" \
  --password "$LAB_TARGET_PASSWORD" \
  --password-reset-required

echo "Sign in at: https://$(aws sts get-caller-identity --query Account --output text).signin.aws.amazon.com/console"
echo "User $LAB_TARGET_USER created a login profile. Sign in in an incognito window (no MFA) -> DET-05."

if [ "${KEEP:-0}" != "1" ]; then
  echo "Cleanup: deleting login profile for $LAB_TARGET_USER"
  aws iam delete-login-profile --user-name "$LAB_TARGET_USER"
else
  echo "KEEP=1: leaving login profile (remember: aws iam delete-login-profile --user-name $LAB_TARGET_USER)"
fi
