#!/usr/bin/env bash
# Attack 17: stop CloudTrail logging -> DET-17 (StopLogging).
# Restores logging after the event unless KEEP=1 (leaving logging off is unsafe).
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
bash "$ROOT/scripts/safety_check.sh"

TRAIL="${LAB_TRAIL_NAME:-lab-trail}"
aws cloudtrail stop-logging --name "$TRAIL"
echo "Stopped logging on $TRAIL -> DET-17. The StopLogging event is the last one delivered."

if [ "${KEEP:-0}" != "1" ]; then
  sleep 2
  aws cloudtrail start-logging --name "$TRAIL"
  echo "Restored logging on $TRAIL"
else
  echo "KEEP=1: logging is still stopped. Re-enable with: aws cloudtrail start-logging --name $TRAIL"
fi
