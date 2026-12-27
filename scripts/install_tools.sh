#!/usr/bin/env bash
# Versions used for this repo; installs into ~/.local/bin and a local venv.
set -euo pipefail
echo "terraform: $(terraform version 2>/dev/null | head -1 || echo missing)"
echo "aws:       $(aws --version 2>&1 || echo missing)"
echo "stratus:   $(stratus version 2>/dev/null || echo 'missing; install release binary from github.com/DataDog/stratus-red-team/releases')"
echo "pacu:      $(pacu --version 2>/dev/null || echo 'missing; pip install -U pacu in a venv')"
