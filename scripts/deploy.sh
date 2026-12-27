#!/usr/bin/env bash
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
bash "$ROOT/scripts/safety_check.sh"
cd "$ROOT/terraform/envs/lab"
if [ ! -f terraform.tfvars ]; then
  echo "Copy terraform.tfvars.example to terraform.tfvars and fill in your lab values." >&2
  exit 1
fi
terraform init -input=false
terraform plan -input=false -out=lab.tfplan
terraform apply -input=false lab.tfplan
rm -f lab.tfplan
