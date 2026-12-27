SHELL := /bin/bash
PY ?= python3
TF := terraform -chdir=terraform/envs/lab

.PHONY: check fmt validate check-aws deploy attacks detect analyze evidence destroy cost

check: fmt validate
	PYTHONPATH=iam-path-analyzer $(PY) -m pytest iam-path-analyzer/tests -q
	$(PY) -m pytest detections/tests -q
	$(PY) -m pytest ingest/tests -q

fmt:
	terraform fmt -recursive terraform

validate:
	$(TF) init -backend=false -input=false >/dev/null
	$(TF) validate

check-aws:
	bash scripts/safety_check.sh

deploy: check-aws
	bash scripts/deploy.sh

attacks: check-aws
	bash attacks/stratus/run_all.sh

detect:
	$(PY) detections/tests/run_rules_local.py --fixtures detections/tests/attack_events.jsonl --baseline detections/tests/benign_events.jsonl

analyze:
	PYTHONPATH=iam-path-analyzer $(PY) -m iam_path_analyzer.analyze --input iam-path-analyzer/tests/fixtures/sandbox-iam-authz.json --format html --out docs/reports/iam-privesc-report.html
	PYTHONPATH=iam-path-analyzer $(PY) -m iam_path_analyzer.analyze --input iam-path-analyzer/tests/fixtures/sandbox-iam-authz.json --format json --out docs/reports/iam-privesc-report.json

evidence: check-aws
	bash scripts/capture_evidence.sh

destroy: check-aws
	bash scripts/destroy.sh

cost:
	@echo "See docs/cost-log.md"
