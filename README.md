# Cloud Threat Detection Lab on AWS

A free-tier AWS attack-and-detect lab: Terraform-deployed sandbox, attack scripts
(Stratus Red Team, Pacu, manual CLI), detection rules in CloudWatch Logs Insights /
KQL / SPL, a local OpenSearch query layer, an IAM privilege-escalation path analyzer,
and cost guardrails with a teardown checklist.

> **Status (2026-12-27):** Three parts are built and verified offline. The AWS
> account, Terraform deploy, attack execution and live CloudTrail evidence are
> **not done** because this build environment has no AWS account or credentials
> (see "Not yet measured" below). Nothing in this README is claimed as an AWS run.

## What is deployed

See `terraform/envs/lab` and `terraform/modules/`:

| Module | Resources | Cost note |
|---|---|---|
| `logging` | S3 log bucket (SSE, lifecycle 14d, public access blocked), CloudTrail trail `lab-trail` (management events, single region, global events, log file validation) to S3 + CloudWatch Logs group `/aws/cloudtrail/lab` (7d retention) | management events first copy free; S3/CW storage tiny, verify Free Tier |
| `iam-sandbox` | Users `lab-admin`, `lab-dev`, `lab-target`; group `lab-group` (AdministratorAccess); roles `lab-role-low` -> `lab-role-mid` -> `lab-role-admin`, `lab-lambda-role` (trusted only by lambda.amazonaws.com, AdministratorAccess) | free |
| `s3-sandbox` | Victim bucket (ACLs enabled, public access not blocked by design) with three sample objects | storage only; tiny |
| `network` | VPC 10.10.0.0/16 (DNS support+hostnames), 2 private subnets, empty SG, flow logs to CloudWatch Logs `/aws/vpc-flow-logs/lab` (7d), no NAT/IGW | flow log delivery and storage, verify Free Tier |
| `detection-lambda` | `lab-normalize` Lambda (python3.12, 128 MB) + EventBridge rule filtering CloudTrail event names (allowlist) | Lambda always-free allowance; EventBridge small volume |
| `guardduty` | Detector, only when `enable_guardduty = true` (trial-only) | 30-day trial, then paid |
| `budget` | AWS Budgets $5 default (50%/100% alerts) + us-east-1 billing alarm + SNS email subscription | Budgets first budgets free, verify |

Region default `ap-south-1`; everything is tagged `Project`, `Owner=lab`, `AutoDestroy=true`.

## Quickstart (requires AWS lab account)

```bash
cp terraform/envs/lab/terraform.tfvars.example terraform/envs/lab/terraform.tfvars  # fill in account id, email
export AWS_PROFILE=lab LAB_ACCOUNT_ID=111122223333
make check                                # offline: fmt, validate, pytest (no AWS creds needed)
make deploy                               # safety_check -> terraform plan/apply
make attacks                              # Stratus/Pacu/manual attacks (needs account)
make detect                               # local rule evaluation on attack + baseline events
make analyze                              # IAM analyzer JSON + HTML
make evidence                             # lookup-events -> docs/evidence/exports/
make destroy                              # safety_check -> terraform destroy + clean-account checks
```

`scripts/safety_check.sh` compares `aws sts get-caller-identity` account with
`LAB_ACCOUNT_ID` and is called by every mutating script; there is no bypass flag.

## Offline verification completed (no AWS account needed)

| Check | Command | Result |
|---|---|---|
| Terraform format/validate | `make validate` (`terraform fmt -check`, `init -backend=false`, `validate`) | 7 modules + env valid (Terraform 1.17.3) |
| IAM analyzer tests | `PYTHONPATH=iam-path-analyzer python -m pytest iam-path-analyzer/tests -q` | 8 passed |
| Analyzer on sandbox fixture | `make analyze` | 7 principals, 4 roles, 5 admin paths (see `docs/reports/iam-privesc-report.html`) |
| Normalizer tests | `python -m pytest ingest/tests -q` | 3 passed |
| Detection rule local test | `python -m pytest detections/tests -q` | 6 passed (catalog/file checks, evaluator behaviour, attack-to-rule mapping) |
| Offline rule evaluation | `make detect` | 20/20 rules fire on the synthetic attack corpus, 0/20 on the synthetic benign corpus (see below) |

The analyzer's sandbox fixture (`iam-path-analyzer/tests/fixtures/sandbox-iam-authz.json`)
is a hand-written, scrubbed mirror of the `iam-sandbox` Terraform module (account
`111122223333`), not an export from a live account. Paths found: `lab-role-mid ->
lab-role-admin` (P19), `lab-dev -> lab-lambda-role` (P14 P19? no: P14), `lab-role-low ->
lab-role-admin` (P19 x2), `lab-dev -> lab-role-admin` (P19 x3), `lab-dev -> lab-dev
(self-admin)` (P4/P7/P10/P11/P12 alternatives summarized by highest weight).

## IAM privilege-escalation analyzer

`iam-path-analyzer/` reads `aws iam get-account-authorization-details` JSON and finds
paths to admin. See `iam-path-analyzer/README.md` and `iam-path-analyzer/rules/primitives.yaml`
(P1-P20). It models users/groups/roles, inline and managed policy actions with
wildcard matching, role trust policies, PassRole + service combinations, and ranks
paths: `score = 10 * target_weight - hop_penalty + primitive_weight - condition_penalty`
where target_weight is 3 (admin principal), 2 (self-admin), hop_penalty = hops,
primitive_weight = minimum weight on the path (P1/P2/P3=5 ... P17=1),
condition_penalty = 3 when any hop has a policy Condition. Conditions are flagged,
not evaluated; SCPs and permissions-boundary effects are not evaluated (boundary is
read to enable P20 only). Accepted approximation: wildcard actions are matched with
fnmatch, and all principals are assumed same-account.

## Detection rules

`detections/catalog.yaml` defines 20 rules (DET-01..DET-20), each with `.cwl`
(CloudWatch Logs Insights), `.kql` (Sentinel AWSCloudTrail table) and `.spl`
(Splunk `aws:cloudtrail`) files. The catalog also carries the selection metadata the
offline evaluator uses: `event_source`, `event_names`, `field_checks` / `any_checks`,
`condition: actor_ne_target`, and `aggregate` thresholds/windows/sequences for
DET-02, DET-11, DET-12, DET-16 and DET-19. `detections/tests/run_rules_local.py` checks
each rule's selection logic (event-name/source filter, field checks, thresholds and
windows) against:
- `detections/tests/attack_events.jsonl` - synthetic CloudTrail records built from
  the API calls in roadmap section 9 (one per attack; field names follow AWS
  CloudTrail record structure)
- `detections/tests/benign_events.jsonl` - synthetic baseline reads/lists.

Both corpora are synthetic (56 attack records covering attacks 1-20 + root usage, 21
benign records deliberately including near-misses: self key rotation, MFA login,
AssumedRole vs IAMUser AssumeRole, private ACL, below-threshold reads) and are NOT
real CloudTrail exports; they verify the rule selection logic only. Real attack-window
verification and the baseline false-positive counts are blocked until the lab runs in
an AWS account. `docs/detection-matrix.md` records the per-rule status.

## Not yet measured / blocked on an AWS account (must be filled after `make deploy`)

| Metric | Status |
|---|---|
| Attacks executed with Stratus/Pacu/manual scripts | not executed (no AWS account) |
| Attacks detected by a rule in the attack window | not measured |
| Baseline false-positive counts per rule | not measured on real logs |
| GuardDuty findings observed | not measured (trial not enabled) |
| Time-to-ingest (attack -> CloudWatch Logs) | not measured |
| Terraform plan resource count / deploy time | not measured (plan needs credentials) |
| Destroy time and residual resources | not measured |
| Total lab spend | $0 spent (nothing deployed); limit default $5 |
| Real IAM export analysis | not run; fixture mirror only |
| CI runtime | GitHub Actions workflow added; not run (no remote) |

The remaining prompts for the blocked week-1 checklist and the cleanup checklist
output slots are kept empty in `docs/cost-log.md` and `docs/evidence/README.md`.

## Network / DNS / VPC flow notes

See `docs/troubleshooting-network-dns-vpc.md`.

## Repo map

```text
terraform/      envs/lab + modules (logging, iam-sandbox, s3-sandbox, network, detection-lambda, guardduty, budget)
scripts/        safety_check.sh, deploy.sh, destroy.sh, baseline.sh, capture_evidence.sh, install_tools.sh
attacks/        stratus/attacks.yaml + run_all.sh, pacu/*.sh, manual/*.sh
detections/     catalog.yaml, cloudwatch_insights/*.cwl, kql/*.kql, spl/*.spl, tests/
ingest/         normalize.py, s3_sync.py, load_opensearch.py, generate_athena_ddl.py
iam-path-analyzer/  graph.py, primitives.py, rank.py, render.py, analyze.py, rules/primitives.yaml, tests/
dashboards/     cloudwatch-dashboard.json, opensearch-dashboard.ndjson
docs/           architecture.md, detection-matrix.md, attack-walkthroughs/ (20 files), troubleshooting-network-dns-vpc.md, cost-log.md, evidence/
local/          docker-compose.yml (OpenSearch + Dashboards)
```

## Limitations and out of scope

- No AWS execution was possible in this environment; any live-lab metrics remain blank.
- `local/docker-compose.yml` pins OpenSearch/OpenSearch Dashboards 2.19.0; the stack was
  not started in this environment (no screenshots exported). The compose file and
  `dashboards/` JSON/NDJSON were syntax-validated only.
- Attack scripts (`attacks/`) were syntax-checked (`bash -n`); `stratus` and `pacu` are
  not installed here, so no attack was executed.
- Local OpenSearch/Elastic in Docker is provided but no dashboards screenshot was exported.
- No managed OpenSearch/SIEM, no NAT/EC2, no S3 data events (DET-16 S3 GetObject is
  a documented free-tier gap).
- `dettest`-style offline evaluation of `.cwl`/`.kql`/`.spl` is a filter-level check,
  not a query engine; syntax was reviewed by hand, not executed on CloudWatch/Sentinel/Splunk.

## Data sources and licences

All events are synthetic, hand-written for this repo. No real account IDs, keys, or
personal data. ATT&CK technique IDs cited from https://attack.mitre.org (CC BY 4.0).

## License

MIT.
