# Architecture

## Text diagram

```text
                     dedicated lab AWS account (LAB_ACCOUNT_ID)
  +-------------------------------------------------------------------+
  |  CloudTrail trail "lab-trail" (single region, management events)   |
  |     |                                                             |
  |     +--> S3 bucket lab-trail-logs-* (SSE, block public, 14d life) |
  |     |        (durable copy; Athena helper + s3_sync.py)           |
  |     +--> CloudWatch Logs /aws/cloudtrail/lab (7d retention)       |
  |               |                                                   |
  |               +--> Logs Insights rules (detections/cloudwatch_*)  |
  |               +--> CloudWatch dashboard (dashboards/*.json)       |
  |               +--> EventBridge allowlist rule -> lab-normalize   |
  |                      Lambda (python3.12) -> flattened JSON lines  |
  |                                                                    |
  |  EventBridge -> local OpenSearch (Docker) <- ingest/load_opensearch|
  |                                                                    |
  |  IAM sandbox: lab-admin, lab-dev, lab-target, lab-group,           |
  |               lab-role-low -> mid -> admin, lab-lambda-role        |
  |  S3 sandbox: victim bucket (ACLs on, BPA off by design)           |
  |  VPC 10.10.0.0/16, 2 private subnets, empty SG, flow logs -> CW    |
  |  GuardDuty detector (optional, trial-only, default off)            |
  |  Budgets ($5 default, 50%/100% alerts) + billing alarm + SNS       |
  +-------------------------------------------------------------------+
```

## Components

| Component | Terraform | Purpose | Cost guard |
|---|---|---|---|
| CloudTrail trail + S3 + CloudWatch Logs | `modules/logging` | durable + queryable management events | lifecycle 14d, log retention 7d, single region |
| IAM sandbox | `modules/iam-sandbox` | deliberate privesc primitives | free |
| S3 sandbox | `modules/s3-sandbox` | public ACL/policy attack target | lifecycle aborts multipart uploads, tiny objects |
| VPC + flow logs | `modules/network` | flow-log deletion attack target | no NAT/IGW/EC2, 7d retention |
| Normalizer Lambda | `modules/detection-lambda` | flatten CloudTrail records | 128 MB, 5s timeout, allowlisted events only |
| GuardDuty | `modules/guardduty` | optional finding crossover | `enable_guardduty=false` default, trial-only |
| Budgets + billing alarm | `modules/budget` | hard cost guardrails | $5 default, 50%/100% alerts |
| Detection rules | `detections/` | 20 rules x 3 dialects | offline evaluator for tests |
| IAM analyzer | `iam-path-analyzer/` | static privesc path ranking | offline |
| Local OpenSearch | `local/docker-compose.yml` | KQL/DSL dashboard layer | local Docker, localhost only |

## Flow: attack -> detection

1. Attack runs with a lab identity (Stratus/Pacu/manual script, gated by `scripts/safety_check.sh`).
2. CloudTrail records the management event and delivers it to S3 and the `/aws/cloudtrail/lab` log group.
3. `detections/cloudwatch_insights/*.cwl` queries run in Logs Insights over the attack window (or `detections/tests/run_rules_local.py` evaluates the same selection logic offline on JSONL).
4. `docs/detection-matrix.md` records the measured result per rule.
