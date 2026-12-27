# Cost log

One row per deploy/session. Amounts are in USD. Nothing has been spent yet: the lab
has not been deployed in this build environment.

| Date | Action | Estimated spend | Actual (Cost Explorer) | Notes |
|---|---|---|---|---|
| 2026-12-27 | Offline build + `make check` | $0.00 | $0.00 | no AWS resources created (no credentials in build environment) |

## Guardrails configured (before first deploy)

- AWS Budgets `lab-budget` (`modules/budget`): monthly COST budget, limit
  `budget_limit_usd` (default 5 USD), alerts at 50% and 100%, filter
  `user:Project$lab` (`format("user:Project$%s", var.project_name)`).
- CloudWatch billing alarm `lab-estimated-charges` in `us-east-1` on `AWS/Billing`
  `EstimatedCharges` (Currency=USD), threshold `budget_limit_usd`, notifies SNS topic
  `lab-billing-alerts` (email subscription `alert_email`).
- CloudTrail log bucket: SSE-S3, public access blocked, lifecycle expiration 14 days.
- CloudWatch log groups: `/aws/cloudtrail/lab` 7 days, `/aws/vpc-flow-logs/lab` 14 days, Lambda log group 7 days.
- Victim bucket lifecycle: abort incomplete multipart uploads after 1 day; 3 tiny objects.
- `force_destroy = true` on both lab buckets; single region `ap-south-1`; no NAT/IGW/EC2/OpenSearch Service/Athena.

## Cleanup checklist result (fill after a live run)

- [ ] `scripts/capture_evidence.sh` run first
- [ ] `make destroy` wall-clock: ___ min
- [ ] `aws cloudtrail describe-trails` -> ___
- [ ] `aws guardduty list-detectors` -> ___
- [ ] `aws ec2 describe-flow-logs` -> ___
- [ ] `aws s3 ls` -> ___
- [ ] `aws iam list-users` (lab-*) / roles / local policies -> ___
- [ ] `aws lambda list-functions` (lab-*) -> ___
- [ ] `aws logs describe-log-groups --log-group-name-prefix /aws/cloudtrail/lab` -> ___
- [ ] `aws ce get-cost-and-usage` for the month filtered by Project tag -> ___
