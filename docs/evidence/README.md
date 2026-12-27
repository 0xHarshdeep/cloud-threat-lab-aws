# Evidence pack

This directory holds the evidence for the lab. `exports/` is for scrubbed JSON
outputs; `screenshots/` is for UI screenshots. Raw un-scrubbed exports must stay
outside git (`../../.gitignore` ignores `docs/evidence/raw/`).

Status as of 2026-12-27: **nothing captured yet** because the lab has not been
deployed (no AWS account/credentials in the build environment). Each box below is
filled only from a real run.

## Checklist

- [ ] `make deploy` output and `terraform output` (account ID redacted) -> `exports/deploy-output.txt`
- [ ] `aws cloudtrail get-trail-status` JSON showing `IsLogging: true` -> `screenshots/trail-status.png`
- [ ] CloudWatch Logs Insights: one `aws s3 ls` event appears in `/aws/cloudtrail/lab` within ~5 min -> `screenshots/first-event.png`
- [ ] Budgets page screenshot showing the $ limit and current spend -> `screenshots/budgets.png`
- [ ] For each executed attack: command output (Stratus/Pacu/manual) AND the matching CloudTrail event exported via `aws cloudtrail lookup-events --lookup-attributes AttributeKey=EventName,AttributeValue=<name> --max-results 10` -> `exports/DET-xx-<event>.json`
- [ ] For each rule: CloudWatch Logs Insights query result over its attack window -> `screenshots/DET-xx-attack.png` or `exports/DET-xx-result.json`
- [ ] For each rule: CloudWatch Logs Insights query result over the benign baseline window -> `screenshots/DET-xx-baseline.png`
- [ ] GuardDuty findings, if enabled during a window: `aws guardduty get-findings --detector-id <id> --finding-ids <id>` -> `exports/guardduty-<type>.json` plus a note on attacks it did not flag
- [ ] IAM analyzer JSON + HTML report (`make analyze` writes `docs/reports/iam-privesc-report.{html,json}`)
- [ ] Dashboard screenshots (CloudWatch `dashboards/cloudwatch-dashboard.json`; OpenSearch Dashboards `dashboards/opensearch-dashboard.ndjson`)
- [ ] Cost evidence: `exports/cost-and-usage.json` + `docs/cost-log.md` rows
- [ ] Teardown verification output from `scripts/destroy.sh` -> `exports/destroy-verify.txt`

## Scrubbing rules

Before committing any export: replace account IDs, access key IDs (keep last 4 chars),
email addresses and sensitive source IPs with placeholders (e.g. `111122223333`,
`AKIA...EXAMPLE`). The synthetic fixtures in `detections/tests/` and
`iam-path-analyzer/tests/fixtures/` already use the AWS documentation account
`111122223333` and RFC 5737 documentation IPs.
