# Attack 16 - S3 object download burst

Status: **not executed** (build environment has no AWS account/credentials). This
walkthrough records the intended steps from the roadmap and the matching detection
rule; fill in the measured timestamps, event IDs and evidence file paths after the
first live run.

- Expected rule(s): DET-16 (S3 object download burst)
- Expected CloudTrail events: GetObject
- Technique: T1530
- Source: `attacks/manual/07-s3-download.sh`

## Command

```bash
attacks/manual/07-s3-download.sh
```

## Steps after the attack

1. Wait for CloudTrail delivery (CloudWatch Logs can lag minutes; `lookup-events` is faster).
2. `bash scripts/capture_evidence.sh` -> exports in `docs/evidence/exports/`.
3. Run the rule query over the attack window (CloudWatch Logs Insights) or `make detect` offline on exported JSON.
4. Export `aws cloudtrail lookup-events --lookup-attributes AttributeKey=EventName,AttributeValue=<eventName> --max-results 10 > docs/evidence/exports/DET-16-<eventName>.json` (scrub before commit).
5. Record: executed Y/N, event recorded Y/N, rule fired in window Y/N, baseline FP count, GuardDuty finding (if enabled).
