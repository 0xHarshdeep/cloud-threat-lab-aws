# Attack 20 - Retrieve Secrets Manager secret

Status: **not executed** (build environment has no AWS account/credentials). This
walkthrough records the intended steps from the roadmap and the matching detection
rule; fill in the measured timestamps, event IDs and evidence file paths after the
first live run.

- Expected rule(s): DET-19 (Secrets or SSM parameter retrieval burst)
- Expected CloudTrail events: GetSecretValue, ListSecrets, DescribeSecret (secretsmanager.amazonaws.com)
- Technique: T1552.001
- Source: `attacks/stratus/attacks.yaml`

## Command

```bash
stratus red team detonate aws.credential-access.secretsmanager-retrieve-secrets
# cleanup: stratus red team cleanup aws.credential-access.secretsmanager-retrieve-secrets
```

## Steps after the attack

1. Wait for CloudTrail delivery (CloudWatch Logs can lag minutes; `lookup-events` is faster).
2. `bash scripts/capture_evidence.sh` -> exports in `docs/evidence/exports/`.
3. Run the rule query over the attack window (CloudWatch Logs Insights) or `make detect` offline on exported JSON.
4. Export `aws cloudtrail lookup-events --lookup-attributes AttributeKey=EventName,AttributeValue=GetSecretValue --max-results 10 > docs/evidence/exports/DET-19-GetSecretValue.json` (scrub before commit).
5. Record: executed Y/N, event recorded Y/N, rule fired in window Y/N, baseline FP count, GuardDuty finding (if enabled).

## Note

The synthetic attack corpus has 5 secret reads in the window, which hits the DET-19
threshold of >=5 calls per 5 minutes. Tune the threshold after measuring the baseline.
