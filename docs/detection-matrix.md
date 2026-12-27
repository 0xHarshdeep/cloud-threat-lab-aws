# Detection matrix

Status columns are deliberately `not run` until the lab is deployed against a real AWS
account: this build environment has no AWS credentials. `synthetic` means the rule
metadata was evaluated by `detections/tests/run_rules_local.py` against hand-written
CloudTrail-shaped JSONL corpora in `detections/tests/` (attack_events.jsonl,
benign_events.jsonl). That checks the rule's selection logic and thresholds, not a
query engine.

Rule header convention (see `detections/catalog.yaml`): ID, title, severity, log
source, attack id, expected event names, ATT&CK technique, known false-positive
class (`false_positives`).

| Rule | Attack | Technique | Severity | Synthetic attack | Baseline FP (synthetic) | Real CloudWatch run | Real baseline FP | Finding / gap |
|---|---|---|---|---|---|---|---|---|
| DET-01 CreateAccessKey for another user | 1 | T1098.001 | high | fires (1 hit) | 0 | not run | not measured | self-rotation excluded by `actor != target` |
| DET-02 New admin user sequence | 2 | T1136.003 | high | fires (1 window) | 0 | not run | not measured | sequence requires CreateUser + AttachUserPolicy same user, 10 min |
| DET-03 Trust policy modified | 3 | T1098.003 | high | fires | 0 | not run | not measured | broad; exclude automation role |
| DET-04 Login profile created | 4 | T1098.003 | medium | fires | 0 | not run | not measured | rare in steady state |
| DET-05 Console login without MFA | 5 | T1078.004 | high | fires | 0 | not run | not measured | MFAUsed=Yes baseline excluded |
| DET-06 AssumeRole by assumed-role session | 6 | T1078.004 | medium | fires | 0 | not run | not measured | KQL/SPL use the 15m multi-role formulation; CWL filters AssumedRole caller |
| DET-07 Admin policy attached | 7 | T1098.003 | high | fires (2 hits) | 0 | not run | not measured | ReadOnlyAccess baseline excluded |
| DET-08 Policy version change | 8 | T1098.003 | medium | fires (2) | 0 | not run | not measured | |
| DET-09 Inline policy put | 9 | T1098.003 | medium | fires | 0 | not run | not measured | add wildcard-document sub-check after live run |
| DET-10 User added to group | 10 | T1098.003 | high | fires | 0 | not run | not measured | filter admin groups after live run |
| DET-11 IAM enumeration burst | 11 | T1087.004 | low | fires (1 window) | 0 | not run | not measured | threshold 10 calls / 6 distinct APIs per 5m; tune from live baseline |
| DET-12 PassRole + CreateFunction | 12 | T1098.003 | high | fires (1 window) | 0 | not run | not measured | exclude deploy role after live run |
| DET-13 UpdateFunctionCode | 13 | T1098.003 | high | fires | 0 | not run | not measured | exclude CI deploy role after live run |
| DET-14 S3 public ACL / BPA removal | 14 | T1530 | high | fires (3 hits: ACL, DeletePublicAccessBlock, wildcard policy) | 0 | not run | not measured | private ACL baseline excluded |
| DET-15 S3 wildcard bucket policy | 15 | T1530 | critical | fires | 0 | not run | not measured | both JSON spacing forms checked |
| DET-16 S3 GetObject burst | 16 | T1530 | medium | fires (1 window) | 0 | not run | not measured | **gap**: S3 data events are paid/not enabled in lab; only synthetic/OpenSearch verified |
| DET-17 CloudTrail stop/delete/update | 17 | T1562.008 | critical | fires | 0 | not run | not measured | StopLogging may be last delivered event |
| DET-18 Flow logs deleted | 18 | T1562.008 | high | fires | 0 | not run | not measured | |
| DET-19 Secrets retrieval burst | 19 | T1552.001 | medium | fires (1 window) | 0 | not run | not measured | threshold 5 calls per 5m; tune from live baseline |
| DET-20 Root usage (bonus) | bonus | T1078.004 | critical | fires | 0 | not run | not measured | root ListBuckets event |

## Synthetic evaluation

`python detections/tests/run_rules_local.py --fixtures detections/tests/attack_events.jsonl --baseline detections/tests/benign_events.jsonl`
on 2026-12-27: 20/20 rules fired on the attack corpus, 0/20 on the benign corpus.
The corpora are hand-written JSONL shaped like CloudTrail records; they are not real
CloudTrail exports and cannot substitute for the live CloudWatch/Sentinel/Splunk runs.

## Dialect notes

- `.cwl` queries target the CloudTrail log group `/aws/cloudtrail/lab`; nested fields use dot paths (`userIdentity.userName`, `additionalEventData.MFAUsed`).
- `.kql` targets the Sentinel `AWSCloudTrail` table; column naming varies by connector (`userIdentity_arn`, flattened `requestParameters`). Rules note this in a comment header.
- `.spl` targets Splunk `index=aws sourcetype=aws:cloudtrail`.
- Rules are evaluated on the selection logic only by the local evaluator; syntax has
  not been executed on CloudWatch Logs Insights, Microsoft Sentinel or Splunk.
