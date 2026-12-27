# Attacks

Every script is gated by `scripts/safety_check.sh` (account == `LAB_ACCOUNT_ID`,
`AWS_PROFILE` set). They target only the Terraform sandbox from
`terraform/envs/lab` and are meant to be run from a dedicated lab account.

| Path | What it runs |
|---|---|
| `stratus/attacks.yaml` | one row per Stratus Red Team attack: id, expected rule, ATT&CK technique |
| `stratus/run_all.sh` | loops over `attacks.yaml`, detonates each, optionally cleans up |
| `pacu/iam_enum.sh` | Pacu enumeration (`iam__enum_users_roles_policies_groups`, `iam__enum_permissions`) |
| `pacu/privesc_scan.sh` | Pacu `iam__privesc_scan` (non-exploiting scan) |
| `manual/*.sh` | attacks Stratus/Pacu do not cover directly: console login without MFA, AssumeRole chain, S3 public ACL, S3 wildcard bucket policy, PassRole + Lambda, CloudTrail stop |

## Manual attacks

Each manual script prints the command it runs and cleans up its own artifacts
(login profiles, Lambda functions, bucket policies) unless `KEEP=1` is set.

Prerequisites (not installed in the build environment, see `scripts/install_tools.sh`):
`stratus` (DataDog/Stratus Red Team release binary) and `pacu` (pip).
The API calls assumed here match the CloudTrail events in `detections/catalog.yaml`.

## Expected result

`docs/detection-matrix.md` is the place where attack -> rule results are recorded.
This repo was built offline (no AWS account/credentials), so every result cell is
`not run` until executed against a live lab account.
