# IAM privilege-escalation path analyzer

Reads `aws iam get-account-authorization-details` JSON, builds an identity -> policy ->
action graph, finds paths from non-admin principals to admin-equivalent principals, and
ranks them with remediation steps. Defensive audit tool: it only reads exported JSON.

```bash
python -m iam_path_analyzer.analyze --input tests/fixtures/sandbox-iam-authz.json --format html --out ../../docs/reports/iam-privesc-report.html
python -m iam_path_analyzer.analyze --input tests/fixtures/sandbox-iam-authz.json --format json
```

Run from `iam-path-analyzer/` (or with `PYTHONPATH=iam-path-analyzer`).

## Model

- Nodes: principals (user, role, group), policies (managed and inline), actions, resources.
- Edges: `HAS_POLICY`, `ALLOWS`, `IN_GROUP`, `CAN_ESCALATE_TO`, `CAN_PASS_ROLE`, `TRUSTED_BY`.
- Primitives P1-P20 are data-driven in `rules/primitives.yaml`.
- Rank: `score = 10 * target_weight - hop_penalty + primitive_weight - condition_penalty`.
  `conditioned` is flagged when a policy statement has a `Condition` block; the analyzer
  does not evaluate conditions, SCPs, or permissions-boundary effects beyond listing a
  boundary on the principal.
- Wildcards in `Action` are matched by prefix/FNMATCH against the small set of actions the
  primitives need (documented accepted approximation).

## Limits

No policy-evaluation engine: no SCP evaluation, no boundary evaluation (flagged only),
no resource-policy parsing except role trust documents, no cross-account session policy.
