from pathlib import Path

import yaml

from iam_path_analyzer.graph import action_matches, load_account, statement_allows
from iam_path_analyzer.primitives import escalation_hops, load_primitives, trusted_by
from iam_path_analyzer.rank import find_paths
from iam_path_analyzer.render import build_report, render_html, render_json

FIXTURE = Path(__file__).parent / "fixtures" / "sandbox-iam-authz.json"


def test_action_matching_is_case_insensitive_with_wildcards():
    assert action_matches("iam:CreateAccessKey", "IAM:createaccesskey")
    assert action_matches("iam:*", "iam:CreateAccessKey")
    assert action_matches("*", "sts:AssumeRole")
    assert not action_matches("iam:CreateUser", "iam:CreateAccessKey")


def test_statement_allows_ignores_deny_and_reports_conditions():
    stmt = {"Effect": "Deny", "Action": "*", "Resource": "*"}
    assert statement_allows(stmt, "iam:CreateAccessKey") == (False, False)
    allow = {"Effect": "Allow", "Action": ["iam:CreateAccessKey"], "Resource": "*"}
    assert statement_allows(allow, "iam:CreateAccessKey") == (True, False)
    cond = {"Effect": "Allow", "Action": "sts:AssumeRole", "Resource": "*", "Condition": {"Bool": {"aws:MultiFactorAuthPresent": "false"}}}
    assert statement_allows(cond, "sts:AssumeRole") == (True, True)


def test_load_account_folds_group_admin_into_member():
    account = load_account(FIXTURE)
    admin = account.principals["lab-admin"]
    assert account.is_admin(admin)
    dev = account.principals["lab-dev"]
    assert not account.is_admin(dev)
    assert dev.allows("iam:CreateAccessKey")[0]
    assert not account.principals["lab-target"].allows("iam:PassRole")[0]


def test_primitives_yaml_has_twenty_entries_with_required_fields():
    prims = load_primitives()
    assert len(prims) == 20
    assert {p.id for p in prims} == {f"P{i}" for i in range(1, 21)}
    for p in prims:
        assert p.title and p.permission and p.target and p.result and p.mitigation
        assert p.weight >= 1


def test_escalation_hops_cover_create_access_key_and_assume_chain():
    account = load_account(FIXTURE)
    hops = escalation_hops(account)
    dev = hops["lab-dev"]
    targets = {(h.primitive, h.target) for h in dev}
    assert ("P1", "lab-target") in targets
    assert ("P19", "lab-role-low") in targets
    assert ("P14", "lab-lambda-role") in targets
    # lab-target only has read permissions: no escalation hops.
    assert hops["lab-target"] == []


def test_trust_policy_matching_handles_service_and_root_principal():
    account = load_account(FIXTURE)
    dev = account.principals["lab-dev"]
    low = account.principals["lab-role-low"]
    trusted, conditioned = trusted_by(account, dev, low)
    assert trusted and not conditioned
    admin = account.principals["lab-role-admin"]
    assert not trusted_by(account, dev, admin)[0]


def test_find_paths_finds_chain_and_lambda_paths():
    account = load_account(FIXTURE)
    paths = find_paths(account, limit=10)
    assert paths, "expected at least one admin path"
    start_ends = {(p["start"], p["end"]) for p in paths}
    assert ("lab-role-mid", "lab-role-admin") in start_ends
    # lab-dev takes P19 to lab-role-low, then P19 to mid, then P19 to admin.
    dev_chain = next(p for p in paths if p["start"] == "lab-dev" and p["end"] == "lab-role-admin")
    assert [h.primitive for h in dev_chain["hops"]] == ["P19", "P19", "P19"]
    assert [h.target for h in dev_chain["hops"]] == ["lab-role-low", "lab-role-mid", "lab-role-admin"]
    assert ("lab-dev", "lab-lambda-role") in start_ends
    lambda_path = next(p for p in paths if p["start"] == "lab-dev" and p["end"] == "lab-lambda-role")
    assert lambda_path["hops"][-1].primitive in ("P14", "P18")
    # Paths are sorted by score descending.
    scores = [p["score"] for p in paths]
    assert scores == sorted(scores, reverse=True)


def test_report_json_and_html_render_ranked_paths():
    account = load_account(FIXTURE)
    paths = find_paths(account, limit=10)
    report = build_report(account, paths)
    assert report["summary"]["principals"] == 7
    assert report["summary"]["roles"] == 4
    assert report["summary"]["admin_paths"] == len(paths)
    assert report["paths"][0]["rank"] == 1
    assert report["paths"][0]["evidence"]
    assert report["paths"][0]["remediation"]
    text = render_json(report)
    assert '"account_id": "111122223333"' in text
    html = render_html(report)
    assert "<table>" in html and "lab-dev" in html and "Remediation" in html
