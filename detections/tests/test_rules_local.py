import importlib.util
from pathlib import Path

import yaml

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]

spec = importlib.util.spec_from_file_location("run_rules_local", HERE / "run_rules_local.py")
rules = importlib.util.module_from_spec(spec)
spec.loader.exec_module(rules)


def _load_catalog():
    return yaml.safe_load((ROOT / "detections" / "catalog.yaml").read_text(encoding="utf-8"))


def test_catalog_rules_have_required_fields_and_files_exist():
    catalog = _load_catalog()
    assert len(catalog["rules"]) == 20
    for rule in catalog["rules"]:
        assert rule["id"].startswith("DET-")
        assert rule["title"] and rule["severity"] and rule["technique"]
        assert len(rule["files"]) == 3, rule["id"]
        for rel in rule["files"]:
            path = ROOT / "detections" / rel
            assert path.is_file(), path
            assert path.read_text(encoding="utf-8").strip(), path


def test_all_rules_fire_on_attack_corpus_and_quiet_on_baseline():
    catalog = _load_catalog()
    attack = rules.evaluate(catalog, rules.load_events(HERE / "attack_events.jsonl"))
    baseline = rules.evaluate(catalog, rules.load_events(HERE / "benign_events.jsonl"))
    assert all(attack[rule["id"]] for rule in catalog["rules"])
    assert all(not baseline[rule["id"]] for rule in catalog["rules"])


def test_det01_excludes_self_key_rotation():
    catalog = _load_catalog()
    det01 = next(r for r in catalog["rules"] if r["id"] == "DET-01")
    self_rotation = {
        "eventSource": "iam.amazonaws.com",
        "eventName": "CreateAccessKey",
        "userIdentity": {"userName": "lab-dev"},
        "requestParameters": {"userName": "lab-dev"},
    }
    other_user = {
        "eventSource": "iam.amazonaws.com",
        "eventName": "CreateAccessKey",
        "userIdentity": {"userName": "lab-dev"},
        "requestParameters": {"userName": "lab-admin"},
    }
    assert not rules.event_matches(det01, self_rotation)
    assert rules.event_matches(det01, other_user)


def test_aggregate_rule_requires_threshold_and_window():
    catalog = _load_catalog()
    det11 = next(r for r in catalog["rules"] if r["id"] == "DET-11")
    names = [
        "ListUsers", "ListRoles", "ListGroups", "ListPolicies", "ListAccessKeys",
        "GetUser", "GetRole", "GetAccountAuthorizationDetails", "GenerateCredentialReport",
    ]
    # 10 calls / 9 distinct APIs inside one 5-minute bucket -> hit.
    burst = [
        {
            "eventSource": "iam.amazonaws.com",
            "eventName": names[i % len(names)],
            "eventTime": f"2026-12-27T10:00:{i:02d}Z",
            "userIdentity": {"arn": "arn:aws:iam::111122223333:user/lab-dev"},
        }
        for i in range(10)
    ]
    assert len(rules.evaluate_rule(det11, burst)) == 1
    # Same 10 calls spread 5 minutes apart: one per bucket -> no hit.
    spread = [
        dict(e, eventTime=f"2026-12-27T{10 + i // 12:02d}:{(i % 12) * 5:02d}:00Z")
        for i, e in enumerate(burst)
    ]
    assert rules.evaluate_rule(det11, spread) == []


def test_catalog_attack_ids_map_to_dispositions():
    catalog = _load_catalog()
    attacks = [r["attack"] for r in catalog["rules"]]
    flat = [a for item in attacks for a in (item if isinstance(item, list) else [item])]
    for n in range(1, 21):
        assert n in flat, f"attack {n} has no rule"


def test_stratus_attack_ids_reference_existing_rules():
    attacks = yaml.safe_load((ROOT / "attacks" / "stratus" / "attacks.yaml").read_text(encoding="utf-8"))["attacks"]
    rule_ids = {r["id"] for r in _load_catalog()["rules"]}
    assert len(attacks) >= 10
    for attack in attacks:
        assert attack["stratus_id"].startswith("aws.")
        assert attack["expected_rule"] in rule_ids, attack
