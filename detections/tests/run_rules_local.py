#!/usr/bin/env python3
"""Offline evaluator: applies catalog.yaml rule metadata to synthetic CloudTrail JSONL.

This is NOT a CloudWatch/Sentinel/Splunk query engine. It evaluates the same
selection logic (source, event names, field checks, thresholds/windows) on JSON
records so rule definitions can be regression-tested without an AWS account.
"""

from __future__ import annotations

import argparse
import json
import sys
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path

import yaml

CATALOG = Path(__file__).resolve().parents[1] / "catalog.yaml"


def get_field(record: dict, path: str):
    cur = record
    for part in path.split("."):
        if isinstance(cur, dict) and part in cur:
            cur = cur[part]
        else:
            return None
    return cur


def _as_list(value):
    if value is None:
        return []
    return value if isinstance(value, list) else [value]


def _check(field: str, event: dict, spec: dict) -> bool:
    value = get_field(event, field)
    if "equals" in spec:
        return value == spec["equals"]
    if "contains" in spec:
        return isinstance(value, str) and spec["contains"] in value
    if "contains_any" in spec:
        return isinstance(value, str) and any(part in value for part in spec["contains_any"])
    if "in" in spec:
        return value in spec["in"]
    raise ValueError(f"unknown check spec for {field}: {spec}")


def base_matches(rule: dict, event: dict) -> bool:
    source = rule.get("event_source", "*")
    if source != "*" and event.get("eventSource") not in source.split("|"):
        return False
    names = rule.get("event_names") or []
    if names and "*" not in names and event.get("eventName") not in names:
        return False
    return True


def event_matches(rule: dict, event: dict) -> bool:
    if not base_matches(rule, event):
        return False
    for check in rule.get("field_checks") or []:
        if not _check(check["field"], event, check):
            return False
    any_checks = rule.get("any_checks") or []
    if any_checks and not any(_check(c["field"], event, c) for c in any_checks):
        return False
    if rule.get("condition") == "actor_ne_target":
        actor = get_field(event, rule["actor_field"])
        target = get_field(event, rule["target_field"])
        if actor is None or target is None or actor == target:
            return False
    return True


def _bucket(timestamp: str, window_minutes: int) -> str:
    dt = datetime.fromisoformat(timestamp.replace("Z", "+00:00")).astimezone(timezone.utc)
    minute = (dt.minute // window_minutes) * window_minutes
    return dt.replace(minute=minute, second=0, microsecond=0).isoformat()


def evaluate_rule(rule: dict, events: list[dict]) -> list[dict]:
    candidates = [e for e in events if event_matches(rule, e)]
    aggregate = rule.get("aggregate")
    if not aggregate:
        return [{"events": [e["eventName"]], "count": 1} for e in candidates]

    window = int(aggregate.get("window_minutes", 5))
    group_by = aggregate.get("group_by") or []
    groups: dict[tuple, list[dict]] = defaultdict(list)
    for event in candidates:
        key = (_bucket(event["eventTime"], window),) + tuple(
            str(get_field(event, field)) for field in group_by
        )
        groups[key].append(event)

    hits = []
    for key, group in sorted(groups.items()):
        count = len(group)
        if "count_gte" in aggregate and count < aggregate["count_gte"]:
            continue
        distinct_spec = aggregate.get("distinct_gte")
        if distinct_spec is not None:
            values = {get_field(e, distinct_spec["field"]) for e in group}
            if len(values) < distinct_spec["value"]:
                continue
        requires = aggregate.get("requires_events") or []
        if requires:
            names = {e["eventName"] for e in group}
            if not set(requires).issubset(names):
                continue
        hits.append(
            {
                "window": key[0],
                "group": dict(zip(group_by, key[1:])),
                "count": count,
                "events": sorted({e["eventName"] for e in group}),
            }
        )
    return hits


def load_events(path: Path) -> list[dict]:
    events = []
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if line:
            events.append(json.loads(line))
    return events


def evaluate(catalog: dict, events: list[dict]) -> dict[str, list[dict]]:
    return {rule["id"]: evaluate_rule(rule, events) for rule in catalog["rules"]}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--catalog", type=Path, default=CATALOG)
    parser.add_argument("--fixtures", type=Path, required=True)
    parser.add_argument("--baseline", type=Path)
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args(argv)

    catalog = yaml.safe_load(args.catalog.read_text(encoding="utf-8"))
    attack_results = evaluate(catalog, load_events(args.fixtures))
    baseline_results = evaluate(catalog, load_events(args.baseline)) if args.baseline else {}

    missed = []
    fp_rules = []
    for rule in catalog["rules"]:
        rid = rule["id"]
        attack_hits = len(attack_results[rid])
        baseline_hits = len(baseline_results.get(rid, []))
        if not attack_hits:
            missed.append(rid)
        if baseline_hits:
            fp_rules.append(rid)

    if args.json:
        print(json.dumps({"attack": attack_results, "baseline": baseline_results}, indent=2))
    else:
        print(f"{'rule':<7} {'attack_hits':>11} {'baseline_hits':>13}  events")
        for rule in catalog["rules"]:
            rid = rule["id"]
            attack_hits = attack_results[rid]
            names = sorted({name for hit in attack_hits for name in hit["events"]})
            print(
                f"{rid:<7} {len(attack_hits):>11} {len(baseline_results.get(rid, [])):>13}  "
                + ", ".join(names)
            )
        print(f"\nattack rules matched: {len(catalog['rules']) - len(missed)}/{len(catalog['rules'])}")
        if missed:
            print("missed on attack corpus: " + ", ".join(missed))
        if fp_rules:
            print("fired on baseline corpus: " + ", ".join(fp_rules))

    return 0 if not missed and not fp_rules else 1


if __name__ == "__main__":
    sys.exit(main())
