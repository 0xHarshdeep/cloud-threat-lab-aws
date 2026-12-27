"""JSON and static HTML report renderers."""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path

from jinja2 import Environment, FileSystemLoader, select_autoescape

from .graph import Account


def build_report(account: Account, paths: list[dict]) -> dict:
    summary = {
        "principals": len([p for p in account.principals.values() if p.kind != "group"]),
        "users": len(account.by_kind("user")),
        "roles": len(account.by_kind("role")),
        "groups": len(account.by_kind("group")),
        "admin_paths": len(paths),
        "unconditional_admin_paths": len([p for p in paths if not p["conditioned"]]),
    }
    out_paths = []
    for rank, path in enumerate(paths, 1):
        out_paths.append(
            {
                "rank": rank,
                "score": path["score"],
                "start": path["start_arn"],
                "start_name": path["start"],
                "end": path["end"],
                "hops": [
                    {
                        "primitive": h.primitive,
                        "title": h.title,
                        "permission": h.permission,
                        "target": h.target,
                    }
                    for h in path["hops"]
                ],
                "conditioned": path["conditioned"],
                "evidence": sorted({e for h in path["hops"] for e in h.evidence}),
                "remediation": _dedupe([h.remediation for h in path["hops"]]),
            }
        )
    return {
        "scan_time": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "account_id": account.account_id or "REDACTED",
        "summary": summary,
        "paths": out_paths,
    }


def _dedupe(items: list[str]) -> list[str]:
    seen = set()
    out = []
    for item in items:
        if item and item not in seen:
            seen.add(item)
            out.append(item)
    return out


def render_json(report: dict) -> str:
    return json.dumps(report, indent=2, sort_keys=False) + "\n"


def render_html(report: dict) -> str:
    templates = Path(__file__).resolve().parents[1] / "templates"
    env = Environment(loader=FileSystemLoader(str(templates)), autoescape=select_autoescape(["html"]))
    return env.get_template("report.html.j2").render(report=report)
