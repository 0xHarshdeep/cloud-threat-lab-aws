"""Bulk-index flattened CloudTrail records into a local OpenSearch (Docker) instance.

Uses stdlib urllib only, so it works without extra dependencies.
Set OPENSEARCH_URL (default http://localhost:9200) and INDEX (default cloudtrail).
"""

from __future__ import annotations

import argparse
import json
import urllib.error
import urllib.request
from pathlib import Path

from normalize import iter_records_jsonl

MAPPING = {
    "mappings": {
        "properties": {
            "event_time": {"type": "date"},
            "event_name": {"type": "keyword"},
            "event_source": {"type": "keyword"},
            "source_ip": {"type": "ip"},
            "user_identity_arn": {"type": "keyword"},
            "user_identity_name": {"type": "keyword"},
            "user_identity_type": {"type": "keyword"},
            "account_id": {"type": "keyword"},
            "request_parameters": {"type": "object", "enabled": False},
            "response_elements": {"type": "object", "enabled": False},
            "additional_event_data": {"type": "object", "enabled": False},
        }
    }
}


def request(method: str, url: str, data: bytes | None = None) -> tuple[int, str]:
    req = urllib.request.Request(url, data=data, method=method)
    if data is not None:
        req.add_header("Content-Type", "application/json")
    try:
        with urllib.request.urlopen(req, timeout=30) as response:
            return response.status, response.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read().decode("utf-8", "replace")


def ensure_index(base: str, index: str) -> None:
    status, _ = request("GET", f"{base}/{index}")
    if status == 200:
        return
    payload = json.dumps(MAPPING).encode()
    status, body = request("PUT", f"{base}/{index}", payload)
    if status not in (200, 201):
        raise RuntimeError(f"create index failed ({status}): {body}")


def bulk_load(base: str, index: str, records: list[dict]) -> int:
    lines = []
    for record in records:
        lines.append(json.dumps({"index": {"_index": index}}))
        lines.append(json.dumps(record))
    payload = ("\n".join(lines) + "\n").encode()
    status, body = request("POST", f"{base}/_bulk?refresh=true", payload)
    if status not in (200, 201):
        raise RuntimeError(f"bulk load failed ({status}): {body}")
    result = json.loads(body)
    if result.get("errors"):
        raise RuntimeError(f"bulk load reported errors: {body[:1000]}")
    return len(records)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--input", type=Path, required=True, help="flattened JSONL from ingest/normalize.py")
    parser.add_argument("--url", default="http://localhost:9200")
    parser.add_argument("--index", default="cloudtrail")
    args = parser.parse_args()

    records = list(iter_records_jsonl(args.input))
    ensure_index(args.url.rstrip("/"), args.index)
    loaded = bulk_load(args.url.rstrip("/"), args.index, records)
    print(f"indexed {loaded} records into {args.index}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
