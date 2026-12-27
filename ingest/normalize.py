"""Flatten AWS CloudTrail records for local OpenSearch / JSONL use.

The same flattening lives in terraform/modules/detection-lambda/src/normalize.py
(the Lambda copy is self-contained because it is zipped and deployed).
Keep the two field lists in sync; ingest/tests/test_normalize.py checks this copy.
"""

from __future__ import annotations

import json
from pathlib import Path


def normalize(record: dict) -> dict:
    identity = record.get("userIdentity") or {}
    params = record.get("requestParameters") or {}
    response = record.get("responseElements") or {}
    extra = record.get("additionalEventData") or {}
    return {
        "event_id": record.get("eventID"),
        "event_time": record.get("eventTime"),
        "event_source": record.get("eventSource"),
        "event_name": record.get("eventName"),
        "aws_region": record.get("awsRegion"),
        "source_ip": record.get("sourceIPAddress"),
        "user_agent": record.get("userAgent"),
        "error_code": record.get("errorCode"),
        "user_identity_type": identity.get("type"),
        "user_identity_arn": identity.get("arn"),
        "user_identity_name": identity.get("userName") or identity.get("principalId"),
        "account_id": identity.get("accountId") or record.get("recipientAccountId"),
        "access_key_id": identity.get("accessKeyId"),
        "request_parameters": params,
        "response_elements": response,
        "additional_event_data": extra,
    }


def record_from_jsonl_line(line: str) -> dict:
    """CloudTrail S3 log files are either {Records:[...]} or one record per line."""
    data = json.loads(line)
    if isinstance(data, dict) and "Records" in data:
        raise ValueError("use iter_records_jsonl for CloudTrail {Records:[...]} files")
    return normalize(data)


def iter_records_jsonl(path: Path):
    """Yield records from an already-flattened JSONL file (one record per line)."""
    for line in Path(path).read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if line:
            yield json.loads(line)


def normalize_cloudtrail_file(path: Path) -> list[dict]:
    """Accept a CloudTrail {Records:[...]} file, one record per line, or a JSON list."""
    text = Path(path).read_text(encoding="utf-8").strip()
    if not text:
        return []
    try:
        data = json.loads(text)
    except json.JSONDecodeError:
        # JSONL: one object per line.
        return [normalize(json.loads(line)) for line in text.splitlines() if line.strip()]
    if isinstance(data, dict) and "Records" in data:
        return [normalize(r) for r in data["Records"]]
    if isinstance(data, dict):
        return [normalize(data)]
    if isinstance(data, list):
        return [normalize(r) for r in data]
    raise ValueError(f"unsupported CloudTrail JSON shape in {path}")


def main() -> int:
    import argparse

    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("inputs", nargs="+", type=Path)
    args = parser.parse_args()
    for path in args.inputs:
        for record in normalize_cloudtrail_file(path):
            print(json.dumps(record, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
