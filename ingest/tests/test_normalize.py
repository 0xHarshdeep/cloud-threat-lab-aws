import importlib.util
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location(
    "normalize", ROOT / "terraform" / "modules" / "detection-lambda" / "src" / "normalize.py"
)
normalize_mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(normalize_mod)


def test_normalize_flattens_cloudtrail_identity_and_parameters():
    record = {
        "eventID": "1",
        "eventTime": "2026-12-27T10:00:00Z",
        "eventSource": "iam.amazonaws.com",
        "eventName": "CreateAccessKey",
        "awsRegion": "ap-south-1",
        "sourceIPAddress": "198.51.100.10",
        "userIdentity": {"type": "IAMUser", "arn": "arn:aws:iam::111122223333:user/lab-dev", "userName": "lab-dev"},
        "requestParameters": {"userName": "lab-admin"},
    }
    out = normalize_mod.normalize(record)
    assert out["event_name"] == "CreateAccessKey"
    assert out["event_source"] == "iam.amazonaws.com"
    assert out["user_identity_arn"] == "arn:aws:iam::111122223333:user/lab-dev"
    assert out["user_identity_name"] == "lab-dev"
    assert out["request_parameters"] == {"userName": "lab-admin"}
    assert out["source_ip"] == "198.51.100.10"
    assert out["event_time"] == "2026-12-27T10:00:00Z"


def test_normalize_handles_missing_nested_blocks():
    out = normalize_mod.normalize({"eventName": "ConsoleLogin", "recipientAccountId": "111122223333"})
    assert out["account_id"] == "111122223333"
    assert out["request_parameters"] == {}
    assert out["user_identity_arn"] is None


def test_handler_accepts_string_body_events():
    import io
    import json
    from contextlib import redirect_stdout

    buf = io.StringIO()
    with redirect_stdout(buf):
        result = normalize_mod.handler(
            {"Records": [{"body": json.dumps({"eventName": "ListUsers", "eventSource": "iam.amazonaws.com"})}]},
            None,
        )
    assert result == {"status": "ok"}
    printed = json.loads(buf.getvalue().strip())
    assert printed["event_name"] == "ListUsers"


def test_ingest_normalize_file_reads_records_wrapper_and_jsonl(tmp_path):
    import json
    import sys

    sys.path.insert(0, str(ROOT / "ingest"))
    import normalize as ingest_normalize

    cloudtrail = tmp_path / "ct.json"
    cloudtrail.write_text(json.dumps({"Records": [{"eventName": "CreateUser", "eventSource": "iam.amazonaws.com"}]}))
    out = ingest_normalize.normalize_cloudtrail_file(cloudtrail)
    assert len(out) == 1 and out[0]["event_name"] == "CreateUser"

    jsonl = tmp_path / "flat.jsonl"
    jsonl.write_text("\n".join(json.dumps(r) for r in [
        {"eventName": "CreateUser", "eventSource": "iam.amazonaws.com"},
        {"eventName": "AttachUserPolicy", "eventSource": "iam.amazonaws.com"},
    ]) + "\n")
    out = ingest_normalize.normalize_cloudtrail_file(jsonl)
    assert [r["event_name"] for r in out] == ["CreateUser", "AttachUserPolicy"]
