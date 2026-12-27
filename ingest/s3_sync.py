"""Copy CloudTrail log objects from the lab log bucket into data/cloudtrail/.

Wraps `aws s3 sync` and prints the flattened JSONL next to the raw objects.
"""

from __future__ import annotations

import argparse
import json
import subprocess
from pathlib import Path

from normalize import normalize_cloudtrail_file


def sync_bucket(bucket: str, prefix: str, dest: Path, profile: str | None = None) -> None:
    dest.mkdir(parents=True, exist_ok=True)
    cmd = ["aws", "s3", "sync", f"s3://{bucket}/{prefix}", str(dest), "--only-show-errors"]
    if profile:
        cmd[1:1] = ["--profile", profile]
    subprocess.run(cmd, check=True)


def flatten_dir(raw_dir: Path, out_path: Path) -> int:
    count = 0
    out_path.parent.mkdir(parents=True, exist_ok=True)
    with out_path.open("w", encoding="utf-8") as out:
        for path in sorted(raw_dir.rglob("*.json")):
            try:
                records = normalize_cloudtrail_file(path)
            except (ValueError, json.JSONDecodeError):
                # CloudTrail digest/manifest files are not event files.
                continue
            for record in records:
                out.write(json.dumps(record, sort_keys=True) + "\n")
                count += 1
    return count


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bucket", required=True, help="CloudTrail log bucket name (terraform output log_bucket)")
    parser.add_argument("--prefix", default="cloudtrail/")
    parser.add_argument("--dest", type=Path, default=Path("data/cloudtrail"))
    parser.add_argument("--out", type=Path, default=Path("data/cloudtrail.ndjson"))
    parser.add_argument("--profile", default=None)
    args = parser.parse_args()

    sync_bucket(args.bucket, args.prefix, args.dest, args.profile)
    count = flatten_dir(args.dest, args.out)
    print(f"flattened {count} records -> {args.out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
