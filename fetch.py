import argparse
import json
import os
import sys
from datetime import datetime, timezone

import requests

from normalize import dedup, normalize

URL = "https://threatfox-api.abuse.ch/api/v1/"

FIELDS = ("id", "ioc", "ioc_type", "first_seen", "last_seen",
          "threat_type", "malware_printable", "confidence_level", "reference", "tags")

def to_iso(ts: str | None) -> str | None:
    if ts is None:
        return None
    dt = datetime.strptime(ts, "%Y-%m-%d %H:%M:%S UTC")
    return dt.strftime("%Y-%m-%dT%H:%M:%SZ")

def write_artifact(records: list, path: str) -> None:
    iocs = []
    for rec in records:
        item = {k: rec.get(k) for k in FIELDS}
        for field in ("first_seen", "last_seen"):
            try:
                item[field] = to_iso(item[field])
            except (ValueError, TypeError) as e:
                raise ValueError(
                    f"record id={rec.get('id')}: bad {field}={item[field]!r}"
                ) from e
        iocs.append(item)
    artifact = {
        "generated_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "count": len(iocs),
        "iocs": iocs,
    }
    with open(path, "w", encoding="utf-8") as f:
        json.dump(artifact, f, indent=2, ensure_ascii=False)

def fetch(url, auth_key, days=1, timeout=10) -> list:
    headers = {"Auth-Key": auth_key}
    payload = {"query": "get_iocs", "days": days}
    response = requests.post(url, headers=headers, json=payload, timeout=timeout)
    response.raise_for_status()
    body = response.json()
    if not isinstance(body, dict):
        raise ValueError(f"response body must be a dict, got {type(body).__name__}")
    status = body.get("query_status")
    if status != "ok":
        raise RuntimeError(f"api refused: {status}")
    data = body.get("data")
    # API contract: "data" must be a list; falsy non-lists are protocol errors, not empty feeds.
    if not isinstance(data, list):
        raise ValueError(f"response data must be a list, got {type(data).__name__}")
    return data

def parse_args():
    p = argparse.ArgumentParser()
    p.add_argument('--days', type=int, choices=range(1, 8), default=1)
    p.add_argument('--threshold', type=int, default=None)
    p.add_argument('--output', type=str, default="iocs.json")
    args = p.parse_args()
    threshold = args.threshold if args.threshold is not None else args.days * 1000
    if threshold <= 0:
        p.error("argument --threshold: value must be a positive integer")
    args.threshold = threshold
    return args

def main() -> int:

    args = parse_args()
    threshold = args.threshold

    key = os.environ.get("AUTH_KEY")
    if not key:
        print("Error: Missing required environment variable: AUTH_KEY", file=sys.stderr)
        return 2
    try:
        records = fetch(URL, key, days=args.days)
    except requests.exceptions.RequestException as e:
        print(f"fetch failed: {e}", file=sys.stderr)
        return 2
    except (RuntimeError, ValueError) as e:
        print(f"bad response: {e}", file=sys.stderr)
        return 2

    try:
        for item in records:
            ioc = item.get("ioc")
            ioc_type = item.get("ioc_type")
            norm_ioc = normalize(ioc, ioc_type)
            item["ioc"] = norm_ioc
        raw_count = len(records)
        records = dedup(records)
    except (AttributeError, TypeError) as e:
        print(f"normalize/dedup failed: {e}", file=sys.stderr)
        return 2
    unique_count = len(records)

    try:
        write_artifact(records, args.output)
    except (OSError, ValueError, TypeError) as e:
        print(f"artifact failed: {e}", file=sys.stderr)
        return 2
    
    print(f"raw = {raw_count}")
    print(f"unique = {unique_count}")

    if unique_count < threshold:
        print(f"gate: FAIL (unique={unique_count}, threshold={threshold})")
        return 1
    else:
        print(f"gate: PASS (unique={unique_count}, threshold={threshold})")
        return 0

if __name__ == "__main__":
    sys.exit(main())
