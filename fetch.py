import os, sys, requests

from normalize import normalize, dedup

URL = "https://threatfox-api.abuse.ch/api/v1/"

def fetch(url, auth_key, days=1, timeout=10) -> list:
    headers = {"Auth-Key": auth_key}
    payload = {"query": "get_iocs", "days": days}
    response = requests.post(url, headers=headers, json=payload, timeout=timeout)
    response.raise_for_status()
    body = response.json()
    status = body.get("query_status")
    if status != "ok":
        raise RuntimeError(f"api refused: {status}")
    return body.get("data") or []

def main() -> int:
    key = os.environ.get("AUTH_KEY")
    if not key:
        print("Error: Missing required environment variable: AUTH_KEY", file=sys.stderr)
        return 2
    try:
        records = fetch(URL, key)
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
    print(f"raw = {raw_count}")
    print(f"unique = {unique_count}")
    return 0

if __name__ == "__main__":
    sys.exit(main())
