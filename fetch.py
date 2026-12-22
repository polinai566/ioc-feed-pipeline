import os, sys, requests

URL = "https://threatfox-api.abuse.ch/api/v1/"

def fetch(url, auth_key, days=1, timeout=10):
    headers = {"Auth-Key": auth_key}
    payload = {"query": "get_iocs", "days": days}
    response = requests.post(url, headers=headers, json=payload, timeout=timeout)
    response.raise_for_status()
    body = response.json()
    status = body.get("query_status")
    if status != "ok":
        raise RuntimeError(f"api refused: {status}")
    return body.get("data") or []

def main():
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
    print(len(records))
    return 0

if __name__ == "__main__":
    sys.exit(main())
