# ioc-feed-pipeline

Fetches recent IOCs from the abuse.ch ThreatFox feed, normalizes and deduplicates them,
and gates the run on a threshold. Produces a JSON artifact and a meaningful
exit code for CI.

**Status: work in progress.** Fetch, normalize and dedup are implemented
(exit codes 0/2 verified empirically); gate and artifact are pending.
The exit-code table below is the target contract; code 1 is not returned yet.

## Pipeline

1. Fetch — ThreatFox `get_iocs` (Auth-Key required, `days=1`)
2. Normalize — per-type value normalization: strip whitespace; lowercase
   `domain`, `sha256_hash`, `ip:port`; URLs and unknown types: strip only, case preserved
3. Deduplicate — by normalized IOC value, first occurrence wins
4. Gate — fail when unique IOCs are below threshold
5. Artifact — fixed schema, ISO 8601 timestamps, JSON for analysts and blocklists

Normalization decisions (URL case preserved, unknown types strip-only, no refang)
are documented in `normalize.py`.

## Setup

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
cp .env.example .env            # paste your Auth-Key from https://auth.abuse.ch/
set -a; source .env; set +a     # load .env into the environment, once per shell session
python3 fetch.py
```

The script reads `AUTH_KEY` from the process environment; it does not read `.env` itself.

## Exit codes

| Code | Meaning | CI reaction |
|---|---|---|
| 0 | feed fetched, gate passed | green |
| 1 | feed fetched, gate failed: unique IOCs below threshold | red, do not retry, investigate |
| 2 | data not obtained: missing AUTH_KEY (local check), network error, HTTP error (4xx/5xx), unparsable body, malformed records or `query_status != ok` | red, retry or fix config |

HTTP error examples (observed): a request without an `Auth-Key` header (401);
an invalid key (403). The pipeline itself never sends a keyless request —
a missing key fails locally before any network call.

Grouping auth errors (401/403) with transient network errors under code 2
is a deliberate MVP simplification.

## Layout

- `raw_dump/` — raw feed dumps, gitignored
- `.env` — secret, gitignored; `.env.example` — committed template
