# ioc-feed-pipeline

Fetches recent IOCs from the abuse.ch ThreatFox feed, normalizes and deduplicates them,
gates the run on a threshold and produces a JSON artifact with a meaningful exit code for CI.

**Status: MVP implemented.** Fetch, normalize, dedup, gate and artifact are in place
(exit codes 0/1/2). Tests and CI are pending.

## Pipeline

1. Fetch — ThreatFox `get_iocs` (Auth-Key required)
2. Normalize — per-type value normalization (decisions documented in `normalize.py`)
3. Deduplicate — by normalized IOC value, first occurrence wins
4. Gate — unique IOCs >= threshold passes; below fails with code 1
5. Artifact — fixed-schema JSON, ISO 8601 UTC timestamps

## Setup

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
cp .env.example .env            # paste your Auth-Key from https://auth.abuse.ch/
set -a; source .env; set +a     # load .env into the environment, once per shell session
```

The script reads `AUTH_KEY` from the process environment; it does not read `.env` itself.

## Usage

```bash
python3 fetch.py                # days=1, threshold=1000, output=iocs.json
python3 fetch.py --days 3 --threshold 500 --output out.json
```

`--days`: 1..7 (API limit). `--threshold`: positive int; default 1000 × days —
a health floor (~half of the observed ~1950 unique IOCs/day). Growth is sublinear in practice (2205 / 3896 / 5185 unique for days 1/2/3, 2026-12-23), so the ×days scaling is a conservative heuristic; an explicit --threshold overrides it.
Gate verdict goes to stdout; errors go to stderr.

## Exit codes

| Code | Meaning | CI reaction |
|---|---|---|
| 0 | feed fetched, gate passed | green |
| 1 | feed fetched, gate failed: unique IOCs below threshold | red, do not retry, investigate |
| 2 | data not obtained: missing AUTH_KEY (local check), network error, HTTP error (4xx/5xx), unparsable body, malformed records, `query_status != ok`, or artifact write failure | red, retry or fix config |

`2` is also returned by `argparse` on invalid CLI arguments.

HTTP error examples (observed): a request without an `Auth-Key` header (401);
an invalid key (403). The pipeline itself never sends a keyless request —
a missing key fails locally before any network call.

Grouping auth errors (401/403) with transient network errors under code 2
is a deliberate MVP simplification.

## Artifact

Default `iocs.json` (gitignored), written after successful fetch/normalize/dedup
regardless of the gate verdict. Envelope: `generated_at` (ISO 8601 UTC), `count`, `iocs[]`.
Record fields: id, ioc, ioc_type, first_seen, last_seen, threat_type,
malware_printable, confidence_level, reference, tags.
Timestamps are converted from `YYYY-MM-DD HH:MM:SS UTC` to ISO 8601 (`…T…Z`).
Null timestamps are preserved as-is; ISO conversion applies to non-null values.
Observed: 1842/1949 records had null `last_seen` (single-sighting IoCs), 2026-12-23.
Source anomalies are preserved, not fixed: 5/1813 records had `first_seen > last_seen`
(dump 2026-12-22). Artifact write failure (OSError) maps to code 2 — MVP simplification.

## Layout

- `raw_dump/` — raw feed dumps, gitignored
- `iocs.json` — default artifact, gitignored
- `.env` — secret, gitignored; `.env.example` — committed template
