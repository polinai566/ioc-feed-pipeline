# ioc-feed-pipeline

Fetches recent IOCs from the abuse.ch ThreatFox feed, normalizes and deduplicates them,
and gates the run on threshold. Produces a JSON artifact and a meaningful
exit code for CI.

**Status: work in progress.** Repo hygiene and the exit-code contract are in place;
the pipeline itself is under development.

## Pipeline

1. Fetch — ThreatFox `get_iocs` (Auth-Key required, `days=1`)
2. Normalize — fixed schema, ISO 8601 timestamps
3. Deduplicate — by normalized IOC value
4. Gate — fail when new unique IOCs are below threshold
5. Artifact — JSON for analysts and blocklists

## Setup

    cp .env.example .env   # paste your Auth-Key from https://auth.abuse.ch/
    python fetch.py

## Exit codes

| Code | Meaning | CI reaction |
|---|---|---|
| 0 | feed fetched, gate passed | green |
| 1 | feed fetched, gate failed: OCs below threshold | red, do not retry, investigate |
| 2 | data not obtained: network error, HTTP 5xx, invalid key (401), unparsable body or `query_status != ok` | red, retry or fix config |

`2` is also returned by `argparse` on invalid CLI arguments.
Grouping 401 with transient network errors is a deliberate MVP simplification.

## Layout

- `raw_dump/` — raw feed dumps, gitignored
- `.env` — secret, gitignored; `.env.example` — committed template
