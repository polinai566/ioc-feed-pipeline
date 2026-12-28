# ioc-feed-pipeline

[![CI](https://github.com/polinai566/ioc-feed-pipeline/actions/workflows/ci.yml/badge.svg)](https://github.com/polinai566/ioc-feed-pipeline/actions/workflows/ci.yml)

Fetches recent IOCs from the abuse.ch ThreatFox feed, normalizes and deduplicates them,
gates the run on a threshold and produces a JSON artifact with a meaningful exit code for CI.

**Status: MVP + tests + CI.** Fetch, normalize, dedup, gate and artifact are in place
(exit codes 0/1/2). 14 offline tests cover the exit-code contract; GitHub Actions runs
ruff and pytest on every push to `main` and on pull requests.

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
a health floor (~half of the observed ~1950 unique IOCs/day). Growth is sublinear in practice
(2205 / 3896 / 5185 unique for days 1/2/3, 2026-12-23), so the ×days scaling is a conservative
heuristic; an explicit --threshold overrides it.
Gate verdict goes to stdout; errors go to stderr.

## Exit codes

| Code | Meaning | CI reaction |
|---|---|---|
| 0 | feed fetched, gate passed | green |
| 1 | feed fetched, gate failed: unique IOCs below threshold | red, do not retry, investigate |
| 2 | data not obtained: missing AUTH_KEY (local check), network error, HTTP error (4xx/5xx), response contract violation (non-dict body, non-list `data`), malformed records, `query_status != ok`, or artifact write failure | red, retry or fix config |

`2` is also returned by `argparse` on invalid CLI arguments.

Response contract: the body must be a JSON object and `data` must be a list. An empty list
is a valid "no indicators today" answer and goes through the gate (code 1). A missing key,
`null` or any non-list value is a contract violation and fails at the fetch boundary with
code 2 — before normalization, so the error message names the stage that actually failed.

HTTP error examples (observed): a request without an `Auth-Key` header (401);
an invalid key (403). The pipeline itself never sends a keyless request —
a missing key fails locally before any network call.

Grouping auth errors (401/403) with transient network errors under code 2
is a deliberate MVP simplification.

## Tests & CI

```bash
python -m pip install -r requirements-dev.txt   # runtime deps + pytest + ruff
python -m pytest                                # 14 tests, offline
ruff check .                                    # lint
```

Tests never touch the network: `requests.post` is replaced by a stub that returns a synthetic
body and records the outgoing request (url, headers, payload, timeout). No real Auth-Key is
needed — fixtures set a dummy key and an isolated output path under `tmp_path`.

Covered exit-code matrix:

| # | Case | Expected |
|---|---|---|
| 1 | healthy feed, unique >= threshold | 0, artifact written, `count` matches |
| 2 | unique < threshold | 1, artifact still written |
| 3 | missing AUTH_KEY | 2, no network call at all |
| 4 | HTTP error (401) | 2, `fetch failed:` |
| 5 | `query_status != ok` | 2, `bad response:` |
| 6 | `data` is not a list | 2, `bad response:` — not a normalize error |
| 7 | record with `ioc: null` | 2, `normalize/dedup failed:`, no artifact |
| 8 | malformed timestamp | 2, `artifact failed:`, no artifact |

Plus contract tests: a valid JSON body that is not an object maps to 2, and five non-list
`data` variants (missing key, null, string, number, empty object) map to 2 at the fetch boundary.

CI (`.github/workflows/ci.yml`): triggers on push to `main` and on pull requests;
`permissions: contents: read`; concurrency group per workflow + ref with `cancel-in-progress`;
runner image pinned to `ubuntu-24.04`, Python 3.12, pip cache keyed on both requirements files.
Steps: install dev dependencies → `ruff check .` → `python -m pytest`. Job timeout: 10 minutes.
Runtime and dev dependencies are pinned in `requirements.txt` / `requirements-dev.txt`.

## Warning vs failure

Not every anomaly is a failure:

- **Gate below threshold (1)** — data was fetched and is valid. The artifact is written before
  the verdict, so an analyst can inspect what arrived and why the feed dipped.
- **Null metadata** — `last_seen` is null for most single-sighting indicators
  (1842/1949 records, 2026-12-23). It is preserved, not "fixed".
- **Null identity** — `ioc` is the value the pipeline deduplicates and analyzes. A null there
  raises during normalization and kills the run (2). This is deliberate fail-fast: a broken
  identity field suggests the feed contract changed. Skipping the record with a warning and
  counting rejects is a reasonable next step, not implemented.
- **No partial artifact** — the output file is opened only after every record is built, so a
  malformed record leaves no truncated JSON and does not destroy the previous artifact.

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

- `fetch.py` — CLI entry point: fetch, gate, artifact
- `normalize.py` — per-type normalization and dedup
- `tests/` — offline tests: `conftest.py` fixtures + exit-code matrix
- `pyproject.toml` — pytest and ruff configuration
- `requirements.txt` / `requirements-dev.txt` — pinned runtime / dev dependencies
- `.github/workflows/ci.yml` — CI workflow
- `raw_dump/` — raw feed dumps, gitignored
- `iocs.json` — default artifact, gitignored
- `.env` — secret, gitignored; `.env.example` — committed template

## License

MIT — see `LICENSE`.
