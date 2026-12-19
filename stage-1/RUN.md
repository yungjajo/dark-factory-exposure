# Exposure — Stage 1: build and run

Python 3.12, **standard library only** (no runtime dependency to download or justify).
Run all commands from this directory (`stage-1/`).

## Build and start (one command each)

```sh
docker build -t exposure-stage1 .
docker run --rm -e PORT=8080 -p 8080:8080 -v exposure-data:/data exposure-stage1
```

`GET http://localhost:8080/health` answers `200` once the journal has been replayed (`503`
before that; start-up takes well under a second at the stage's maximum data volume). The
service never needs outbound network access at run time.

Without Docker: `PORT=8080 DATA_DIR=./data python -m app`.

## Durability

Every state change (together with its idempotency record and the highest accepted day) is
appended to a checksummed journal in `DATA_DIR` (`/data` in the image, declared a `VOLUME`)
and `fdatasync`ed **before** the HTTP response is written. A torn tail left by `kill -9` or a
power cut is detected by its CRC and discarded on start. `POST /_test/reset` and
`POST /_test/import` write an atomic snapshot (`snapshot.json`) and start a fresh journal; a
long journal is compacted into a snapshot at start-up. To keep state across `docker rm`,
mount a volume (`-v exposure-data:/data`); a plain `docker restart` / `docker kill` +
`docker start` keeps the container's own `/data` anyway.

## Dev tests

```sh
python -B -m unittest discover -s tests -v      # API, plans vs. an independent oracle, durability, import/export, concurrency
python -B tests/loadtest.py                      # section 2 maximum volume, prints the slowest request per kind
```

The tests start the real service as a subprocess in a temporary data dir and kill it hard
to prove restart durability. They need nothing beyond Python 3.12.

## Planner selection

`PLANNER=baseline` (default) is exactly the section 14 starting policy. `PLANNER=improved`
selects the net-benefit selector when it is present; the hard rules 3 and 4 are identical.

## Assumptions (where the specification is ambiguous)

* **A1 — `POST /tokens` body.** `token` and `day` plus exactly one target: `team_id`
  (optionally with `"role":"team"`), `"feed": true`, `"scanner": true`, or `"role":"feed"` /
  `"role":"scanner"`. Anything else is `422`. The answer echoes the target and `day`
  (`{"token":{"team_id":..,"day":..}}`, `{"token":{"feed":true,"day":..}}`, ...), never the
  token. `token_taken` covers any token held now or ever (any caller, including reset
  tokens and tokens rotated away) since the last reset/import.
* **A2 — check order.** token (401) → caller (403) → path ids (404; an id that is not a
  valid id is also 404) → body and `Idempotency-Key` header (422) → repeated key → `stale_time`
  → state (unknown team 404, `token_taken`, `already_*`, `unknown_release`). Only outcomes
  reached from the repeated-key step on are stored for replay (including refusals and
  `stale_time`); `401/403/404 (path)/422` and `idempotency_key_reuse` are not stored.
* **A3 — GET /exposures.** `deployment_id` (404 if unknown or another team's) is checked
  before `limit`/`after` (422). Unknown query parameters are ignored; a repeated known
  parameter is `422`.
* **A4 — idempotency.** Scope is the caller (`feed`, `scanner`, `ops`, or the team), not its
  token. The fingerprint is a SHA-256 over method, path and the canonical (sorted-key) body.
  A key is valid when it is 1–200 printable ASCII characters.
* **A5 — scans.** A scan replaces what the deployment runs; a version may move down as well
  as up. A still-holding exposure keeps its `opened_day` and `fix_by` even when the
  version moves between two in-range versions.
* **A6 — JSON.** Floats (even `3.0`), booleans where integers are expected, duplicate object
  keys, `NaN`/`Infinity` and non-UTF-8 bodies are `422`. Days are unbounded exact integers.
* **A7 — routes.** Unknown route `404 not_found`; wrong method `405 method_not_allowed`.
* **A8 — ranges.** Both `introduced` and `fixed` keys are required in every range (each may
  be `null`).

## Limits observed (stage 1 maximum volume, one container)

Measured with `tests/loadtest.py` (300 deployments × 30 packages, 3,000 releases, 600
advisories, 180 plans of 40 slots): slowest plan ≈ 0.06 s, `GET /exposures?limit=500`
≈ 0.02 s, export ≈ 0.2 s, import ≈ 0.7 s, every other request < 0.04 s.
