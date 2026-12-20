# Exposure — Stage 2: build and run

Python 3.12, **standard library only** (no runtime dependency to download or justify).
Run all commands from this directory (`stage-2/`).

## Build and start (one command each)

```sh
docker build -t exposure-stage2 .
docker run --rm -e PORT=8080 -p 8080:8080 -v exposure-data:/data exposure-stage2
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
python -B -m unittest discover -s tests -v      # API, versions, plans vs. independent oracles (stage-1 and stage-2 policy),
                                                 # durability, import/export (incl. a real stage-1 export from ../stage-1), dashboard page
python -B tests/loadtest.py                      # section 2 maximum volume, prints the slowest request per kind
```

The tests start the real service as a subprocess in a temporary data dir and kill it hard
to prove restart durability. They need nothing beyond Python 3.12.

## Stage 2 at a glance

* **Ecosystems** `plain`, `wren`, `heron`, `crane` (`app/versions.py`): a package is its
  ecosystem and name; every version is parsed and ordered by its ecosystem; "the same version"
  means neither is older (`heron 1.0` = `1.0.0` = `0!1.0`; `wren` ignores build metadata;
  `crane 1.02` = `1.2` = `1.2-0`). Records keep the version text as the request wrote it.
* **Plans** count slots: upgrades of one non-`plain` package to the same version share a slot,
  each `plain` upgrade has its own. The planner is the stage-2 starting policy (`app/planner.py`):
  no frozen deployment, no yanked release, the oldest version that fits the remaining slots.
* `POST /yanks` (feed), `POST /freezes` (team, ops), `GET /exposures?ecosystem=`.
* `POST /_test/import` also takes a document exported by the stage-1 service (everything in it
  is `plain`; previously completed responses are repeated byte for byte). Stage-2 exports are
  format `exposure-stage2-state` version 2.
* `GET /dashboard` (no token) serves the operations page, `/dashboard.js` and `/dashboard.css`
  (the only files it loads; no other host). The token lives in the input only, rows are
  written with `textContent`, and a response is only shown if it is the latest request.

Browser check of the dashboard (optional; needs `pip install playwright` and a browser):
`python tests/dashboard_smoke.py http://127.0.0.1:8080 <new-screenshot-dir>` against a running
service.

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
* **A9 — stage-2 check order.** `POST /freezes` and `POST /yanks` follow the same order; the
  freeze's `deployment_id` is in the body, so an unknown / another team's deployment is a
  state check (`404`, after `422` and `stale_time`); an id that is not a valid id is `422`.
* **A10 — duplicate scan entries.** A package listed twice is judged by ecosystem and name, so
  `heron libz 1.0` and `heron libz 1.0.0` together are `422`; the same name in two ecosystems is fine.
* **A11 — dashboard.** The select and both buttons are visible from the start; the fleet
  (`summary-*`, `exposures`, rows) is hidden until `dashboard-open` succeeds and is removed again by
  any failed read (401, 403, other status, network). `dashboard-refresh` before a successful open
  does nothing. Choosing an ecosystem re-reads the fleet once opened.
* **A8 — ranges.** Both `introduced` and `fixed` keys are required in every range (each may
  be `null`).

## Limits observed (stage 2 maximum volume, local subprocess, one run)

Measured with `tests/loadtest.py` (300 deployments × 30 packages over four ecosystems, 3,000
releases, 600 advisories, 20 yanks, ~43 freezes, 180 plans of 40 slots): slowest plan ≈ 0.08 s,
`GET /exposures?limit=500` ≈ 0.003 s, export ≈ 0.5 s, import ≈ 1.7 s, every other request
< 0.07 s.
