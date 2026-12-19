"""Minimal stdlib HTTP client for black-box Exposure Stage 1 checks.

BASE_URL env var (default http://127.0.0.1:18080) selects the service under test.
"""
import http.client
import json
import os
import re
import urllib.parse

BASE = os.environ.get("BASE_URL", "http://127.0.0.1:18080")
_u = urllib.parse.urlparse(BASE)
HOST, PORT = _u.hostname, _u.port or 80

FEED, SCAN, OPS = "feedtok", "scantok", "opstok"
T1, T2 = "team1tok", "team2tok"

_key_counter = [0]


def fresh_key(prefix="k"):
    _key_counter[0] += 1
    return f"{prefix}-{os.getpid()}-{_key_counter[0]}"


class Resp:
    def __init__(self, status, body, raw):
        self.status, self.body, self.raw = status, body, raw

    def __repr__(self):
        return f"<{self.status} {self.raw[:300]!r}>"

    @property
    def code(self):
        try:
            return self.body["error"]["code"]
        except Exception:
            return None


def call(method, path, body=None, token=None, key=None, raw_body=None, headers=None, timeout=12):
    h = dict(headers or {})
    if token is not None:
        h["Authorization"] = "Bearer " + token
    if key is not None:
        h["Idempotency-Key"] = key
    data = None
    if raw_body is not None:
        data = raw_body if isinstance(raw_body, bytes) else raw_body.encode()
        h.setdefault("Content-Type", "application/json")
    elif body is not None:
        data = json.dumps(body).encode()
        h.setdefault("Content-Type", "application/json")
    c = http.client.HTTPConnection(HOST, PORT, timeout=timeout)
    try:
        c.request(method, path, body=data, headers=h)
        r = c.getresponse()
        raw = r.read().decode("utf-8", "replace")
    finally:
        c.close()
    try:
        parsed = json.loads(raw) if raw else None
    except Exception:
        parsed = None
    return Resp(r.status, parsed, raw)


def base_reset(**over):
    body = {
        "teams": [{"team_id": "t1", "token": T1}, {"team_id": "t2", "token": T2}],
        "deployments": [
            {"deployment_id": "d1", "team_id": "t1", "criticality": 3, "windows": [0, 3]},
            {"deployment_id": "d2", "team_id": "t1", "criticality": 1, "windows": [1]},
            {"deployment_id": "d3", "team_id": "t2", "criticality": 5, "windows": [0, 1, 2, 3, 4, 5, 6]},
        ],
        "feed_token": FEED, "scanner_token": SCAN, "ops_token": OPS,
    }
    body.update(over)
    return body


def reset(body=None):
    r = call("POST", "/_test/reset", body or base_reset())
    assert r.status == 204, r
    return r


def post(path, body, token, key=None, **kw):
    return call("POST", path, body, token=token, key=key or fresh_key(), **kw)


def release(pkg, ver, day, key=None, token=FEED):
    return post("/releases", {"package": pkg, "version": ver, "day": day}, token, key)


def advisory(aid, pkg, ranges, sev, day, lik=100, key=None):
    return post("/advisories", {"advisory_id": aid, "package": pkg, "ranges": ranges,
                                "severity": sev, "likelihood": lik, "day": day}, FEED, key)


def exploited(aid, day, key=None):
    return post(f"/advisories/{aid}/exploited", {"day": day}, FEED, key)


def scan(dep, day, pkgs, key=None, token=SCAN):
    return post(f"/deployments/{dep}/scans",
                {"day": day, "packages": [{"package": p, "version": v} for p, v in pkgs]}, token, key)


def change(dep, day, key=None, **fields):
    b = {"day": day}
    b.update(fields)
    return post(f"/deployments/{dep}/changes", b, OPS, key)


def plan(day, slots, key=None):
    return post("/plans", {"day": day, "slots": slots}, OPS, key)


def exposures(token=OPS, qs=""):
    return call("GET", "/exposures" + qs, token=token)


def summary():
    return call("GET", "/summary", token=OPS)


def deployment(dep, token=OPS):
    return call("GET", f"/deployments/{dep}", token=token)


def vkey(v):
    return tuple(int(x) for x in v.split("."))


def in_ranges(v, ranges):
    for r in ranges:
        lo, hi = r["introduced"], r["fixed"]
        if (lo is None or vkey(v) >= vkey(lo)) and (hi is None or vkey(v) < vkey(hi)):
            return True
    return False
