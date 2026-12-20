"""Black-box HTTP helpers for the Exposure Stage 3 verifier checks (stdlib only)."""
import json
import os
import urllib.request
import urllib.error
import uuid

BASE = os.environ.get("EXPOSURE_BASE", "http://127.0.0.1:8080").rstrip("/")

FEED, SCAN, OPS = "tok-feed", "tok-scan", "tok-ops"
T1, T2 = "tok-t1", "tok-t2"


def call(method, path, token=None, body=None, key=None, headers=None, raw=None, timeout=15):
    """Return (status, parsed_json_or_None, elapsed_seconds). key=None => no Idempotency-Key header."""
    import time
    h = {}
    if token is not None:
        h["Authorization"] = "Bearer " + token
    if key is not None:
        h["Idempotency-Key"] = key
    if headers:
        h.update(headers)
    data = None
    if raw is not None:
        data = raw if isinstance(raw, bytes) else raw.encode()
        h.setdefault("Content-Type", "application/json")
    elif body is not None:
        data = json.dumps(body).encode()
        h.setdefault("Content-Type", "application/json")
    req = urllib.request.Request(BASE + path, data=data, method=method, headers=h)
    t0 = time.time()
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            txt = r.read().decode()
            st = r.status
    except urllib.error.HTTPError as e:
        txt = e.read().decode()
        st = e.code
    el = time.time() - t0
    try:
        js = json.loads(txt) if txt else None
    except ValueError:
        js = {"_unparsable": txt}
    return st, js, el


def post(path, token, body, key="auto", **kw):
    if key == "auto":
        key = uuid.uuid4().hex
    s, j, _ = call("POST", path, token, body, key=key, **kw)
    return s, j


def get(path, token):
    s, j, _ = call("GET", path, token)
    return s, j


def err_code(j):
    try:
        return j["error"]["code"]
    except Exception:
        return None


def std_reset(deployments=None, teams=None):
    teams = teams or [{"team_id": "t1", "token": T1}, {"team_id": "t2", "token": T2}]
    deployments = deployments or [
        {"deployment_id": "d1", "team_id": "t1", "criticality": 3, "windows": [0, 3]},
        {"deployment_id": "d2", "team_id": "t1", "criticality": 2, "windows": [1]},
        {"deployment_id": "d3", "team_id": "t2", "criticality": 5, "windows": [0, 1, 2, 3, 4, 5, 6]},
    ]
    body = {"teams": teams, "deployments": deployments,
            "feed_token": FEED, "scanner_token": SCAN, "ops_token": OPS}
    s, j, _ = call("POST", "/_test/reset", body=body, timeout=30)
    assert s == 204, (s, j)


def release(pkg, ver, day=0, eco=None, token=FEED, requires=None):
    """requires=None => field omitted (a release without requires)."""
    b = {"package": pkg, "version": ver, "day": day}
    if eco is not None:
        b["ecosystem"] = eco
    if requires is not None:
        b["requires"] = requires
    return post("/releases", token, b)


def req(pkg, i=None, f=None):
    return {"package": pkg, "range": {"introduced": i, "fixed": f}}


def raw_get(path, token):
    """(status, raw bytes) of a GET against BASE."""
    return rawcall(BASE, "GET", path, token)


def advisory(aid, pkg, ranges, sev=50, lik=100, day=0, eco=None, token=FEED):
    b = {"advisory_id": aid, "package": pkg, "ranges": ranges, "severity": sev, "likelihood": lik, "day": day}
    if eco is not None:
        b["ecosystem"] = eco
    return post("/advisories", token, b)


def scan(dep, pkgs, day, token=SCAN):
    """pkgs: (pkg, ver) or (eco, pkg, ver)."""
    out = []
    for p in pkgs:
        if len(p) == 3:
            out.append({"ecosystem": p[0], "package": p[1], "version": p[2]})
        else:
            out.append({"package": p[0], "version": p[1]})
    return post("/deployments/%s/scans" % dep, token, {"day": day, "packages": out})


def expos(token=OPS, qs=""):
    s, j = get("/exposures" + qs, token)
    assert s == 200, (s, j)
    return j


def rng(i=None, f=None):
    return {"introduced": i, "fixed": f}


def uniq(prefix="k"):
    return prefix + "-" + uuid.uuid4().hex


def rawcall(base, method, path, token=None, body=None, key=None, timeout=30):
    """Return (status, raw_bytes) against an arbitrary base URL."""
    h = {}
    if token is not None:
        h["Authorization"] = "Bearer " + token
    if key is not None:
        h["Idempotency-Key"] = key
    data = None
    if body is not None:
        data = body if isinstance(body, bytes) else json.dumps(body).encode()
        h["Content-Type"] = "application/json"
    req = urllib.request.Request(base.rstrip("/") + path, data=data, method=method, headers=h)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return r.status, r.read()
    except urllib.error.HTTPError as e:
        return e.code, e.read()
