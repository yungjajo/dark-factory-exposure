"""Black-box helpers + independent version oracle for Exposure Stage 4 (reviewer, spec-first; version oracle reused from the stage-2 review).

BASE_URL env var (default http://127.0.0.1:18080) selects the service under test.
The oracle (parse/cmp per ecosystem) is written from stage-2.md only.
Stage-3 additions (requires, as_of, native service launcher) are at the end of the file.
"""
import functools
import http.client
import threading
import json
import os
import re
import urllib.parse

BASE = os.environ.get("BASE_URL", "http://127.0.0.1:18080")
_u = urllib.parse.urlparse(BASE)
HOST, PORT = _u.hostname, _u.port or 80

FEED, SCAN, OPS = "feedtok", "scantok", "opstok"
T1, T2 = "team1tok", "team2tok"
ECOS = ["plain", "wren", "heron", "crane"]

_key_counter = [0]


def fresh_key(prefix="k"):
    _key_counter[0] += 1
    return f"{prefix}-{os.getpid()}-{_key_counter[0]}"


class Resp:
    def __init__(self, status, body, raw, headers=None):
        self.status, self.body, self.raw, self.headers = status, body, raw, headers or {}

    def __repr__(self):
        return f"<{self.status} {self.raw[:300]!r}>"

    @property
    def code(self):
        try:
            return self.body["error"]["code"]
        except Exception:
            return None


_tl = threading.local()


def _roundtrip(host, port, timeout, method, path, data, h):
    """One request over a kept-alive connection per (thread, host, port); retried once on a stale connection."""
    pool = getattr(_tl, "pool", None)
    if pool is None:
        pool = _tl.pool = {}
    for attempt in (0, 1):
        c = pool.get((host, port))
        fresh = c is None
        if fresh:
            c = pool[(host, port)] = http.client.HTTPConnection(host, port, timeout=timeout)
        c.timeout = timeout
        try:
            c.request(method, path, body=data, headers=h)
            r = c.getresponse()
            raw = r.read().decode("utf-8", "replace")
            hd = dict(r.getheaders())
            if hd.get("Connection", "").lower() == "close":
                c.close()
                pool.pop((host, port), None)
            return r, raw, hd
        except (http.client.RemoteDisconnected, BrokenPipeError, ConnectionResetError, ConnectionAbortedError):
            c.close()
            pool.pop((host, port), None)
            if fresh or attempt:
                raise
        except BaseException:
            c.close()
            pool.pop((host, port), None)
            raise


def call(method, path, body=None, token=None, key=None, raw_body=None, headers=None, timeout=12, base=None):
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
    host, port = HOST, PORT
    if base:
        u = urllib.parse.urlparse(base)
        host, port = u.hostname, u.port or 80
    r, raw, hd = _roundtrip(host, port, timeout, method, path, data, h)
    try:
        parsed = json.loads(raw) if raw else None
    except Exception:
        parsed = None
    return Resp(r.status, parsed, raw, hd)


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


def all_windows_deps(n, team="t1", crit=3):
    return [{"deployment_id": f"d{i}", "team_id": team, "criticality": crit, "windows": [0, 1, 2, 3, 4, 5, 6]}
            for i in range(1, n + 1)]


def reset(body=None, base=None):
    r = call("POST", "/_test/reset", body or base_reset(), base=base)
    assert r.status == 204, r
    return r


def post(path, body, token, key=None, **kw):
    return call("POST", path, body, token=token, key=key or fresh_key(), **kw)


def _eco(d, eco):
    if eco is not None:
        d["ecosystem"] = eco
    return d


def release(pkg, ver, day, eco=None, key=None, token=FEED, requires=None):
    b = _eco({"package": pkg, "version": ver, "day": day}, eco)
    if requires is not None:
        b["requires"] = requires
    return post("/releases", b, token, key)


def yank(pkg, ver, day, eco=None, key=None, token=FEED):
    return post("/yanks", _eco({"package": pkg, "version": ver, "day": day}, eco), token, key)


def advisory(aid, pkg, ranges, sev, day, lik=100, eco=None, key=None):
    return post("/advisories", _eco({"advisory_id": aid, "package": pkg, "ranges": ranges,
                                     "severity": sev, "likelihood": lik, "day": day}, eco), FEED, key)


def exploited(aid, day, key=None):
    return post(f"/advisories/{aid}/exploited", {"day": day}, FEED, key)


def scan(dep, day, pkgs, key=None, token=SCAN):
    """pkgs: list of (pkg, ver) or (eco, pkg, ver)."""
    ents = []
    for t in pkgs:
        if len(t) == 3:
            ents.append({"ecosystem": t[0], "package": t[1], "version": t[2]})
        else:
            ents.append({"package": t[0], "version": t[1]})
    return post(f"/deployments/{dep}/scans", {"day": day, "packages": ents}, token, key)


def change(dep, day, key=None, **fields):
    b = {"day": day}
    b.update(fields)
    return post(f"/deployments/{dep}/changes", b, OPS, key)


def plan(day, slots, key=None):
    return post("/plans", {"day": day, "slots": slots}, OPS, key)


def freeze(dep, frm, until, day, key=None, token=OPS):
    return post("/freezes", {"deployment_id": dep, "from": frm, "until": until, "day": day}, token, key)


def exposures(token=OPS, qs=""):
    return call("GET", "/exposures" + qs, token=token)


def all_exposures(token=OPS, qs=""):
    out, after = [], None
    while True:
        q = qs + (("&" if qs else "?") + "limit=500") + (f"&after={after}" if after else "")
        r = exposures(token, q)
        assert r.status == 200, r
        out += r.body["exposures"]
        if not r.body["has_more"]:
            return out
        e = out[-1]
        after = f"{e['deployment_id']}/{e['advisory_id']}"


def summary(qs="", token=OPS):
    return call("GET", "/summary" + qs, token=token)


def deployment(dep, token=OPS, qs=""):
    return call("GET", f"/deployments/{dep}" + qs, token=token)


# --------------------------------------------------------------------------------------------
# Independent version oracle (from stage-2.md)
# --------------------------------------------------------------------------------------------
NUM = r"(?:0|[1-9][0-9]{0,8})"
_ALNUM_ID = r"[0-9A-Za-z-]+"


def _fullmatch(rx, s):
    # explicit: no `$` newline surprises, ASCII only
    return re.fullmatch(rx, s, re.ASCII) if isinstance(s, str) else None


def parse(eco, s):
    """Return a sort key (comparable tuple) or None if s is not a version of eco."""
    if not isinstance(s, str) or len(s) > 64 or not s:
        return None
    if eco == "plain":
        m = _fullmatch(rf"({NUM})\.({NUM})\.({NUM})", s)
        return tuple(int(x) for x in m.groups()) if m else None
    if eco == "wren":
        m = _fullmatch(rf"({NUM})\.({NUM})\.({NUM})(?:-({_ALNUM_ID}(?:\.{_ALNUM_ID})*))?"
                       rf"(?:\+({_ALNUM_ID}(?:\.{_ALNUM_ID})*))?", s)
        if not m:
            return None
        core = tuple(int(x) for x in m.groups()[:3])
        pre = m.group(4)
        if pre is None:
            return (core, 1, ())
        ids = []
        for i in pre.split("."):
            if i.isdigit():
                if not _fullmatch(NUM, i):
                    return None
                ids.append((1, int(i), ""))  # numeric is newer than alphanumeric
            else:
                ids.append((0, 0, i))
        return (core, 0, tuple(ids))
    if eco == "heron":
        m = _fullmatch(rf"(?:({NUM})!)?({NUM}(?:\.{NUM}){{0,4}})(?:(a|b|rc)({NUM})|\.(post|dev)({NUM}))?", s)
        if not m:
            return None
        epoch = int(m.group(1) or 0)
        rel = [int(x) for x in m.group(2).split(".")]
        rel += [0] * (5 - len(rel))
        if m.group(3):
            suf = ({"a": 1, "b": 2, "rc": 3}[m.group(3)], int(m.group(4)))
        elif m.group(5) == "dev":
            suf = (0, int(m.group(6)))
        elif m.group(5) == "post":
            suf = (5, int(m.group(6)))
        else:
            suf = (4, 0)
        return (epoch, tuple(rel), suf)
    if eco == "crane":
        m = _fullmatch(rf"(?:({NUM}):)?([0-9][0-9A-Za-z.+~]*)(?:-([0-9A-Za-z.+~]+))?", s)
        if not m:
            return None
        up, rev = m.group(2), m.group(3) or "0"
        for part in (up, rev):
            if any(len(r) > 9 for r in re.findall(r"[0-9]+", part)):
                return None
        return (int(m.group(1) or 0), _crane_runs(up), _crane_runs(rev))
    raise ValueError(eco)


def _ckey(ch):
    # ~ older than end-of-run older than letters older than '.' older than '+'
    if ch is None:
        return (1, 0)
    if ch == "~":
        return (0, 0)
    if ch.isalpha():
        return (2, ord(ch))
    if ch == ".":
        return (3, 0)
    if ch == "+":
        return (4, 0)
    raise ValueError(ch)


def _crane_runs(part):
    """alternating (non-digit run, digit run) pairs, to the end; compare lexicographically with padding."""
    out = []
    i = 0
    n = len(part)
    while i < n:
        j = i
        while j < n and not part[j].isdigit():
            j += 1
        k = j
        while k < n and part[k].isdigit():
            k += 1
        out.append((part[i:j], int(part[j:k]) if k > j else 0))
        i = k
    return out


def _cmp_nd(a, b):
    for i in range(max(len(a), len(b))):
        ka = _ckey(a[i] if i < len(a) else None)
        kb = _ckey(b[i] if i < len(b) else None)
        if ka != kb:
            return -1 if ka < kb else 1
    return 0


def _cmp_runs(x, y):
    for i in range(max(len(x), len(y))):
        a = x[i] if i < len(x) else ("", 0)
        b = y[i] if i < len(y) else ("", 0)
        c = _cmp_nd(a[0], b[0])
        if c:
            return c
        if a[1] != b[1]:
            return -1 if a[1] < b[1] else 1
    return 0


def cmp(eco, a, b):
    ka, kb = parse(eco, a), parse(eco, b)
    assert ka is not None and kb is not None, (eco, a, b)
    if eco == "crane":
        if ka[0] != kb[0]:
            return -1 if ka[0] < kb[0] else 1
        return _cmp_runs(ka[1], kb[1]) or _cmp_runs(ka[2], kb[2])
    return (ka > kb) - (ka < kb)


def vcmp_key(eco):
    return functools.cmp_to_key(lambda a, b: cmp(eco, a, b))


def in_ranges(eco, v, ranges):
    for r in ranges:
        lo, hi = r["introduced"], r["fixed"]
        if (lo is None or cmp(eco, v, lo) >= 0) and (hi is None or cmp(eco, v, hi) < 0):
            return True
    return False


# --------------------------------------------------------------------------------------------
# Stage 3 additions
# --------------------------------------------------------------------------------------------
import subprocess
import sys
import tempfile
import time


def req(pkg, intro=None, fixed=None):
    return {"package": pkg, "range": {"introduced": intro, "fixed": fixed}}


def all_exposures_asof(asof=None, token=OPS, qs=""):
    """All exposures (paged with limit=500), optionally with as_of."""
    extra = f"as_of={asof}" if asof is not None else ""
    out, after = [], None
    while True:
        q = qs + (("&" if qs else "?") + "limit=500") + (f"&after={after}" if after else "") + (("&" + extra) if extra else "")
        r = exposures(token, q)
        assert r.status == 200, r
        out += r.body["exposures"]
        if not r.body["has_more"]:
            return out
        e = out[-1]
        after = f"{e['deployment_id']}/{e['advisory_id']}"


class NativeService:
    """Start a service tree (stage-N/ with `python -m app`) as a native process on a free port, state in a NEW temp dir."""

    def __init__(self, tree, port):
        self.tree, self.port = tree, port
        self.data = tempfile.mkdtemp(prefix=f"rev-s4-data-{port}-")
        self.p = None

    @property
    def url(self):
        return f"http://127.0.0.1:{self.port}"

    def start(self):
        env = dict(os.environ, PORT=str(self.port), DATA_DIR=self.data, PYTHONDONTWRITEBYTECODE="1")
        self.p = subprocess.Popen([sys.executable, "-B", "-m", "app"], cwd=self.tree, env=env,
                                  stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        t = time.time()
        while time.time() - t < 30:
            try:
                if call("GET", "/health", timeout=2, base=self.url).status == 200:
                    return self
            except Exception:
                time.sleep(0.2)
        raise RuntimeError("service did not become healthy: " + self.tree)

    def kill(self):
        if self.p:
            self.p.kill()
            self.p.wait()
            self.p = None


# --------------------------------------------------------------------------------------------
# Stage 4 additions (from stage-4.md only)
# --------------------------------------------------------------------------------------------
def amend(aid, day, key=None, token=FEED, **fields):
    b = {"day": day}
    b.update(fields)
    return post(f"/advisories/{aid}/amendments", b, token, key)


def withdraw(aid, day, key=None, token=FEED, **extra):
    b = {"day": day}
    b.update(extra)
    return post(f"/advisories/{aid}/withdrawal", b, token, key)


def flag(aid, day, since=None, key=None, token=FEED):
    b = {"day": day}
    if since is not None:
        b["since"] = since
    return post(f"/advisories/{aid}/exploited", b, token, key)


def accept(dep, aid, until, day, key=None, token=OPS):
    return post("/acceptances", {"deployment_id": dep, "advisory_id": aid, "until": until, "day": day}, token, key)


def get_adv(aid, token=OPS):
    return call("GET", f"/advisories/{aid}", token=token)


def q(**kw):
    """query string from keyword args (None skipped)."""
    parts = [f"{k}={v}" for k, v in kw.items() if v is not None]
    return ("?" + "&".join(parts)) if parts else ""


def view_exposures(asof=None, known=None, token=OPS, extra=""):
    """All exposures of the view, paged with limit=500."""
    out, after = [], None
    while True:
        qs = q(as_of=asof, known=known, limit=500, after=after)
        if extra:
            qs += "&" + extra
        r = exposures(token, qs)
        assert r.status == 200, (qs, r)
        out += r.body["exposures"]
        if not r.body["has_more"]:
            return out
        e = out[-1]
        after = f"{e['deployment_id']}/{e['advisory_id']}"


def view_summary(asof=None, known=None, token=OPS):
    r = summary(q(as_of=asof, known=known), token=token)
    assert r.status == 200, r
    return r.body


def highest_day_probe():
    """Highest accepted day, observed without changing anything: summary day with no as_of."""
    return summary().body["day"]
