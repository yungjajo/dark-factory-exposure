"""Max-volume timing check (not part of the unit suite):  python tests/loadtest.py [BASE_URL]

Without an argument it starts its own service subprocess.  It builds the section 2 maximum
(20 teams, 300 deployments, 100 packages spread over the four ecosystems, 3,000 releases,
600 advisories, 30 packages per deployment, some yanks and freezes), plans for 180 days, and
reports the slowest request per kind.
"""
import http.client
import json
import random
import sys
import threading
import time
from urllib.parse import urlsplit

sys.path.insert(0, __file__.rsplit("tests", 1)[0] + "tests")
from support import Svc  # noqa: E402

worst = {}
lat = {}
_lock = threading.Lock()


def timed(kind, fn):
    t0 = time.time()
    r = fn()
    dt = time.time() - t0
    with _lock:
        lat.setdefault(kind, []).append(dt)
        if dt > worst.get(kind, (0,))[0]:
            worst[kind] = (dt, r[0])
    return r


def rss_mb(pid):
    """Resident memory of a process (Windows: tasklist; elsewhere: /proc)."""
    import subprocess
    try:
        out = subprocess.run(["tasklist", "/FI", "PID eq %d" % pid, "/FO", "CSV", "/NH"],
                             capture_output=True, text=True, encoding="latin-1").stdout.strip().split('","')[-1]
        return int("".join(c for c in out if c.isdigit())) / 1024.0
    except Exception:
        try:
            with open("/proc/%d/status" % pid) as f:
                for line in f:
                    if line.startswith("VmRSS"):
                        return int(line.split()[1]) / 1024.0
        except Exception:
            return -1
    return -1


def main():
    t_start = time.time()
    s = Svc().start() if len(sys.argv) < 2 else None
    print("start to healthy %.2fs" % (time.time() - t_start))
    if s is None:
        u = urlsplit(sys.argv[1])
        s = Svc()
        s.port = u.port
    rnd = random.Random(1)
    teams = [{"team_id": "t%d" % i, "token": "tt%d" % i} for i in range(20)]
    deps = [{"deployment_id": "d%03d" % i, "team_id": "t%d" % (i % 20), "criticality": rnd.randint(1, 5),
             "windows": sorted(rnd.sample(range(7), rnd.randint(2, 7)))} for i in range(300)]
    t0 = time.time()
    st, _ = timed("reset", lambda: s.call("POST", "/_test/reset", {"teams": teams, "deployments": deps,
                                                                       "feed_token": "F", "scanner_token": "S", "ops_token": "O"}))
    assert st == 204
    ecos = ("plain", "wren", "heron", "crane")
    fmt = {"plain": "%d.%d.0", "wren": "%d.%d.0", "heron": "%d.%d", "crane": "%d.%d-1"}
    pkgs = [(ecos[i % 4], "pkg%02d" % i) for i in range(100)]
    rel = {p: [] for p in pkgs}
    n = 0

    def rel_worker(chunk):
        for (e, p), v, rq in chunk:
            r = timed("release", lambda: s.call("POST", "/releases", {"ecosystem": e, "package": p, "version": v, "day": 0, "requires": rq}, token="F", key="r-%s-%s" % (p, v)))
            assert r[0] == 201, r

    items = []
    for p in pkgs:
        for k in range(30):
            v = fmt[p[0]] % (k // 10, k % 10)
            rel[p].append(v)
    # each release requires up to REQ other packages of its ecosystem (ranges that really bite)
    REQ = int(__import__("os").environ.get("REQ", "6"))
    for p in pkgs:
        same = [q for q in pkgs if q[0] == p[0] and q != p]
        for k in range(30):
            rq = []
            for q in rnd.sample(same, rnd.randint(0, REQ)):
                lo = rnd.choice([None, rel[q][rnd.randint(0, 8)]])
                hi = rnd.choice([None, rel[q][rnd.randint(14, 29)]])
                if lo is not None and hi is not None and rel[q].index(lo) >= rel[q].index(hi):
                    hi = None
                rq.append({"package": q[1], "range": {"introduced": lo, "fixed": hi}})
            items.append((p, rel[p][k], rq))
    items = [((p[0], p[1]), v, rq) for p, v, rq in items]
    chunks = [items[i::8] for i in range(8)]
    ts = [threading.Thread(target=rel_worker, args=(c,)) for c in chunks]
    [t.start() for t in ts]
    [t.join() for t in ts]
    for i in range(600):
        p = rnd.choice(pkgs)
        vs = sorted(rnd.sample(rel[p], 2), key=rel[p].index)
        r = timed("advisory", lambda: s.call("POST", "/advisories", {
            "advisory_id": "A%03d" % i, "ecosystem": p[0], "package": p[1], "ranges": [{"introduced": vs[0], "fixed": vs[1]}, {"introduced": None, "fixed": rel[p][2]}],
            "severity": rnd.choice([10, 50, 80, 95]), "likelihood": rnd.randint(0, 1000), "day": 0}, token="F", key="a%d" % i))
        assert r[0] == 201, r
    for i, d in enumerate(deps):
        run = [{"ecosystem": p[0], "package": p[1], "version": rnd.choice(rel[p][:12])} for p in rnd.sample(pkgs, 30)]
        r = timed("scan", lambda: s.call("POST", "/deployments/%s/scans" % d["deployment_id"], {"day": 1, "packages": run}, token="S", key="s%d" % i))
        assert r[0] == 200, r
    for i, p in enumerate(rnd.sample(pkgs, 20)):
        r = timed("yank", lambda: s.call("POST", "/yanks", {"ecosystem": p[0], "package": p[1], "version": rel[p][12 + i % 10], "day": 1}, token="F", key="y%d" % i))
        assert r[0] == 200, r
    for i in range(0, 300, 7):
        r = timed("freeze", lambda: s.call("POST", "/freezes", {"deployment_id": deps[i]["deployment_id"], "from": 1 + i % 50, "until": 31 + i % 50 + i % 40, "day": 1}, token="O", key="f%d" % i))
        assert r[0] == 201, r
    print("loaded in %.1fs" % (time.time() - t0))
    print("summary", timed("summary", lambda: s.call("GET", "/summary", token="O"))[1])
    r = timed("exposures500", lambda: s.call("GET", "/exposures?limit=500", token="O"))
    print("exposures page", len(r[1]["exposures"]), r[1]["has_more"])
    for day in range(1, 181):
        r = timed("plan", lambda: s.call("POST", "/plans", {"day": day, "slots": 40}, token="O", key="p%d" % day))
        assert r[0] == 201, r
        ups = r[1]["plan"]["upgrades"]
        by = {}
        for u in ups:
            by.setdefault(u["deployment_id"], []).append(u)
        for dep, us in by.items():  # the team carries out the plan; the scanner reports it
            cur = s.call("GET", "/deployments/" + dep, token="O")[1]["deployment"]["packages"]
            m = {(p["ecosystem"], p["package"]): p["version"] for p in cur}
            for u in us:
                m[(u["ecosystem"], u["package"])] = u["version"]
            timed("scan", lambda: s.call("POST", "/deployments/%s/scans" % dep, {"day": day, "packages": [
                {"ecosystem": k[0], "package": k[1], "version": v} for k, v in sorted(m.items())]}, token="S", key="s-%s-%d" % (dep, day)))
        if day % 30 == 0:
            print("day", day, "summary", s.call("GET", "/summary", token="O")[1])
    # stage 4: amendments, withdrawals, late flags, acceptances, late scans, `known` reads
    cur = {}
    for d in deps:
        cur[d["deployment_id"]] = s.call("GET", "/deployments/" + d["deployment_id"], token="O")[1]["deployment"]["packages"]
    live, after = [], None
    while len(live) < 3000:
        q = "/exposures?limit=500" + ("" if after is None else "&after=" + after)
        page = s.call("GET", q, token="O")[1]
        live += [(e["deployment_id"], e["advisory_id"]) for e in page["exposures"]]
        if not page["has_more"]:
            break
        after = "%s/%s" % (live[-1])
    print("live exposures read", len(live))
    top = 180
    for i in range(300):
        p = rnd.choice(pkgs)
        r = timed("amend", lambda: s.call("POST", "/advisories/A%03d/amendments" % i, {
            "day": top, "severity": rnd.choice([10, 50, 80, 95])}, token="F", key="am%d" % i))
        assert r[0] in (200, 409), r
    for i in range(300, 600, 3):
        r = timed("amend ranges", lambda: s.call("POST", "/advisories/A%03d/amendments" % i, {
            "day": top, "ranges": [{"introduced": None, "fixed": None}]}, token="F", key="amr%d" % i))
        assert r[0] in (200, 409, 422), r
    for i in range(500, 530):
        r = timed("withdraw", lambda: s.call("POST", "/advisories/A%03d/withdrawal" % i, {"day": top}, token="F", key="w%d" % i))
        assert r[0] in (200, 409), r
    for i in range(0, 120):
        r = timed("flag since", lambda: s.call("POST", "/advisories/A%03d/exploited" % i, {"day": top, "since": rnd.randint(0, top)}, token="F", key="fl%d" % i))
        assert r[0] in (200, 409), r
    n_acc = 0
    for i, (dep, adv) in enumerate(live[:3000]):
        r = timed("acceptance", lambda: s.call("POST", "/acceptances", {"deployment_id": dep, "advisory_id": adv, "until": top + 5 + i % 60, "day": top}, token="O", key="ac%d" % i))
        assert r[0] in (201, 409), r
        n_acc += r[0] == 201
    print("acceptances", n_acc)
    for i in range(1000):
        d = deps[rnd.randrange(300)]["deployment_id"]
        packages = list(cur[d])
        if packages and rnd.random() < 0.5:
            packages.pop(rnd.randrange(len(packages)))
        r = timed("late scan", lambda: s.call("POST", "/deployments/%s/scans" % d, {"day": top - rnd.randint(1, 14), "packages": packages}, token="S", key="ls%d" % i))
        assert r[0] == 200, r
    # reading the past and the new fields, one at a time and 50 in flight
    for day in (0, 1, 7, 45, 90, 170, 175, 179):
        for k in (day, 179, 178):
            if k >= day:
                timed("known exposures", lambda: s.call("GET", "/exposures?limit=500&as_of=%d&known=%d" % (day, k), token="O"))
                timed("known summary", lambda: s.call("GET", "/summary?as_of=%d&known=%d" % (day, k), token="O"))
        timed("as_of exposures", lambda: s.call("GET", "/exposures?limit=500&as_of=%d" % day, token="O"))
        timed("as_of summary", lambda: s.call("GET", "/summary?as_of=%d" % day, token="O"))
        timed("as_of deployment", lambda: s.call("GET", "/deployments/d007?as_of=%d" % day, token="O"))
    page = s.call("GET", "/exposures?limit=500", token="O")[1]
    print("exposures page", len(page["exposures"]), "with via", sum(1 for e in page["exposures"] if e["via"]))
    errors = []

    def reader(i):
        try:
            for j in range(6):
                d = (i * 7 + j * 31) % 180
                timed("conc as_of exposures", lambda: s.call("GET", "/exposures?limit=500&as_of=%d" % d, token="O"))
                timed("conc summary", lambda: s.call("GET", "/summary?as_of=%d" % d, token="O"))
                timed("conc exposures", lambda: s.call("GET", "/exposures?limit=500", token="O"))
                timed("conc known", lambda: s.call("GET", "/exposures?limit=500&as_of=%d&known=%d" % (d, min(179, d + j)), token="O"))
        except Exception as exc:  # noqa
            errors.append(exc)
    ts = [threading.Thread(target=reader, args=(i,)) for i in range(50)]
    [t.start() for t in ts]
    [t.join() for t in ts]
    assert not errors, errors
    t = time.time()
    r = timed("export", lambda: s.call("GET", "/_test/export"))
    print("export %.2fs" % (time.time() - t))
    t = time.time()
    r2 = timed("import", lambda: s.call("POST", "/_test/import", r[1]))
    print("import status", r2[0], "%.2fs" % (time.time() - t))
    print("%-22s %6s %8s %8s %8s %8s" % ("class", "n", "p50", "p95", "p99", "max"))
    for k, xs in sorted(lat.items()):
        xs = sorted(xs)
        q = lambda f: xs[min(len(xs) - 1, int(f * len(xs)))]
        print("%-22s %6d %8.3f %8.3f %8.3f %8.3f" % (k, len(xs), q(0.5), q(0.95), q(0.99), xs[-1]))
    if len(sys.argv) < 2:
        print("service RSS %.0f MiB" % rss_mb(s.proc.pid))
    if len(sys.argv) < 2:
        s.stop()


main()
