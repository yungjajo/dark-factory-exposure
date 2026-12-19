"""Max-volume timing check (not part of the unit suite):  python tests/loadtest.py [BASE_URL]

Without an argument it starts its own service subprocess.  It builds the section 2 maximum
(20 teams, 300 deployments, 100 packages, 3,000 releases, 600 advisories, 30 packages per
deployment), plans for 180 days, and reports the slowest request per kind.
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


def timed(kind, fn):
    t0 = time.time()
    r = fn()
    dt = time.time() - t0
    if dt > worst.get(kind, (0,))[0]:
        worst[kind] = (dt, r[0])
    return r


def main():
    s = Svc().start() if len(sys.argv) < 2 else None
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
    pkgs = ["pkg%02d" % i for i in range(100)]
    rel = {p: [] for p in pkgs}
    n = 0

    def rel_worker(chunk):
        for p, v in chunk:
            r = timed("release", lambda: s.call("POST", "/releases", {"package": p, "version": v, "day": 0}, token="F", key="r-%s-%s" % (p, v)))
            assert r[0] == 201, r

    items = []
    for p in pkgs:
        for k in range(30):
            v = "%d.%d.%d" % (k // 10, k % 10, 0)
            rel[p].append(v)
            items.append((p, v))
    chunks = [items[i::8] for i in range(8)]
    ts = [threading.Thread(target=rel_worker, args=(c,)) for c in chunks]
    [t.start() for t in ts]
    [t.join() for t in ts]
    for i in range(600):
        p = rnd.choice(pkgs)
        vs = sorted(rnd.sample(rel[p], 2), key=lambda x: tuple(map(int, x.split("."))))
        r = timed("advisory", lambda: s.call("POST", "/advisories", {
            "advisory_id": "A%03d" % i, "package": p, "ranges": [{"introduced": vs[0], "fixed": vs[1]}, {"introduced": None, "fixed": rel[p][2]}],
            "severity": rnd.choice([10, 50, 80, 95]), "likelihood": rnd.randint(0, 1000), "day": 0}, token="F", key="a%d" % i))
        assert r[0] == 201, r
    for i, d in enumerate(deps):
        run = [{"package": p, "version": rnd.choice(rel[p][:12])} for p in rnd.sample(pkgs, 30)]
        r = timed("scan", lambda: s.call("POST", "/deployments/%s/scans" % d["deployment_id"], {"day": 1, "packages": run}, token="S", key="s%d" % i))
        assert r[0] == 200, r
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
            m = {p["package"]: p["version"] for p in cur}
            for u in us:
                m[u["package"]] = u["version"]
            timed("scan", lambda: s.call("POST", "/deployments/%s/scans" % dep, {"day": day, "packages": [
                {"package": k, "version": v} for k, v in sorted(m.items())]}, token="S", key="s-%s-%d" % (dep, day)))
        if day % 30 == 0:
            print("day", day, "summary", s.call("GET", "/summary", token="O")[1])
    t = time.time()
    r = timed("export", lambda: s.call("GET", "/_test/export"))
    print("export %.2fs" % (time.time() - t))
    t = time.time()
    r2 = timed("import", lambda: s.call("POST", "/_test/import", r[1]))
    print("import status", r2[0], "%.2fs" % (time.time() - t))
    for k, (dt, st) in sorted(worst.items()):
        print("%-14s worst %.3fs" % (k, dt))
    if len(sys.argv) < 2:
        s.stop()


main()
