"""Planner timing at the section 2 maximum, in process (no HTTP):  python tests/plan_stress.py [REQ] [SLOTS]

Builds 300 deployments x 30 packages, 3,000 releases (each with up to REQ requirements on other
packages of its ecosystem), 600 advisories, then plans 60 days (carrying the plans out) and
prints the slowest plans and how often the planner's time valve fired."""
import json
import os
import random
import sys
import tempfile
import time

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from app import planner  # noqa: E402
from app.service import Service  # noqa: E402


def main():
    REQ = int(sys.argv[1]) if len(sys.argv) > 1 else 6
    SLOTS = int(sys.argv[2]) if len(sys.argv) > 2 else 40
    svc = Service(tempfile.mkdtemp(prefix="plan-stress-"))
    svc.load()
    rnd = random.Random(int(os.environ.get("SEED", "1")))
    n = [0]

    def call(method, path, who, body=None):
        n[0] += 1
        hdr = {"Authorization": "Bearer " + who, "Idempotency-Key": "k%d" % n[0]}
        st, text = svc.handle(method, path, hdr, json.dumps(body).encode() if body is not None else b"")
        return st, (json.loads(text) if text else None)

    teams = [{"team_id": "t%d" % i, "token": "tt%d" % i} for i in range(20)]
    deps = [{"deployment_id": "d%03d" % i, "team_id": "t%d" % (i % 20), "criticality": rnd.randint(1, 5),
             "windows": sorted(rnd.sample(range(7), rnd.randint(3, 7)))} for i in range(300)]
    st, _ = svc.handle("POST", "/_test/reset", {}, json.dumps({"teams": teams, "deployments": deps,
                       "feed_token": "F", "scanner_token": "S", "ops_token": "O"}).encode())
    assert st == 204
    ecos = ("plain", "wren", "heron", "crane")
    fmt = {"plain": "%d.%d.0", "wren": "%d.%d.0", "heron": "%d.%d", "crane": "%d.%d-1"}
    pkgs = [(ecos[i % 4], "pkg%02d" % i) for i in range(100)]
    rel = {p: [fmt[p[0]] % (k // 10, k % 10) for k in range(30)] for p in pkgs}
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
            st, b = call("POST", "/releases", "F", {"ecosystem": p[0], "package": p[1], "version": rel[p][k], "day": 0, "requires": rq})
            assert st == 201, b
    for i in range(600):
        p = rnd.choice(pkgs)
        vs = sorted(rnd.sample(rel[p], 2), key=rel[p].index)
        st, b = call("POST", "/advisories", "F", {"advisory_id": "A%03d" % i, "ecosystem": p[0], "package": p[1],
                     "ranges": [{"introduced": vs[0], "fixed": vs[1]}, {"introduced": None, "fixed": rel[p][2]}],
                     "severity": rnd.choice([10, 50, 80, 95]), "likelihood": 5, "day": 0})
        assert st == 201, b
    for d in deps:
        run = [{"ecosystem": p[0], "package": p[1], "version": rnd.choice(rel[p][:12])} for p in rnd.sample(pkgs, 30)]
        st, b = call("POST", "/deployments/%s/scans" % d["deployment_id"], "S", {"day": 1, "packages": run})
        assert st == 200, b
    injected = []
    if os.environ.get("INJECT"):
        # the spec's libz/api/worker example on three deployments, with a low severity so that
        # its exposure comes last in the walk (the verifier's valve_miss_inject probe)
        full = [d["deployment_id"] for d in deps if len(d["windows"]) == 7][:3]
        for tag, dep in zip("abc", full):
            lib, api, wk = "x%slibz" % tag, "x%sapi" % tag, "x%sworker" % tag
            for v in ("1.0.0", "1.1.0", "2.0.0"):
                r_ = call("POST", "/releases", "F", {"package": lib, "version": v, "day": 1}); assert r_[0] == 201, r_
            rq = lambda hi, lo: [{"package": lib, "range": {"introduced": lo, "fixed": hi}}]
            for pk, v, r in ((api, "1.0.0", rq("1.1.0", None)), (wk, "1.0.0", rq("1.1.0", None)),
                             (api, "2.0.0", rq(None, "1.1.0")), (wk, "2.0.0", rq("2.0.0", "1.1.0"))):
                assert call("POST", "/releases", "F", {"package": pk, "version": v, "day": 1, "requires": r})[0] == 201
            assert call("POST", "/advisories", "F", {"advisory_id": "X" + tag, "package": lib, "ranges": [
                {"introduced": None, "fixed": "1.1.0"}], "severity": 1, "likelihood": 1, "day": 1})[0] == 201
            cur = call("GET", "/deployments/" + dep, "O")[1]["deployment"]["packages"]
            pk = [{"ecosystem": p["ecosystem"], "package": p["package"], "version": p["version"]} for p in cur]
            pk += [{"ecosystem": "plain", "package": n, "version": "1.0.0"} for n in (lib, api, wk)]
            assert call("POST", "/deployments/%s/scans" % dep, "S", {"day": 1, "packages": pk})[0] == 200
            injected.append((dep, lib, api, wk))
    times = []
    for day in range(1, int(os.environ.get("DAYS", "60")) + 1):
        t0 = time.time()
        if os.environ.get("PROFILE") and day == int(os.environ["PROFILE"]):
            import cProfile, pstats
            pr = cProfile.Profile()
            pr.enable()
            st, b = call("POST", "/plans", "O", {"day": day, "slots": SLOTS})
            pr.disable()
            pstats.Stats(pr).sort_stats(os.environ.get("SORT", "cumulative")).print_stats(25)
        else:
            st, b = call("POST", "/plans", "O", {"day": day, "slots": SLOTS})
        dt = time.time() - t0
        assert st == 201, b
        times.append((dt, day, len(b["plan"]["upgrades"])))
        if injected:
            got = {(u["deployment_id"], u["package"]): u["version"] for u in b["plan"]["upgrades"]}
            print("day", day, "%.3f s" % dt, "injected examples found:", [
                (d, got.get((d, lib)), got.get((d, api)), got.get((d, wk))) for d, lib, api, wk in injected], flush=True)
        by = {}
        for u in b["plan"]["upgrades"]:
            by.setdefault(u["deployment_id"], []).append(u)
        for dep, us in by.items():
            cur = call("GET", "/deployments/" + dep, "O")[1]["deployment"]["packages"]
            m = {(p["ecosystem"], p["package"]): p["version"] for p in cur}
            for u in us:
                m[(u["ecosystem"], u["package"])] = u["version"]
            call("POST", "/deployments/%s/scans" % dep, "S", {"day": day, "packages": [
                {"ecosystem": k[0], "package": k[1], "version": v} for k, v in sorted(m.items())]})
    times.sort(reverse=True)
    print("REQ", REQ, "SLOTS", SLOTS, "slowest plans (s, day, upgrades):", [(round(t, 3), d, u) for t, d, u in times[:5]])
    print("mean %.3f" % (sum(t for t, _, _ in times) / len(times)), planner.STATS)


main()
