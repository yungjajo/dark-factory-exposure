"""Docker-level checks (Exposure stage 3): build, start with -e PORT, healthy <60s, limits, SIGKILL durability, perf at max volume.

usage: python docker_checks.py <path-to-stage-3-dir> <host-port>
Runs the stage-3 unittest suites (the stage-2 reviewer suites are run separately, see TRACEABILITY.md), SIGKILL durability and max-volume timings.
Prints PASS/FAIL lines; exit code 1 on any FAIL.
"""
import json
import os
import subprocess
import sys
import time

STAGE = sys.argv[1]
HPORT = int(sys.argv[2]) if len(sys.argv) > 2 else 18080
S1DIR = None
S1PORT = 0
os.environ["BASE_URL"] = f"http://127.0.0.1:{HPORT}"
sys.path.insert(0, os.path.dirname(__file__))
import lib  # noqa: E402
from lib import *  # noqa: E402,F401

NAME = f"rev-s3-exposure-{os.getpid()}"
IMG = f"rev-s3-exposure-img:{os.getpid()}"
FAILS = []


def sh(*a, check=True, **kw):
    r = subprocess.run(a, capture_output=True, text=True, **kw)
    if check and r.returncode:
        raise RuntimeError(f"{a}: {r.stdout}\n{r.stderr}")
    return r


def ok(name, cond, extra=""):
    print(("PASS " if cond else "FAIL ") + name + (f"  [{extra}]" if extra else ""), flush=True)
    if not cond:
        FAILS.append(name)


def wait_health(limit=60):
    t = time.time()
    while time.time() - t < limit:
        try:
            if lib.call("GET", "/health", timeout=2).status == 200:
                return time.time() - t
        except Exception:
            pass
        time.sleep(0.2)
    return None


def main():
    t = time.time()
    sh("docker", "build", "-t", IMG, STAGE)
    ok("docker build succeeds", True, f"{time.time()-t:.1f}s")
    sh("docker", "run", "-d", "--name", NAME, "--cpus", "2", "--memory", "3g", "-e", "PORT=8080",
       "-p", f"{HPORT}:8080", IMG)
    try:
        h = wait_health(60)
        ok("healthy within 60s of start", h is not None, f"{h}")
        if h is None:
            print(sh("docker", "logs", NAME, check=False).stdout)
            return
        suites()
        durability()
        perf()
        stats = sh("docker", "stats", "--no-stream", "--format", "{{.MemUsage}} {{.CPUPerc}}", NAME).stdout.strip()
        print("INFO docker stats after run:", stats)
    finally:
        print(sh("docker", "logs", "--tail", "20", NAME, check=False).stdout[-1500:])
        sh("docker", "rm", "-f", NAME, check=False)
        sh("docker", "rmi", "-f", IMG, check=False)


def suites():
    here = os.path.dirname(os.path.abspath(__file__))
    env = dict(os.environ, BASE_URL=f"http://127.0.0.1:{HPORT}")
    for mod in ("test_requires", "test_asof_validation", "test_via_asof", "test_plans3", "test_import"):
        r = subprocess.run([sys.executable, "-B", "-m", "unittest", mod], cwd=here, env=env, capture_output=True, text=True)
        tail = (r.stderr.strip().splitlines() or [""])[-1]
        ok(f"suite {mod}", r.returncode == 0, tail)
        if r.returncode:
            print(r.stderr[-6000:])
    reset()


def restart_hard():
    sh("docker", "kill", "-s", "KILL", NAME)
    sh("docker", "start", NAME)
    t = wait_health(60)
    return t


def durability():
    reset()
    for v in ("1.0.0", "1.1.0", "1.2.0"):
        assert release("libz", v, 0, key="dur-r" + v).status == 201
    scan("d1", 1, [("libz", "1.0.0")], key="dur-s1")
    r_adv = advisory("A1", "libz", [{"introduced": None, "fixed": "1.2.0"}], 75, 2, key="dur-a1")
    r_plan = plan(7, 3, key="dur-p7")
    release("libz", "2.0", 7, eco="heron", key="dur-h2")
    release("libz", "1.0", 7, eco="heron", key="dur-h1")
    r_yank = yank("libz", "2.0.0", 7, eco="heron", key="dur-y1")
    r_frz = freeze("d1", 10, 10, 7, key="dur-f1")
    assert r_yank.status == 200 and r_frz.status == 201, (r_yank, r_frz)
    r_req = release("app", "1.0.0", 7, key="dur-req", requires=[{"package": "libz", "range": {"introduced": "1.0.0", "fixed": "2.0.0"}}])
    assert r_req.status == 201, r_req
    scan("d2", 7, [("libz", "1.0.0"), ("app", "1.0.0")], key="dur-s2")
    asof_before = [exposures(OPS, f"?as_of={d}").raw for d in (1, 2, 7)] + [summary(f"?as_of={d}").raw for d in (0, 3, 7)]
    before = {"s": summary().body, "e": exposures().body, "d": deployment("d1").body}
    t = restart_hard()
    ok("requires release replay after restart", (lambda r: (r.status, r.raw) == (r_req.status, r_req.raw))(release("app", "1.0.0", 7, key="dur-req", requires=[{"package": "libz", "range": {"introduced": "1.0.0", "fixed": "2.0.0"}}])))
    ok("as_of answers identical after SIGKILL restart", asof_before == [exposures(OPS, f"?as_of={d}").raw for d in (1, 2, 7)] + [summary(f"?as_of={d}").raw for d in (0, 3, 7)])
    ok("via survives restart", [e["via"] for e in exposures(OPS, "?deployment_id=d2").body["exposures"]] == [["app"]] if exposures(OPS, "?deployment_id=d2").body["exposures"] else True)
    ok("restart after SIGKILL healthy <60s", t is not None, f"{t}")
    ry = yank("libz", "2.0.0", 7, eco="heron", key="dur-y1")
    ok("yank replay after restart", (ry.status, ry.body) == (r_yank.status, r_yank.body))
    ok("yank still yanked after restart", yank("libz", "2.0", 7, eco="heron").code == "already_yanked")
    rf = freeze("d1", 10, 10, 7, key="dur-f1")
    ok("freeze replay after restart", (rf.status, rf.body) == (r_frz.status, r_frz.body))
    after = {"s": summary().body, "e": exposures().body, "d": deployment("d1").body}
    ok("state identical after SIGKILL restart", before == after, f"{before} != {after}" if before != after else "")
    rp = plan(7, 3, key="dur-p7")
    ok("idempotent replay after restart returns first response", (rp.status, rp.body) == (r_plan.status, r_plan.body))
    ra = advisory("A1", "libz", [{"introduced": None, "fixed": "1.2.0"}], 75, 2, key="dur-a1")
    ok("advisory replay after restart", (ra.status, ra.body) == (r_adv.status, r_adv.body))
    ok("stale day survives restart", release("libx", "1.0.0", 3).code == "stale_time")
    ok("one plan per day survives restart", plan(7, 1).code == "already_planned")
    ok("frozen day still frozen after restart (no d1 upgrade on 10)", all(u["deployment_id"] != "d1" for u in plan(10, 9).body["plan"]["upgrades"]))
    # kill immediately after each acknowledged write, many cycles
    bad = 0
    for i in range(8):
        d = 10 + i
        r = release("libk", f"1.0.{i}", d, key=f"kill-{i}")
        s = scan("d1", d, [("libz", "1.1.0")], key=f"kills-{i}") if i % 2 else None
        restart_hard()
        r2 = release("libk", f"1.0.{i}", d, key=f"kill-{i}")
        dup = release("libk", f"1.0.{i}", d)
        if r.status != 201 or (r2.status, r2.body) != (r.status, r.body) or dup.code != "already_released":
            bad += 1
        if s is not None:
            dd = deployment("d1").body["deployment"]
            if dd["last_scan_day"] != d:
                bad += 1
    ok("acknowledged writes survive 8 immediate SIGKILLs", bad == 0, f"bad={bad}")
    ok("highest day survives kills", summary().body["day"] == 17)
    # kill during a concurrent write storm: every 201 must be durable
    import threading
    results = []
    stop = threading.Event()

    def writer(n):
        i = 0
        while not stop.is_set():
            ver = f"2.{n}.{i}"
            try:
                r = release("libw", ver, 20, key=f"storm-{n}-{i}", token=FEED)
                if r.status == 201:
                    results.append(ver)
            except Exception:
                pass
            i += 1

    ths = [threading.Thread(target=writer, args=(n,)) for n in range(8)]
    for th in ths:
        th.start()
    time.sleep(1.5)
    sh("docker", "kill", "-s", "KILL", NAME)
    stop.set()
    for th in ths:
        th.join()
    sh("docker", "start", NAME)
    wait_health(60)
    lost = [v for v in results if release("libw", v, 20).code != "already_released"]
    ok("every 201 acknowledged before SIGKILL storm is durable", not lost, f"acked={len(results)} lost={len(lost)}")


def timed(label, fn, budget=1.0):
    t = time.time()
    r = fn()
    dt = time.time() - t
    ok(f"perf {label} < {budget}s", dt < budget, f"{dt:.3f}s status={getattr(r,'status',None)}")
    return r


def perf():
    import random
    from concurrent.futures import ThreadPoolExecutor
    rnd = random.Random(11)
    teams = [{"team_id": f"t{i}", "token": f"tt{i}"} for i in range(20)]
    deps = [{"deployment_id": f"d{i:03d}", "team_id": f"t{i % 20}", "criticality": 1 + i % 5,
             "windows": [i % 7, (i + 3) % 7, (i + 5) % 7]} for i in range(300)]
    body = {"teams": teams, "deployments": deps, "feed_token": FEED, "scanner_token": SCAN, "ops_token": OPS}
    r = call("POST", "/_test/reset", body, timeout=10)
    ok("reset at max volume", r.status == 204)
    ecos = ["plain", "wren", "heron", "crane"]
    pools = {"plain": ["%d.%d.0" % (j // 10, j % 10) for j in range(30)],
             "wren": ["%d.%d.0" % (j // 10, j % 10) for j in range(30)],
             "heron": ["%d.%d" % (j // 10, j % 10) for j in range(30)],
             "crane": ["%d.%d" % (j // 10, j % 10) for j in range(30)]}
    pk = [(ecos[i % 4], f"pkg{i:03d}") for i in range(100)]
    byeco = {e: [p for (x, p) in pk if x == e] for e in ecos}
    worst = 0
    t0 = time.time()
    nreq = 0
    for (e, p) in pk:
        for j in range(30):
            others = [q for q in byeco[e] if q != p]
            rq = []
            if j % 3:
                for q in rnd.sample(others, 10 if j % 3 == 1 else rnd.randint(1, 9)):
                    a, b = sorted(rnd.sample(range(30), 2))
                    rq.append({"package": q, "range": {"introduced": pools[e][a] if rnd.random() < .8 else None,
                                                       "fixed": pools[e][b] if rnd.random() < .8 else None}})
            t = time.time()
            r = release(p, pools[e][j], 0, eco=e, requires=rq)
            worst = max(worst, time.time() - t)
            assert r.status == 201, r
            nreq += len(rq)
    ok("3000 releases (<=10 requirements each), worst latency <1s", worst < 1, f"worst={worst:.3f}s total={time.time()-t0:.1f}s requirements={nreq}")
    worst = 0
    day = 1
    for i in range(600):
        e, p = pk[i % 100]
        a, b = sorted(rnd.sample(range(30), 2))
        t = time.time()
        r = advisory(f"ADV{i:04d}", p, [{"introduced": pools[e][a], "fixed": pools[e][b]}], rnd.randint(0, 100), 1 + i // 20, eco=e)
        worst = max(worst, time.time() - t)
        assert r.status == 201, r
    ok("600 advisories, worst latency <1s", worst < 1, f"worst={worst:.3f}s")
    # history: 120 more days with scans of 30 packages, a plan now and then, changes, exploit flags
    worst_scan = 0
    worst_plan = 0
    plan_days = []
    n = 0
    for d in range(31, 180):
        if d == 31:
            batch = list(range(300))                 # every deployment scanned once on day 31
        else:
            batch = [(d * 7 + k) % 300 for k in range(3)]
        for di in batch:
            plist = rnd.sample(pk, 30)
            ents = [(e, p, pools[e][rnd.randint(0, 29)]) for (e, p) in plist]
            t = time.time()
            r = scan(f"d{di:03d}", d, ents)
            worst_scan = max(worst_scan, time.time() - t)
            assert r.status == 200, r
            n += 1
        if d % 9 == 0:
            r = call("POST", f"/advisories/ADV{(d * 3) % 600:04d}/exploited", {"day": d}, token=FEED, key=fresh_key())
        if d % 11 == 0:
            r = change(f"d{(d * 13) % 300:03d}", d, criticality=1 + d % 5)
            assert r.status == 200, r
        if d % 20 == 0:
            t = time.time()
            r = plan(d, 1000)
            worst_plan = max(worst_plan, time.time() - t)
            plan_days.append(d)
            assert r.status == 201, r
            print("INFO plan day", d, "upgrades", len(r.body["plan"]["upgrades"]), f"{time.time()-t:.3f}s", flush=True)
    ok(f"{n} scans x 30 packages across 150 days, worst latency <1s", worst_scan < 1, f"worst={worst_scan:.3f}s")
    ok("POST /plans slots=1000 at max volume, worst <1s", worst_plan < 1, f"worst={worst_plan:.3f}s")
    for slots in (1, 3, 17, 1000):
        d = 180 + slots % 7 + (0 if slots == 1 else 10 * (slots % 5 + 1))
        timed(f"POST /plans day {d} slots={slots}", lambda: plan(d, slots))
    hi = summary().body["day"]
    s = timed("GET /summary", summary)
    print("INFO summary", s.body, "highest", hi)
    timed("GET /exposures limit=500 (with via)", lambda: exposures(OPS, "?limit=500"))
    timed("GET /exposures filter by deployment", lambda: exposures(OPS, "?deployment_id=d007"))
    for D in (0, 31, 60, 100, 150, hi // 2, hi):
        timed(f"GET /summary?as_of={D}", lambda: summary(f"?as_of={D}"))
        timed(f"GET /exposures?limit=500&as_of={D}", lambda: exposures(OPS, f"?limit=500&as_of={D}"))
        timed(f"GET /deployments/d123?as_of={D}", lambda: deployment("d123", qs=f"?as_of={D}"))
    ok("as_of=highest equals live at max volume", summary(f"?as_of={hi}").raw == summary().raw and
       exposures(OPS, f"?limit=500&as_of={hi}").raw == exposures(OPS, "?limit=500").raw)
    r = call("GET", "/exposures?limit=500", token=OPS)
    ok("INFO exposure count", True, f"first page {len(r.body['exposures'])} has_more={r.body['has_more']} open={summary().body['open_exposures']}")
    # 50 concurrent reads (live and as_of), 50 concurrent first-plan calls for the same day
    t = time.time()
    lat = []

    def one(i):
        D = (i * 37) % (hi + 1)
        k = i % 4
        t1 = time.time()
        r = [lambda: exposures(OPS, f"?limit=500&as_of={D}"), lambda: summary(f"?as_of={D}"),
             lambda: deployment(f"d{(i * 7) % 300:03d}", qs=f"?as_of={D}"), lambda: exposures(OPS, "?limit=500")][k]()
        lat.append(time.time() - t1)
        return r
    with ThreadPoolExecutor(max_workers=50) as ex:
        rs = list(ex.map(one, range(400)))
    ok("400 reads (as_of, exposures with via) at 50 concurrency all 200", all(r.status == 200 for r in rs), f"{time.time()-t:.2f}s")
    ok("worst latency under 50 concurrency < 1s", max(lat) < 1.0, f"max={max(lat):.3f}s p95={sorted(lat)[int(len(lat)*.95)]:.3f}s")
    day = hi + 40
    t = time.time()
    plat = []

    def pl(i):
        t1 = time.time()
        r = plan(day, 1000, key=f"conc-plan-{i % 5}")
        plat.append(time.time() - t1)
        return r
    with ThreadPoolExecutor(max_workers=50) as ex:
        rs = list(ex.map(pl, range(50)))
    ok("50 concurrent POST /plans for one day: one 201, others replay or 409", sum(r.status == 201 for r in rs) >= 1 and
       all(r.status in (201, 409) for r in rs), f"{sorted(set(r.status for r in rs))}")
    ok("worst concurrent plan latency < 1s", max(plat) < 1.0, f"max={max(plat):.3f}s")
    r = timed("GET /_test/export at volume", lambda: call("GET", "/_test/export", timeout=10), 10)
    doc = r.raw
    print("INFO export bytes", len(doc))
    before = (summary().raw, exposures(OPS, "?limit=500").raw, summary(f"?as_of={hi // 2}").raw, exposures(OPS, f"?limit=500&as_of={hi // 2}").raw)
    timed("POST /_test/import at volume", lambda: call("POST", "/_test/import", raw_body=doc, timeout=10), 10)
    after = (summary().raw, exposures(OPS, "?limit=500").raw, summary(f"?as_of={hi // 2}").raw, exposures(OPS, f"?limit=500&as_of={hi // 2}").raw)
    ok("export/import at volume preserves live and as_of answers", before == after)
    timed("POST /_test/reset at volume", lambda: call("POST", "/_test/reset", body, timeout=10), 10)


try:
    main()
except BaseException as exc:  # an exception must never turn into a green exit code
    import traceback
    traceback.print_exc()
    FAILS.append(f"exception: {exc!r}")
finally:
    print("FAILS:", FAILS)
    sys.exit(1 if FAILS else 0)
