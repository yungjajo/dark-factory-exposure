"""Docker-level checks (Exposure stage 4): build, start with -e PORT, healthy <60s, limits, SIGKILL durability, perf at max volume.

usage: python docker_checks.py <path-to-stage-4-dir> <host-port>
Runs the stage-4 reviewer unittest suites, SIGKILL durability (incl. `known` views) and max-volume timings (incl. amendments,
late scans, acceptances, `known` reads, 50 concurrent).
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

NAME = f"rev-s4-exposure-{os.getpid()}"
IMG = f"rev-s4-exposure-img:{os.getpid()}"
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
        if not os.environ.get("SKIP_SUITES"):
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
    for mod in ("test_validation4", "test_moments", "test_random4", "test_plans4", "test_import4"):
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
    R_ = lambda a, b: {"introduced": a, "fixed": b}
    assert advisory("A1", "libz", [R_("1.0.0", "1.2.0")], 75, 2, key="dur-a1").status == 201
    assert scan("d1", 5, [("libz", "1.0.0")], key="dur-s1").status == 200
    assert scan("d1", 9, [("libz", "1.2.0")], key="dur-s2").status == 200
    assert scan("d1", 12, [("libz", "1.0.0")], key="dur-s3").status == 200
    assert release("tick", "1.0.0", 20, key="dur-t1").status == 201
    late = scan("d1", 10, [("libz", "1.0.0")], key="dur-late")          # late: highest 20
    am = amend("A1", 21, severity=95, key="dur-am")
    fl = flag("A1", 22, since=6, key="dur-fl")
    ac = accept("d1", "A1", 60, 23, key="dur-ac")
    assert (late.status, am.status, fl.status, ac.status) == (200, 200, 200, 201), (late, am, fl, ac)
    assert release("tick", "2.0.0", 30, key="dur-t2").status == 201
    late2 = scan("d1", 18, [("libz", "1.1.0")], key="dur-late2")       # accepted after the day-30 request
    assert late2.status == 200, late2
    pairs = [(a, k) for a in (0, 5, 9, 10, 12, 18, 20, 25) for k in (a, 20, 22, 23, 30) if k >= a]
    def raw(): return [(call("GET", "/exposures" + q(as_of=a, known=k, limit=500), token=OPS).raw,
                        call("GET", "/summary" + q(as_of=a, known=k), token=OPS).raw) for a, k in pairs]
    before = raw()
    live = (summary().raw, exposures(OPS, "?limit=500").raw, deployment("d1").raw, get_adv("A1").raw)
    t = restart_hard()
    ok("restart after SIGKILL healthy <60s", t is not None, f"{t}")
    ok("`known` / as_of answers identical byte for byte after SIGKILL restart", before == raw())
    ok("live state identical after SIGKILL restart", live == (summary().raw, exposures(OPS, "?limit=500").raw, deployment("d1").raw, get_adv("A1").raw))
    for key, r0, f in (("dur-late", late, lambda: scan("d1", 10, [("libz", "1.0.0")], key="dur-late")),
                       ("dur-am", am, lambda: amend("A1", 21, severity=95, key="dur-am")),
                       ("dur-fl", fl, lambda: flag("A1", 22, since=6, key="dur-fl")),
                       ("dur-ac", ac, lambda: accept("d1", "A1", 60, 23, key="dur-ac"))):
        r1 = f()
        ok(f"replay {key} after restart is the first answer", (r1.status, r1.raw) == (r0.status, r0.raw))
    ok("stale threshold survives restart (30-14=16)", scan("d1", 15, []).code == "stale_time" and scan("d1", 16, [("libz", "1.0.0")]).status == 200)
    ok("withdrawal survives restart", withdraw("A1", 31, key="dur-wd").status == 200)
    before2 = raw()
    restart_hard()
    ok("known views identical after a second SIGKILL (post withdrawal)", before2 == raw())
    ok("withdrawn advisory 409 after restart", amend("A1", 32, severity=1).code == "withdrawn")
    # kill immediately after each acknowledged write
    bad = 0
    base_day = 40
    for i in range(8):
        d = base_day + i
        r = release("libk", f"1.0.{i}", d, key=f"kill-{i}")
        s_ = scan("d1", d - (i % 3), [("libz", "1.1.0")], key=f"kills-{i}")
        restart_hard()
        r2 = release("libk", f"1.0.{i}", d, key=f"kill-{i}")
        s2 = scan("d1", d - (i % 3), [("libz", "1.1.0")], key=f"kills-{i}")
        if (r.status, r.raw) != (r2.status, r2.raw) or (s_.status, s_.raw) != (s2.status, s2.raw):
            bad += 1
    ok("acknowledged writes (incl. late scans) survive 8 immediate SIGKILLs", bad == 0, f"bad={bad}")
    ok("highest day survives kills", summary().body["day"] == base_day + 7)
    import threading
    results = []
    stop = threading.Event()

    def writer(n):
        i = 0
        while not stop.is_set():
            ver = f"2.{n}.{i}"
            try:
                r = release("libw", ver, 60, key=f"storm-{n}-{i}", token=FEED)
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
    lost = [v for v in results if release("libw", v, 60).code != "already_released"]
    ok("every 201 acknowledged before SIGKILL storm is durable", not lost, f"acked={len(results)} lost={len(lost)}")


def timed(label, fn, budget=1.0):
    t = time.time()
    r = fn()
    dt = time.time() - t
    ok(f"perf {label} < {budget}s", dt < budget, f"{dt:.3f}s status={getattr(r,'status',None)}")
    return r


def f2_probe(hi, rnd):
    """Late scans were accepted on all deployments in groups separated by later-day requests; read 72 distinct cold
    (as_of, known) pairs, exposures limit=500 and summary, one client, then (F2_CONC=1) the same with 49 in flight."""
    from concurrent.futures import ThreadPoolExecutor
    ks = sorted({hi - j for j in range(0, 8)})
    pairs = [(a, k) for k in ks for a in range(max(0, k - 11), k + 1)]
    rnd.shuffle(pairs)
    pairs = pairs[:72]
    worst = 0
    tot = 0
    lat = []
    for a, k in pairs:
        t = time.time()
        r = exposures(OPS, q(limit=500, as_of=a, known=k))
        assert r.status == 200, r
        lat.append(time.time() - t)
        t = time.time()
        r = summary(q(as_of=a, known=k))
        assert r.status == 200, r
        lat.append(time.time() - t)
    lat.sort()
    print("INFO F2 solo: n=%d total=%.2fs p50=%.3f p95=%.3f max=%.3f" % (len(lat), sum(lat), lat[len(lat) // 2], lat[int(len(lat) * .95)], lat[-1]), flush=True)
    ok("F2 probe solo: every first cold read <1s", lat[-1] < 1, f"max={lat[-1]:.3f}s")
    if os.environ.get("F2_CONC"):
        pairs2 = [(a, k) for k in ks for a in range(max(0, k - 13), k + 1)]
        rnd.shuffle(pairs2)
        pairs2 = [x for x in pairs2 if x not in set(pairs)][:72]
        def one(i):
            a, k = pairs2[i % len(pairs2)]
            t = time.time()
            r = (exposures(OPS, q(limit=500, as_of=a, known=k)) if i % 2 else summary(q(as_of=a, known=k)))
            return r.status, time.time() - t
        with ThreadPoolExecutor(49) as ex:
            rs = list(ex.map(one, range(72 * 2)))
        ts = sorted(x[1] for x in rs)
        print("INFO F2 49 in flight: n=%d p50=%.3f p95=%.3f max=%.3f" % (len(ts), ts[len(ts) // 2], ts[int(len(ts) * .95)], ts[-1]), flush=True)
        ok("F2 probe 49 in flight: all 200", all(x[0] == 200 for x in rs))
        ok("F2 probe 49 in flight: max <1s", ts[-1] < 1, f"max={ts[-1]:.3f}s")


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
            others = [x_ for x_ in byeco[e] if x_ != p]
            rq = []
            if j % 3:
                for qn in rnd.sample(others, 10 if j % 3 == 1 else rnd.randint(1, 9)):
                    a, b = sorted(rnd.sample(range(30), 2))
                    rq.append({"package": qn, "range": {"introduced": pools[e][a] if rnd.random() < .8 else None,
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
    # ---- stage 4 at volume: amendments, since flags, acceptances, late scans, known reads
    cur = summary().body["day"]
    worst_am = worst_ac = worst_late = 0
    n_am = n_ac = n_late = 0
    for i in range(1200):
        aid = f"ADV{(i * 7) % 600:04d}"
        e, p = pk[((i * 7) % 600) % 100]
        a_, b_ = sorted(rnd.sample(range(30), 2))
        t = time.time()
        r = amend(aid, cur + i // 400, ranges=[{"introduced": pools[e][a_], "fixed": pools[e][b_]}], severity=rnd.randint(0, 100))
        worst_am = max(worst_am, time.time() - t)
        assert r.status in (200,), r
        n_am += 1
    cur = summary().body["day"]
    ok(f"{n_am} amendments, worst latency <1s", worst_am < 1, f"worst={worst_am:.3f}s")
    f2 = bool(os.environ.get("F2_ONLY"))
    hi_now = cur
    for i in range(300):                                   # late scans (up to 14 days back), 30 packages
        plist = rnd.sample(pk, 30)
        ents = [(e, p, pools[e][rnd.randint(0, 29)]) for (e, p) in plist]
        if f2 and i and i % 50 == 0:                       # F2 shape: a later-day request between groups of late scans
            hi_now += 1
            r0 = scan(f"d{(i * 11 + 1) % 300:03d}", hi_now, ents)
            assert r0.status == 200, r0
        t = time.time()
        r = scan(f"d{(i * 11) % 300:03d}", (hi_now if f2 else cur) - rnd.randint(0, 14), ents)
        worst_late = max(worst_late, time.time() - t)
        assert r.status == 200, r
        n_late += 1
    ok(f"{n_late} late scans x 30 packages, worst latency <1s", worst_late < 1, f"worst={worst_late:.3f}s")
    if f2:
        f2_probe(hi_now, rnd)
        return
    for i in range(50):
        r = call("POST", f"/advisories/ADV{(i * 5 + 1) % 600:04d}/exploited", {"day": cur, "since": max(0, cur - 20 - i)}, token=FEED, key=fresh_key())
    open_pairs, after = [], None
    while len(open_pairs) < 2000:
        r = exposures(OPS, "?limit=500" + (f"&after={after}" if after else ""))
        open_pairs += [(x["deployment_id"], x["advisory_id"]) for x in r.body["exposures"]]
        if not r.body["has_more"]:
            break
        after = open_pairs[-1][0] + "/" + open_pairs[-1][1]
    for dep, aid in open_pairs[:2000]:
        t = time.time()
        r = accept(dep, aid, cur + 40, cur)
        worst_ac = max(worst_ac, time.time() - t)
        assert r.status in (201, 409), r
        n_ac += r.status == 201
    ok(f"{n_ac} acceptances, worst latency <1s", worst_ac < 1, f"worst={worst_ac:.3f}s")
    hi = summary().body["day"]
    for ao, kn in ((hi // 3, hi // 2), (0, hi - 1), (hi // 2, hi), (hi - 2, hi - 1), (hi - 1, hi - 1), (31, 120), (cur - 5, cur)):
        timed(f"GET /exposures?limit=500&as_of={ao}&known={kn} (cold)", lambda: exposures(OPS, q(limit=500, as_of=ao, known=kn)))
        timed(f"GET /summary?as_of={ao}&known={kn} (cold)", lambda: summary(q(as_of=ao, known=kn)))
        timed(f"GET /exposures?limit=500&as_of={ao}&known={kn} (warm)", lambda: exposures(OPS, q(limit=500, as_of=ao, known=kn)))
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
        K = D + (i * 13) % (hi - D + 1)
        k = i % 6
        t1 = time.time()
        r = [lambda: exposures(OPS, f"?limit=500&as_of={D}"), lambda: summary(f"?as_of={D}"),
             lambda: deployment(f"d{(i * 7) % 300:03d}", qs=f"?as_of={D}"), lambda: exposures(OPS, "?limit=500"),
             lambda: exposures(OPS, q(limit=500, as_of=D, known=K)), lambda: summary(q(as_of=D, known=K))][k]()
        lat.append(time.time() - t1)
        return r
    with ThreadPoolExecutor(max_workers=50) as ex:
        rs = list(ex.map(one, range(600)))
    ok("600 reads (as_of, known, exposures with via) at 50 concurrency all 200", all(r.status == 200 for r in rs), f"{time.time()-t:.2f}s")
    ok("worst latency under 50 concurrency < 1s", max(lat) < 1.0, f"max={max(lat):.3f}s p95={sorted(lat)[int(len(lat)*.95)]:.3f}s")
    hi = summary().body["day"]
    wl = []

    def mixed(i):
        t1 = time.time()
        k = i % 4
        if k == 0:
            r = scan(f"d{(i * 17) % 300:03d}", hi - (i % 15), [], key=f"mx-{i}")
        elif k == 1:
            r = amend(f"ADV{(i * 3) % 600:04d}", hi, severity=i % 101, key=f"mx-{i}")
        elif k == 2:
            r = exposures(OPS, q(limit=500, as_of=hi // 2, known=hi - (i % 5)))
        else:
            r = summary(q(as_of=hi - 1, known=hi))
        wl.append(time.time() - t1)
        return r
    with ThreadPoolExecutor(max_workers=50) as ex:
        rs = list(ex.map(mixed, range(300)))
    ok("300 mixed writes (late scans, amendments) and known reads at 50 concurrency: no 5xx", all(r.status < 500 for r in rs),
       f"{sorted(set(r.status for r in rs))}")
    ok("mixed concurrency worst latency < 1s", max(wl) < 1.0, f"max={max(wl):.3f}s")
    hi = summary().body["day"]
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
    if os.environ.get("NATIVE"):
        perf()          # native single-client F2 probe against BASE_URL (no docker)
    else:
        main()
except BaseException as exc:  # an exception must never turn into a green exit code
    import traceback
    traceback.print_exc()
    FAILS.append(f"exception: {exc!r}")
finally:
    print("FAILS:", FAILS)
    sys.exit(1 if FAILS else 0)
