"""Docker-level checks (Exposure stage 2): build, start with -e PORT, healthy <60s, limits, SIGKILL durability, perf at max volume.

usage: python docker_checks.py <path-to-stage-2-dir> <host-port> [<path-to-stage-1-dir-at-2eda75d> <host-port-2>]
Runs the unittest suites (+ stage-1 import when the stage-1 dir is given), SIGKILL durability and max-volume timings.
Prints PASS/FAIL lines; exit code 1 on any FAIL.
"""
import json
import os
import subprocess
import sys
import time

STAGE = sys.argv[1]
HPORT = int(sys.argv[2]) if len(sys.argv) > 2 else 18080
S1DIR = sys.argv[3] if len(sys.argv) > 3 else None
S1PORT = int(sys.argv[4]) if len(sys.argv) > 4 else 18081
os.environ["BASE_URL"] = f"http://127.0.0.1:{HPORT}"
sys.path.insert(0, os.path.dirname(__file__))
import lib  # noqa: E402
from lib import *  # noqa: E402,F401

NAME = f"rev-exposure-{os.getpid()}"
IMG = f"rev-exposure-img:{os.getpid()}"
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
    s1name = None
    if S1DIR:
        s1img = f"rev-exposure-s1-img:{os.getpid()}"
        s1name = f"rev-exposure-s1-{os.getpid()}"
        sh("docker", "build", "-t", s1img, S1DIR)
        sh("docker", "run", "-d", "--name", s1name, "-e", "PORT=8080", "-p", f"{S1PORT}:8080", s1img)
        env["STAGE1_URL"] = f"http://127.0.0.1:{S1PORT}"
        t = time.time()
        while time.time() - t < 60:
            try:
                if lib.call("GET", "/health", timeout=2, base=env["STAGE1_URL"]).status == 200:
                    break
            except Exception:
                pass
            time.sleep(0.3)
    try:
        for mod in ("test_versions", "test_ecosystems", "test_yanks_freezes", "test_plans", "test_import_stage1", "test_dashboard"):
            r = subprocess.run([sys.executable, "-B", "-m", "unittest", mod], cwd=here, env=env, capture_output=True, text=True)
            tail = (r.stderr.strip().splitlines() or [""])[-1]
            ok(f"suite {mod}", r.returncode == 0, tail)
            if r.returncode:
                print(r.stderr[-6000:])
    finally:
        if s1name:
            sh("docker", "rm", "-f", s1name, check=False)
            sh("docker", "rmi", "-f", s1img, check=False)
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
    before = {"s": summary().body, "e": exposures().body, "d": deployment("d1").body}
    t = restart_hard()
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
    rnd = random.Random(7)
    teams = [{"team_id": f"t{i}", "token": f"tt{i}"} for i in range(20)]
    deps = [{"deployment_id": f"d{i:03d}", "team_id": f"t{i % 20}", "criticality": 1 + i % 5,
             "windows": [i % 7, (i + 3) % 7]} for i in range(300)]
    r = call("POST", "/_test/reset", {"teams": teams, "deployments": deps, "feed_token": FEED,
                                      "scanner_token": SCAN, "ops_token": OPS}, timeout=10)
    ok("reset at max volume", r.status == 204)
    pk = [f"pkg{i:03d}" for i in range(100)]
    t0 = time.time()
    worst = 0
    ecoof = {p: ECOS[i % 4] for i, p in enumerate(pk)}
    for p in pk:
        for j in range(30):
            t = time.time()
            r = release(p, f"{j // 10}.{j % 10}.0", 0, eco=ecoof[p])
            worst = max(worst, time.time() - t)
            assert r.status == 201, r
    ok("3000 releases, worst latency <1s", worst < 1, f"worst={worst:.3f}s total={time.time()-t0:.1f}s")
    worst = 0
    t0 = time.time()
    for i in range(600):
        p = pk[i % 100]
        lo = f"{rnd.randint(0,1)}.{rnd.randint(0,4)}.0"
        hi = f"{rnd.randint(1,2)}.{rnd.randint(5,9)}.0"
        t = time.time()
        r = advisory(f"ADV{i:04d}", p, [{"introduced": lo, "fixed": hi}], rnd.randint(0, 100), 1, eco=ecoof[p])
        worst = max(worst, time.time() - t)
        assert r.status == 201, r
    ok("600 advisories (no exposures yet), worst latency <1s", worst < 1, f"worst={worst:.3f}s")
    worst = 0
    for i in range(300):
        pkgs = rnd.sample(pk, 30)
        t = time.time()
        r = scan(f"d{i:03d}", 2, [(ecoof[p], p, f"{rnd.randint(0,2)}.{rnd.randint(0,9)}.0") for p in pkgs])
        worst = max(worst, time.time() - t)
        assert r.status == 200, r
    ok("300 scans x 30 packages with 600 advisories, worst latency <1s", worst < 1, f"worst={worst:.3f}s")
    s = timed("GET /summary", summary)
    print("INFO summary", s.body)
    timed("GET /exposures limit=500", lambda: exposures(OPS, "?limit=500"))
    timed("GET /exposures default", lambda: exposures(OPS))
    timed("GET /exposures filter by deployment", lambda: exposures(OPS, "?deployment_id=d007"))
    worst = 0
    for i in range(20):
        r = call("POST", "/advisories/ADV0001/exploited", {"day": 3 + i}, token=FEED, key=fresh_key()) if i == 0 else None
    worst = 0
    for i in range(60):
        p = pk[i]
        t = time.time()
        r = yank(p, "2.9.0", 6, eco=ecoof[p])
        worst = max(worst, time.time() - t)
        assert r.status == 200, r
    for i in range(100):
        t = time.time()
        r = freeze(f"d{i * 3:03d}", 7 + i % 40, 8 + i % 40 + i % 5, 6)
        worst = max(worst, time.time() - t)
        assert r.status == 201, r
    ok("60 yanks + 100 freezes at volume, worst latency <1s", worst < 1, f"worst={worst:.3f}s")
    pr = timed("POST /plans slots=1000 at max volume", lambda: plan(7, 1000), 1.0)
    print("INFO plan upgrades:", len(pr.body["plan"]["upgrades"]) if pr.body else pr.raw[:200])
    for d in range(8, 40):
        r = timed(f"plan day {d} slots={ (d*37)%1001 }", lambda: plan(d, (d * 37) % 1001))
    # plan with 180 days worth of history
    for d in range(40, 181, 20):
        timed(f"plan day {d}", lambda: plan(d, 1000))
    r = timed("GET /_test/export at volume", lambda: call("GET", "/_test/export", timeout=10), 10)
    doc = r.raw
    print("INFO export bytes", len(doc))
    timed("POST /_test/import at volume", lambda: call("POST", "/_test/import", raw_body=doc, timeout=10), 10)
    timed("POST /_test/reset at volume", lambda: call("POST", "/_test/reset", {"teams": teams, "deployments": deps,
          "feed_token": FEED, "scanner_token": SCAN, "ops_token": OPS}, timeout=10), 10)
    # 50 concurrent in flight
    reset()
    from concurrent.futures import ThreadPoolExecutor
    release("libz", "1.0.0", 0)
    t = time.time()
    with ThreadPoolExecutor(max_workers=50) as ex:
        rs = list(ex.map(lambda i: summary(), range(500)))
    ok("500 summaries at 50 concurrency all 200", all(r.status == 200 for r in rs), f"{time.time()-t:.2f}s")


try:
    main()
finally:
    print("FAILS:", FAILS)
    sys.exit(1 if FAILS else 0)
