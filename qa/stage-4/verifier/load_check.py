#!/usr/bin/env python3
"""Verifier W2: max-volume 50-way load with a light client (50 separate worker processes, one connection each).
Usage: python load_check.py --app-dir <stage-4> --scratch <dir>
Builds max volume (20 teams, 300 deployments x 30 packages, 100 packages, 3000 releases, 600 advisories, ~150 days,
amendments, flags with since, late scans, acceptances), then per endpoint class: 1 client alone, and 50 in flight.
"""
import argparse, json, multiprocessing as mp, os, random, socket, subprocess, sys, tempfile, time, http.client, shutil

FEED, SCAN, OPS = "ftok", "stok", "otok"


def conn(port):
    return http.client.HTTPConnection("127.0.0.1", port, timeout=30)


class C:
    def __init__(self, port):
        self.port = port; self.c = conn(port); self.n = 0

    def req(self, method, path, body=None, token=OPS, key=None):
        h = {"Authorization": "Bearer " + token}
        data = None
        if body is not None:
            data = json.dumps(body).encode(); h["Content-Type"] = "application/json"
        if key: h["Idempotency-Key"] = key
        t = time.perf_counter()
        for a in range(2):
            try:
                self.c.request(method, path, body=data, headers=h)
                r = self.c.getresponse(); b = r.read()
                break
            except (OSError, http.client.HTTPException):
                self.c.close(); self.c = conn(self.port)
                if a: raise
        return r.status, b, time.perf_counter() - t


def worker(port, cls, widx, items, barrier, q):
    c = C(port); lat = []; bad = 0; codes = {}
    barrier.wait()
    for i, (m, p, b, tok) in enumerate(items):
        key = "w%d-%s-%d-%s" % (widx, cls, i, os.getpid()) if m == "POST" else None
        st, body_, dt = c.req(m, p, b, tok, key)
        lat.append(dt)
        if st >= 300:
            bad += 1
            try: ec = json.loads(body_)["error"]["code"]
            except Exception: ec = "?"
            codes[(st, ec)] = codes.get((st, ec), 0) + 1
    q.put((cls, lat, bad, codes))


def pct(v, p):
    v = sorted(v); return v[min(len(v) - 1, int(round(p * (len(v) - 1))))]


def rss(pid):
    out = subprocess.run(["tasklist", "/FI", "PID eq %d" % pid, "/FO", "CSV", "/NH"], capture_output=True).stdout.decode("cp1250","replace")
    try: return out.strip().split('","')[-1].strip('"')
    except Exception: return out


def run_class(port, cls, per_worker_items, nworkers):
    ctx = mp.get_context("spawn")
    barrier = ctx.Barrier(nworkers); q = ctx.Queue()
    ps = [ctx.Process(target=worker, args=(port, cls, w, per_worker_items[w], barrier, q)) for w in range(nworkers)]
    for p in ps: p.start()
    res = [q.get() for _ in ps]
    for p in ps: p.join()
    lat = [x for r in res for x in r[1]]; bad = sum(r[2] for r in res)
    tot = {}
    for r in res:
        for k, v in r[3].items(): tot[k] = tot.get(k, 0) + v
    if tot: print("   non-2xx breakdown (%s):" % cls, {"%s %s" % k: v for k, v in tot.items()})
    return lat, bad


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--app-dir", required=True); ap.add_argument("--scratch", required=True)
    ap.add_argument("--seed", type=int, default=7)
    a = ap.parse_args()
    rnd = random.Random(a.seed)
    tmp = tempfile.mkdtemp(prefix="verifier-load-", dir=a.scratch)
    s = socket.socket(); s.bind(("127.0.0.1", 0)); port = s.getsockname()[1]; s.close()
    env = dict(os.environ, PORT=str(port), DATA_DIR=os.path.join(tmp, "data"))
    t0 = time.perf_counter()
    proc = subprocess.Popen([sys.executable, "-B", "-m", "app"], cwd=a.app_dir, env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    c = C(port)
    while True:
        try:
            if c.req("GET", "/health")[0] == 200: break
        except Exception: time.sleep(0.05)
    print("start_to_healthy_s=%.2f" % (time.perf_counter() - t0))
    try:
        teams = ["t%d" % i for i in range(20)]
        deps = ["d%03d" % i for i in range(300)]
        body = {"teams": [{"team_id": t, "token": "tk-" + t} for t in teams],
                "deployments": [{"deployment_id": d, "team_id": teams[i % 20], "criticality": 1 + i % 5, "windows": [i % 7, (i + 3) % 7]} for i, d in enumerate(deps)],
                "feed_token": FEED, "scanner_token": SCAN, "ops_token": OPS}
        assert c.req("POST", "/_test/reset", body)[0] == 204
        n = [0]
        def post(path, b, tok):
            n[0] += 1
            st, r, _ = c.req("POST", path, b, tok, "setup-%d" % n[0])
            if st >= 300: raise RuntimeError((path, st, r[:200]))
            return r
        pk = ["pkg%02d" % i for i in range(100)]
        vers = ["1.%d.0" % i for i in range(30)]
        for p in pk:
            for v in vers: post("/releases", {"package": p, "version": v, "day": 0}, FEED)
        print("releases 3000 done")
        adv = []
        H = 150
        for day in range(0, H):
            for _ in range(4):
                if len(adv) < 600 and rnd.random() < 0.9 or (day == 0 and len(adv) < 10):
                    aid = "A%03d" % len(adv); p = rnd.choice(pk); i = rnd.randrange(0, 25)
                    post("/advisories", {"advisory_id": aid, "package": p, "ranges": [{"introduced": "1.%d.0" % i, "fixed": "1.%d.0" % (i + rnd.randint(1, 5))}],
                                         "severity": rnd.choice([20, 55, 75, 95]), "likelihood": 100, "day": day}, FEED); adv.append((aid, p))
            for j, d in enumerate(deps):
                if (j + day) % 6 == 0:
                    sel = rnd.sample(pk, 30)
                    post("/deployments/%s/scans" % d, {"day": day, "packages": [{"package": p, "version": rnd.choice(vers[:28])} for p in sel]}, SCAN)
            if day % 20 == 5 and adv:
                a1 = rnd.choice(adv)[0]
                post("/advisories/%s/amendments" % a1, {"day": day, "severity": rnd.choice([30, 80, 92])}, FEED)
            if day % 25 == 10 and adv:
                a1 = rnd.choice(adv)[0]
                try: post("/advisories/%s/exploited" % a1, {"day": day, "since": rnd.randint(0, day)}, FEED)
                except RuntimeError: pass
        print("setup done: advisories=%d highest=%d requests=%d" % (len(adv), H - 1, n[0]))
        hi = int(json.loads(c.req("GET", "/summary")[1])["day"])
        print("rss_after_setup=%s" % rss(proc.pid))
        exps = json.loads(c.req("GET", "/exposures?limit=500")[1])
        print("live exposures page=%d has_more=%s" % (len(exps["exposures"]), exps["has_more"]))
        open_pairs = []
        after = None
        while True:
            r = json.loads(c.req("GET", "/exposures?limit=500" + ("&after=" + after if after else ""))[1])
            open_pairs += [(e["deployment_id"], e["advisory_id"]) for e in r["exposures"]]
            if not r["has_more"] or len(open_pairs) > 3000: break
            e = r["exposures"][-1]; after = "%s/%s" % (e["deployment_id"], e["advisory_id"])
        print("open exposures sampled=%d" % len(open_pairs))
        rnd.shuffle(open_pairs)
        allpairs = [(x, k) for k in range(0, hi) for x in range(0, k + 1)]
        rnd.shuffle(allpairs)

        def qs(pr): return "as_of=%d&known=%d" % pr
        def reads(kind, w, cnt, base):
            out = []
            for i in range(cnt):
                if kind == "live":
                    out.append(("GET", "/exposures?limit=500" if i % 2 == 0 else "/summary", None, OPS))
                elif kind == "asof":
                    d = rnd.randrange(0, hi + 1)
                    out.append(("GET", "/exposures?limit=500&as_of=%d" % d if i % 2 == 0 else "/summary?as_of=%d" % d, None, OPS))
                elif kind == "known_cold":
                    pr = allpairs[base + w * cnt + i]
                    out.append(("GET", ("/exposures?limit=500&" if i % 2 == 0 else "/summary?") + qs(pr), None, OPS))
                elif kind == "known_warm":
                    pr = allpairs[i % 4]
                    out.append(("GET", ("/exposures?limit=500&" if i % 2 == 0 else "/summary?") + qs(pr), None, OPS))
            return out
        def late(w, cnt):
            out = []
            for i in range(cnt):
                d = deps[(w * cnt + i) % 300]
                out.append(("POST", "/deployments/%s/scans" % d, {"day": hi - rnd.randint(0, 14), "packages": [{"package": p, "version": rnd.choice(vers[:28])} for p in rnd.sample(pk, 30)]}, SCAN))
            return out
        def amend(w, cnt):
            return [("POST", "/advisories/%s/amendments" % adv[(w * cnt + i) % len(adv)][0], {"day": hi, "severity": rnd.choice([30, 80, 92]), "ranges": [{"introduced": "1.2.0", "fixed": "1.%d.0" % rnd.randint(4, 9)}]}, FEED) for i in range(cnt)]
        def accept(w, cnt):
            return [("POST", "/acceptances", {"deployment_id": op[0], "advisory_id": op[1], "until": hi + 30, "day": hi}, OPS)
                    for op in [open_pairs[(w * cnt + i) % len(open_pairs)] for i in range(cnt)]]
        results = []
        def record(name, nw, lat, bad):
            results.append((name, nw, len(lat), pct(lat, .5), pct(lat, .95), pct(lat, .99), max(lat), bad))
            print("%-26s workers=%2d n=%4d p50=%.3f p95=%.3f p99=%.3f max=%.3f non2xx=%d" % results[-1], flush=True)
        nxt = [0]
        for cls in ["live", "asof", "known_cold", "known_warm"]:
            for nw, cnt in ((1, 60), (50, 8)):
                if cls == "known_cold": base = nxt[0]; nxt[0] += nw * cnt
                else: base = 0
                items = [reads(cls, w, cnt, base) for w in range(nw)]
                lat, bad = run_class(port, cls, items, nw); record(cls, nw, lat, bad)
        for cls, fn in (("acceptance", accept), ("late_scan", late), ("amendment", amend)):
            for nw, cnt in ((1, 60), (50, 6)):
                items = [fn(w + (0 if nw > 1 else 60), cnt) for w in range(nw)]
                lat, bad = run_class(port, cls, items, nw); record(cls, nw, lat, bad)
        # mixed 50 in flight
        mixed = []
        for w in range(50):
            it = []
            for i in range(8):
                k = rnd.choice(["live", "asof", "known_cold", "late", "amend", "acc"])
                if k in ("live", "asof"): it += reads(k, w, 1, 0)
                elif k == "known_cold": it += reads(k, w, 1, nxt[0] + w * 8 + i) if False else [("GET", "/exposures?limit=500&" + qs(allpairs[nxt[0] + w * 8 + i]), None, OPS)]
                elif k == "late": it += late(w * 8 + i, 1)
                elif k == "amend": it += amend(w * 8 + i + 100, 1)
                else: it += accept(w * 8 + i + 100, 1)
            mixed.append(it)
        lat, bad = run_class(port, "mixed", mixed, 50); record("mixed", 50, lat, bad)
        # known view that must DROP late scans on all 300 deployments (F2 probe)
        K = hi
        post("/releases", {"package": "pkg00", "version": "9.%d.0" % rnd.randrange(10 ** 6), "day": K + 1}, FEED)
        for j, d in enumerate(deps):
            post("/deployments/%s/scans" % d, {"day": K - rnd.randint(0, 10), "packages": [{"package": p, "version": rnd.choice(vers[:28])} for p in rnd.sample(pk, 30)]}, SCAN)
        hi = K + 1
        kp = [(ao, kn) for kn in range(K, K - 6, -1) for ao in range(kn, max(kn - 12, -1), -1)]
        rnd.shuffle(kp)
        items = []
        for w in range(50):
            it = []
            for i in range(8):
                pr = kp[(w * 8 + i) % len(kp)]
                it.append(("GET", ("/exposures?limit=500&" if i % 2 == 0 else "/summary?") + qs(pr), None, OPS))
            items.append(it)
        print("known-after-late-scan pairs available:", len(kp))
        lat, bad = run_class(port, "known_dropping_late", [items[0]], 1); record("known_drop_late_solo", 1, lat, bad)
        lat, bad = run_class(port, "known_dropping_late", items[1:], 49); record("known_drop_late", 49, lat, bad)
        # plans: unique days >= highest
        for nw, base in ((1, hi), (25, hi + 5)):
            items = [[("POST", "/plans", {"day": base + w, "slots": 50}, OPS)] for w in range(nw)]
            if nw == 1: items = [[("POST", "/plans", {"day": base + j, "slots": 50}, OPS) for j in range(5)]]
            lat, bad = run_class(port, "plan", items, nw); record("plan", nw, lat, bad)
        print("rss_end=%s" % rss(proc.pid))
        bad = [r for r in results if r[6] > 1.0 or r[7]]
        print("OVER_1S_OR_ERRORS:" if bad else "ALL_UNDER_1S_NO_ERRORS", bad)
    finally:
        proc.kill(); proc.wait(); shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    mp.freeze_support(); main()
