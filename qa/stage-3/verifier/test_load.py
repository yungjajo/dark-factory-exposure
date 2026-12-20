"""NFR: S1 §2 maximum volume (+ every release with 10 requirements), 50 concurrent, 1 s per request (10 s reset/import),
180 days; as_of reads, /exposures with via and POST /plans each < 1 s. Heavy: run only with the architect's slot.
LOAD=1 python -m unittest test_load     Test id L1."""
import json
import os
import random
import time
import unittest
from concurrent.futures import ThreadPoolExecutor
from common import *

ECOS = ["plain", "wren", "heron", "crane"]


def vers(eco, k):
    return {"plain": "1.%d.0" % k, "wren": "1.%d.0" % k if k % 5 else "1.%d.0-rc.1" % k,
            "heron": "1.%d" % k if k % 5 else "1.%drc1" % k, "crane": "1.%d" % k if k % 5 else "1.%d~rc1" % k}[eco]


@unittest.skipUnless(os.environ.get("LOAD"), "LOAD=1 not set")
class MaxVolume(unittest.TestCase):
    lat = {}

    def timed(self, name, *a, **k):
        s, j, el = call(*a, **k)
        self.lat.setdefault(name, []).append(el)
        return s, j, el

    def test_L1_max_volume_end_to_end(self):
        rnd = random.Random(7)
        teams = [{"team_id": "t%02d" % i, "token": "tok-t%02d" % i} for i in range(20)]
        deps = [{"deployment_id": "d%03d" % i, "team_id": "t%02d" % (i % 20), "criticality": 1 + i % 5,
                 "windows": sorted(rnd.sample(range(7), rnd.choice([3, 4, 5])))} for i in range(300)]
        body = {"teams": teams, "deployments": deps, "feed_token": FEED, "scanner_token": SCAN, "ops_token": OPS}
        s, j, el = call("POST", "/_test/reset", body=body, timeout=30)
        self.assertEqual(s, 204); self.assertLess(el, 10, "reset")
        pk = [(e, "pkg%02d" % i) for e in ECOS for i in range(25)]    # 100 packages
        NV = 30
        ex = ThreadPoolExecutor(50)
        req_for = {}
        for (e, p) in pk:
            others = [q for (ee, q) in pk if ee == e and q != p]
            for k in range(NV):
                rq = []
                for q in rnd.sample(others, 10):
                    lo = rnd.randint(0, NV - 3)
                    rq.append({"package": q, "range": {"introduced": vers(e, lo), "fixed": vers(e, rnd.randint(lo + 1, NV - 1))}})
                req_for[(e, p, k)] = rq

        def rel(a):
            (e, p), k = a
            s, j, el = self.timed("release10req", "POST", "/releases", FEED, {"ecosystem": e, "package": p, "version": vers(e, k), "day": 0, "requires": req_for[(e, p, k)]}, key=uniq())
            return s
        res = list(ex.map(rel, [(p, k) for p in pk for k in range(NV)]))
        self.assertEqual(res.count(201), 3000, [r for r in res if r != 201][:3])
        rc = []
        for i in range(600):
            a = rnd.randint(0, NV - 3)
            rc.append((a, rnd.randint(a + 1, NV - 1)))

        def adv(i):
            e, p = pk[i % 100]
            lo = rc[i]
            b = {"advisory_id": "A%03d" % i, "ecosystem": e, "package": p, "ranges": [{"introduced": vers(e, lo[0]), "fixed": vers(e, lo[1])}],
                 "severity": (i * 7) % 101, "likelihood": (i * 13) % 1001, "day": 0}
            return self.timed("advisory", "POST", "/advisories", FEED, b, key=uniq())[0]
        self.assertTrue(all(s == 201 for s in ex.map(adv, range(600))))
        run = {}

        def sc(d):
            ps = rnd.sample(pk, 30)
            run[d["deployment_id"]] = {p: rnd.randint(0, 8) for p in ps}
            b = {"day": 1, "packages": [{"ecosystem": e, "package": p, "version": vers(e, k)} for (e, p), k in run[d["deployment_id"]].items()]}
            return self.timed("scan30", "POST", "/deployments/%s/scans" % d["deployment_id"], SCAN, b, key=uniq())[0]
        self.assertTrue(all(s == 200 for s in ex.map(sc, deps)))
        live = {}
        worst_plan = 0
        for day in range(2, 181):
            s, j, el = self.timed("plan", "POST", "/plans", OPS, {"day": day, "slots": 1000 if day % 9 == 0 else 25}, key=uniq(), timeout=20)
            self.assertEqual(s, 201, (day, j))
            worst_plan = max(worst_plan, el)
            if day % 6 == 0:
                def carry(u):
                    d = u["deployment_id"]
                    run[d][(u["ecosystem"], u["package"])] = int(u["version"].split(".")[1].split("rc")[0].split("-")[0].split("~")[0])
                    return d
                for d in sorted(set(carry(u) for u in j["plan"]["upgrades"][:40])):
                    b = {"day": day, "packages": [{"ecosystem": e, "package": p, "version": vers(e, k)} for (e, p), k in run[d].items()]}
                    s2, jj, _ = self.timed("scan30", "POST", "/deployments/%s/scans" % d, SCAN, b, key=uniq())
                    self.assertEqual(s2, 200, jj)
            if day % 15 == 0:
                s2, jj, _ = self.timed("change", "POST", "/deployments/d%03d/changes" % day, OPS, {"day": day, "criticality": 1 + day % 5}, key=uniq())
                self.assertEqual(s2, 200)
            if day in (30, 90, 150):
                live[day] = rawcall(BASE, "GET", "/summary", OPS)[1], rawcall(BASE, "GET", "/exposures?limit=500", OPS)[1]
        # reads under 50-way concurrency: live (with via), as_of everywhere, team views, deployments
        def rd(i):
            d = rnd.randint(0, 180)
            kind = i % 6
            if kind == 0:
                return self.timed("summary_asof", "GET", "/summary?as_of=%d" % d, OPS)[0]
            if kind == 1:
                return self.timed("exposures500_asof", "GET", "/exposures?limit=500&as_of=%d&ecosystem=%s" % (d, ECOS[i % 4]), OPS)[0]
            if kind == 2:
                return self.timed("team_exposures_asof", "GET", "/exposures?limit=500&as_of=%d" % d, "tok-t%02d" % (i % 20))[0]
            if kind == 3:
                return self.timed("deployment_asof", "GET", "/deployments/d%03d?as_of=%d" % (rnd.randint(0, 299), d), OPS)[0]
            if kind == 4:
                return self.timed("exposures500_via", "GET", "/exposures?limit=500", OPS)[0]
            return self.timed("summary", "GET", "/summary", OPS)[0]
        self.assertTrue(all(s == 200 for s in ex.map(rd, range(600))))
        # I1 at volume: answers captured live on days 30/90/150 equal the as_of answers now
        for day, (sm, ex_) in live.items():
            self.assertEqual(rawcall(BASE, "GET", "/summary?as_of=%d" % day, OPS)[1], sm, day)
            self.assertEqual(rawcall(BASE, "GET", "/exposures?limit=500&as_of=%d" % day, OPS)[1], ex_, day)

        def plans_concurrent(i):
            return self.timed("plan_busy", "POST", "/plans", OPS, {"day": 181 + i, "slots": 1000 if i % 2 else 40}, key=uniq(), timeout=20)[0]
        # plans are state-changing and day-ordered; run them one after another while 50 readers hammer the service
        stop = [False]

        def hammer(i):
            n = 0
            while not stop[0]:
                self.timed("summary_asof_busy", "GET", "/summary?as_of=%d" % rnd.randint(0, 180), OPS)
                self.timed("exposures500_via_busy", "GET", "/exposures?limit=500", OPS)
                n += 1
            return n
        futs = [ex.submit(hammer, i) for i in range(48)]
        for i in range(6):
            self.assertEqual(plans_concurrent(i), 201)
        stop[0] = True
        for f in futs:
            f.result()
        s, j, el = self.timed("export", "GET", "/_test/export", timeout=30)
        self.assertEqual(s, 200); self.assertLess(el, 10, "export")
        doc = json.dumps(j).encode()
        before = [rawcall(BASE, "GET", p, OPS)[1] for p in ["/summary", "/deployments/d007", "/summary?as_of=60", "/exposures?limit=500&as_of=100"]]
        t = time.time()
        st, raw = rawcall(BASE, "POST", "/_test/import", None, doc, timeout=30)
        self.assertEqual(st, 204, raw[:200]); self.assertLess(time.time() - t, 10, "import")
        self.assertEqual([rawcall(BASE, "GET", p, OPS)[1] for p in ["/summary", "/deployments/d007", "/summary?as_of=60", "/exposures?limit=500&as_of=100"]], before)
        print("\nLATENCY (s) name: n / p50 / p95 / p99 / max   (export doc %.1f MB)" % (len(doc) / 1e6))
        bad = []
        for k, v in sorted(self.lat.items()):
            v = sorted(v)
            print("  %-24s %5d %.3f %.3f %.3f %.3f" % (k, len(v), v[len(v) // 2], v[max(0, int(len(v) * .95) - 1)], v[max(0, int(len(v) * .99) - 1)], v[-1]))
            if v[-1] >= 1.0:
                bad.append((k, v[-1]))
        self.assertEqual(bad, [], "requests exceeded the 1 s budget")


if __name__ == "__main__":
    unittest.main()
