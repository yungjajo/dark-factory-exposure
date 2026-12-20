"""NFR: S1 §2 maximum data volume, 50 concurrent, 1 s per request (10 s reset/import), 180 days.
Run explicitly: LOAD=1 python -m unittest test_load  (heavy; one at a time per D9)."""
import json
import os
import random
import threading
import time
import unittest
from concurrent.futures import ThreadPoolExecutor
from common import *
import planmodel as pm
import oracle


def vers(eco, k):
    return {"plain": "1.%d.0" % k, "wren": "1.%d.0" % k if k % 5 else "1.%d.0-rc.1" % k,
            "heron": "1.%d" % k if k % 5 else "1.%drc1" % k, "crane": "1.%d" % k if k % 5 else "1.%d~rc1" % k}[eco]


@unittest.skipUnless(os.environ.get("LOAD"), "LOAD=1 not set")
class MaxVolume(unittest.TestCase):
    lat = {}

    @classmethod
    def rec(cls, name, el):
        cls.lat.setdefault(name, []).append(el)

    def timed(self, name, *a, **k):
        s, j, el = call(*a, **k)
        self.rec(name, el)
        return s, j, el

    def test_L1_max_volume_end_to_end(self):
        rnd = random.Random(7)
        teams = [{"team_id": "t%02d" % i, "token": "tok-t%02d" % i} for i in range(20)]
        deps = [{"deployment_id": "d%03d" % i, "team_id": "t%02d" % (i % 20), "criticality": 1 + i % 5,
                 "windows": sorted(rnd.sample(range(7), rnd.choice([2, 3, 4])))} for i in range(300)]
        t0 = time.time()
        body = {"teams": teams, "deployments": deps, "feed_token": FEED, "scanner_token": SCAN, "ops_token": OPS}
        s, j, el = call("POST", "/_test/reset", body=body, timeout=30)
        self.assertEqual(s, 204); self.assertLess(el, 10, "reset")
        pk = [(e, "pkg%02d" % i) for e in pm.ECOS for i in range(25)]   # 100 packages
        NV = 30
        ex = ThreadPoolExecutor(50)

        def rel(a):
            (e, p), k = a
            s, j, el = self.timed("release", "POST", "/releases", FEED, {"ecosystem": e, "package": p, "version": vers(e, k), "day": 0}, key=uniq())
            return s, el
        res = list(ex.map(rel, [(p, k) for p in pk for k in range(NV)]))
        self.assertTrue(all(s == 201 for s, _ in res), [r for r in res if r[0] != 201][:3])   # 3000 releases
        self.assertEqual(len(res), 3000)

        def adv(i):
            e, p = pk[i % 100]
            lo = rnd_choice[i]
            body = {"advisory_id": "A%03d" % i, "ecosystem": e, "package": p,
                    "ranges": [{"introduced": vers(e, lo[0]), "fixed": vers(e, lo[1])}], "severity": (i * 7) % 101, "likelihood": (i * 13) % 1001, "day": 0}
            s, j, el = self.timed("advisory", "POST", "/advisories", FEED, body, key=uniq())
            return s
        rnd_choice = []
        for i in range(600):
            a = rnd.randint(0, NV - 3)
            rnd_choice.append((a, rnd.randint(a + 1, NV - 1)))
        self.assertTrue(all(s == 201 for s in ex.map(adv, range(600))))
        run = {}

        def sc(d):
            ps = rnd.sample(pk, 30)
            run[d["deployment_id"]] = {p: rnd.randint(0, 8) for p in ps}
            body = {"day": 1, "packages": [{"ecosystem": e, "package": p, "version": vers(e, k)} for (e, p), k in run[d["deployment_id"]].items()]}
            s, j, el = self.timed("scan30", "POST", "/deployments/%s/scans" % d["deployment_id"], SCAN, body, key=uniq())
            return s
        self.assertTrue(all(s == 200 for s in ex.map(sc, deps)))
        # reads under 50-way concurrency
        def rd(i):
            if i % 3 == 0:
                s, j, el = self.timed("summary", "GET", "/summary", OPS)
            elif i % 3 == 1:
                s, j, el = self.timed("exposures500", "GET", "/exposures?limit=500&ecosystem=" + pm.ECOS[i % 4], OPS)
            else:
                s, j, el = self.timed("team_exposures", "GET", "/exposures?limit=500", "tok-t%02d" % (i % 20))
            return s
        self.assertTrue(all(s == 200 for s in ex.map(rd, range(300))))
        # 180 days of plans; apply upgrades by scans on some days
        worst = 0
        for day in range(2, 181):
            s, j, el = self.timed("plan", "POST", "/plans", OPS, {"day": day, "slots": 1000 if day % 9 == 0 else 25}, key=uniq(), timeout=20)
            self.assertEqual(s, 201, (day, j))
            worst = max(worst, el)
            if day % 6 == 0:
                for u in j["plan"]["upgrades"][:40]:
                    d = u["deployment_id"]
                    key = (u["ecosystem"], u["package"])
                    # carry out: new version text
                    run[d][key] = int(u["version"].split(".")[1].split("rc")[0].split("-")[0].split("~")[0])
                    body = {"day": day, "packages": [{"ecosystem": e, "package": p, "version": vers(e, k)} for (e, p), k in run[d].items()]}
                    s2_, jj, el2 = self.timed("scan30", "POST", "/deployments/%s/scans" % d, SCAN, body, key=uniq())
                    self.assertEqual(s2_, 200, jj)
        s, j, el = self.timed("export", "GET", "/_test/export", timeout=30)
        self.assertEqual(s, 200); self.assertLess(el, 10, "export")
        doc = json.dumps(j).encode()
        before = [rawcall(BASE, "GET", p, OPS)[1] for p in ["/summary", "/deployments/d007"]]
        t = time.time()
        st, raw = rawcall(BASE, "POST", "/_test/import", None, doc, timeout=30)
        self.assertEqual(st, 204, raw[:200]); self.assertLess(time.time() - t, 10, "import")
        self.assertEqual([rawcall(BASE, "GET", p, OPS)[1] for p in ["/summary", "/deployments/d007"]], before)
        print("\nLATENCY (s) name: n / p50 / p99 / max")
        for k, v in sorted(self.lat.items()):
            v = sorted(v)
            print("  %-16s %5d %.3f %.3f %.3f" % (k, len(v), v[len(v) // 2], v[int(len(v) * .99) - 1], v[-1]))
            self.assertLess(v[-1], 1.0, "%s exceeded 1s per request" % k)


if __name__ == "__main__":
    unittest.main()
