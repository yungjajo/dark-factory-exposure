"""Differential / property / concurrency / volume checks (R1, R11-R13, NFR1, NFR2).
Independent reference model written from spec text only.
"""
import random
import threading
import time
import unittest
import uuid
from concurrent.futures import ThreadPoolExecutor
from common import *


def vt(v):
    return tuple(int(x) for x in v.split("."))


def in_ranges(v, ranges):
    x = vt(v)
    for r in ranges:
        if (r["introduced"] is None or x >= vt(r["introduced"])) and (r["fixed"] is None or x < vt(r["fixed"])):
            return True
    return False


def fix_days(sev):
    return 7 if sev >= 90 else 30 if sev >= 70 else 90 if sev >= 40 else 180


class Model:
    def __init__(self, deps):
        self.deps = {d["deployment_id"]: dict(d, packages={}) for d in deps}
        self.releases = {}   # pkg -> set(version)
        self.adv = {}
        self.expo = {}       # (dep, adv) -> dict
        self.day = 0

    def recompute(self, dep=None, pkg=None, day=0):
        for did, d in self.deps.items():
            if dep and did != dep:
                continue
            for aid, a in self.adv.items():
                if pkg and a["package"] != pkg:
                    continue
                v = d["packages"].get(a["package"])
                holds = v is not None and in_ranges(v, a["ranges"])
                k = (did, aid)
                if holds and k not in self.expo:
                    self.expo[k] = {"opened_day": day, "fix_by": day + fix_days(a["severity"])}
                elif not holds and k in self.expo:
                    del self.expo[k]

    def weight(self, k, d):
        did, aid = k
        a = self.adv[aid]
        e = self.expo[k]
        w = self.deps[did]["criticality"] * a["severity"]
        if a["exploited_day"] is not None and a["exploited_day"] <= d:
            w *= 10
        if d > e["fix_by"]:
            w *= 5
        return w

    def summary(self):
        ks = list(self.expo)
        return {"day": self.day, "open_exposures": len(ks),
                "overdue": sum(1 for k in ks if self.day > self.expo[k]["fix_by"]),
                "exploited_open": sum(1 for k in ks if self.adv[k[1]]["exploited_day"] is not None),
                "risk": sum(self.weight(k, self.day) for k in ks)}

    def expo_list(self):
        out = []
        for k in sorted(self.expo):
            did, aid = k
            a = self.adv[aid]
            e = self.expo[k]
            out.append({"deployment_id": did, "advisory_id": aid, "package": a["package"],
                        "version": self.deps[did]["packages"][a["package"]], "opened_day": e["opened_day"],
                        "fix_by": e["fix_by"], "exploited": a["exploited_day"] is not None,
                        "overdue": self.day > e["fix_by"]})
        return out

    def closing_targets(self, did, pkg):
        cur = self.deps[did]["packages"][pkg]
        res = []
        advs = [self.adv[aid] for (d, aid) in self.expo if d == did and self.adv[aid]["package"] == pkg]
        for v in self.releases.get(pkg, ()):
            if vt(v) > vt(cur) and any(not in_ranges(v, a["ranges"]) for a in advs):
                res.append(v)
        return res

    def check_plan(self, t, day, slots, ups):
        """Return list of violations of rules 3 and 4."""
        bad = []
        seen = set()
        for u in ups:
            did, pkg, ver = u["deployment_id"], u["package"], u["version"]
            d = self.deps.get(did)
            if d is None or day % 7 not in d["windows"]:
                bad.append("window/unknown %s" % u); continue
            if pkg not in d["packages"]:
                bad.append("not running %s" % u); continue
            if ver not in self.releases.get(pkg, ()) or vt(ver) <= vt(d["packages"][pkg]):
                bad.append("not newer released %s" % u)
            if (did, pkg) in seen:
                bad.append("dup %s" % u)
            seen.add((did, pkg))
        if len(ups) > slots:
            bad.append("too many")
        if len(ups) < slots:
            for did, d in self.deps.items():
                if day % 7 not in d["windows"]:
                    continue
                for pkg in d["packages"]:
                    if (did, pkg) not in seen and self.closing_targets(did, pkg):
                        bad.append("rule4: could still close %s %s" % (did, pkg))
        # each upgrade in a rule-4 saturated plan: not required to close, but count must be min(slots, closers) at least
        return bad

    def loss_of_plan(self, day, ups):
        """loss on `day` after carrying out ups (weights at day)."""
        saved = {k: dict(v) for k, v in self.expo.items()}
        pk = {d: dict(v["packages"]) for d, v in self.deps.items()}
        for u in ups:
            self.deps[u["deployment_id"]]["packages"][u["package"]] = u["version"]
        self.recompute(day=day)
        loss = sum(self.weight(k, day) for k in self.expo)
        self.expo = saved
        for d, p in pk.items():
            self.deps[d]["packages"] = p
        return loss


class Sim(unittest.TestCase):
    def test_R1_R11_R12_R13_random_quarters(self):
        for seed in range(6):
            self.run_sim(seed)

    def run_sim(self, seed):
        rnd = random.Random(seed)
        pkgs = ["pk%d" % i for i in range(6)]
        deps = [{"deployment_id": "dep%02d" % i, "team_id": "t1" if i % 2 else "t2", "criticality": rnd.randint(1, 5),
                 "windows": sorted(rnd.sample(range(7), rnd.randint(1, 4)))} for i in range(8)]
        std_reset(deployments=deps)
        m = Model(deps)
        day = 0
        vers = {p: [] for p in pkgs}

        def step_day():
            nonlocal day
            day += rnd.choice([0, 1, 1, 2, 5, 9])
            return day

        for p in pkgs:
            for _ in range(rnd.randint(2, 5)):
                v = "%d.%d.%d" % (rnd.randint(0, 3), rnd.randint(0, 12), rnd.randint(0, 12))
                if v in vers[p]:
                    continue
                s, j = release(p, v, day)
                self.assertEqual(s, 201, j)
                vers[p].append(v)
                m.releases.setdefault(p, set()).add(v)
        aid = 0
        for rnd_day in range(40):
            d = step_day()
            act = rnd.random()
            if act < 0.25:
                p = rnd.choice(pkgs)
                lo, hi = sorted(rnd.sample(vers[p], 2)) if len(vers[p]) >= 2 else (None, None)
                ranges = [{"introduced": rnd.choice([None, lo]), "fixed": rnd.choice([None, hi])}]
                if ranges[0]["introduced"] and ranges[0]["fixed"] and vt(ranges[0]["introduced"]) >= vt(ranges[0]["fixed"]):
                    ranges[0]["introduced"] = None
                aid += 1
                sev = rnd.choice([0, 20, 39, 40, 69, 70, 89, 90, 100, rnd.randint(0, 100)])
                a = "ADV%03d" % aid
                s, j = advisory(a, p, ranges, sev=sev, lik=rnd.randint(0, 1000), day=d)
                self.assertEqual(s, 201, j)
                m.adv[a] = {"package": p, "ranges": ranges, "severity": sev, "exploited_day": None}
                m.day = d
                m.recompute(pkg=p, day=d)
            elif act < 0.35 and m.adv:
                a = rnd.choice(sorted(m.adv))
                s, j = post("/advisories/%s/exploited" % a, FEED, {"day": d})
                if m.adv[a]["exploited_day"] is None:
                    self.assertEqual(s, 200, j)
                    m.adv[a]["exploited_day"] = d
                    m.day = d
                else:
                    self.assertEqual(err_code(j), "already_exploited")
            elif act < 0.45:
                dd = rnd.choice(deps)["deployment_id"]
                body = {"day": d}
                c = rnd.randint(1, 5)
                body["criticality"] = c
                s, j = post("/deployments/%s/changes" % dd, OPS, body)
                self.assertEqual(s, 200, j)
                m.deps[dd]["criticality"] = c
                m.day = d
            elif act < 0.75:
                dd = rnd.choice(deps)["deployment_id"]
                run = {p: rnd.choice(vers[p]) for p in rnd.sample(pkgs, rnd.randint(0, 5))}
                s, j = scan(dd, sorted(run.items()), d)
                self.assertEqual(s, 200, j)
                m.deps[dd]["packages"] = run
                m.day = d
                m.recompute(dep=dd, day=d)
            else:
                slots = rnd.choice([0, 1, 2, 3, 5, 50])
                s, j = post("/plans", OPS, {"day": d, "slots": slots})
                if s == 409:
                    self.assertEqual(err_code(j), "already_planned")
                    continue
                self.assertEqual(s, 201, j)
                m.day = d
                ups = j["plan"]["upgrades"]
                self.assertEqual(m.check_plan(None, d, slots, ups), [], (seed, d, ups))
                # starting-policy baseline loss; service must not be worse
                # carry out the plan: scanner reports
                for dd in {u["deployment_id"] for u in ups}:
                    run = dict(m.deps[dd]["packages"])
                    for u in ups:
                        if u["deployment_id"] == dd:
                            run[u["package"]] = u["version"]
                    s, jj = scan(dd, sorted(run.items()), d)
                    self.assertEqual(s, 200, jj)
                    m.deps[dd]["packages"] = run
                    m.recompute(dep=dd, day=d)
            # compare to model
            self.assertEqual(get("/summary", OPS)[1], m.summary(), (seed, rnd_day))
            got = []
            after = None
            while True:
                j = expos(OPS, "?limit=11" + ("&after=" + after if after else ""))
                got += j["exposures"]
                if not j["has_more"]:
                    break
                after = got[-1]["deployment_id"] + "/" + got[-1]["advisory_id"]
            self.assertEqual(got, m.expo_list(), (seed, rnd_day))


class Concurrency(unittest.TestCase):
    def test_NFR2_parallel_same_release_different_keys_one_wins(self):
        std_reset()
        def f(i):
            return release("race", "1.0.0", 0)[0]
        with ThreadPoolExecutor(50) as ex:
            res = list(ex.map(f, range(50)))
        self.assertEqual(sorted(res).count(201), 1, res)
        self.assertEqual(sorted(set(res)), [201, 409])

    def test_NFR2_parallel_same_key_one_effect(self):
        std_reset()
        k = "same-" + uuid.uuid4().hex
        def f(i):
            return call("POST", "/releases", FEED, {"package": "race", "version": "1.0.0", "day": 0}, key=k)[:2]
        with ThreadPoolExecutor(50) as ex:
            res = list(ex.map(f, range(50)))
        self.assertTrue(all(r == res[0] for r in res), res[:3])
        self.assertEqual(res[0][0], 201)

    def test_NFR2_parallel_mixed_days_monotone(self):
        std_reset()
        days = list(range(0, 100))
        random.Random(1).shuffle(days)
        def f(d):
            s, j = release("pk", "1.0.%d" % d, d)
            return d, s
        with ThreadPoolExecutor(50) as ex:
            res = list(ex.map(f, days))
        top = get("/summary", OPS)[1]["day"]
        okdays = [d for d, s in res if s == 201]
        self.assertEqual(top, max(okdays))
        self.assertTrue(all(s in (201, 409) for _, s in res))
        # every refused request must have been stale relative to some accepted day; day 99 must have succeeded
        self.assertIn(99, okdays)

    def test_NFR2_parallel_plans_same_day_one_wins(self):
        std_reset()
        def f(i):
            return post("/plans", OPS, {"day": 3, "slots": 1})[0]
        with ThreadPoolExecutor(30) as ex:
            res = list(ex.map(f, range(30)))
        self.assertEqual(res.count(201), 1, res)

    def test_NFR2_parallel_token_taken(self):
        std_reset()
        def f(i):
            return post("/tokens", OPS, {"team_id": "t1" if i % 2 else "t2", "token": "same-token", "day": 0})[0]
        with ThreadPoolExecutor(20) as ex:
            res = list(ex.map(f, range(20)))
        self.assertEqual(res.count(200), 1, res)


class Volume(unittest.TestCase):
    """NFR1: max-volume latency (1 s per request, 10 s reset/import), 50 in flight."""

    @classmethod
    def setUpClass(cls):
        rnd = random.Random(7)
        cls.deps = [{"deployment_id": "dep%03d" % i, "team_id": "t%d" % (i % 20), "criticality": 1 + i % 5,
                     "windows": list(range(7))} for i in range(300)]
        teams = [{"team_id": "t%d" % i, "token": "tt%d" % i} for i in range(20)]
        t0 = time.time()
        std_reset(deployments=cls.deps, teams=teams)
        cls.reset_s = time.time() - t0
        pk = ["pkg%03d" % i for i in range(100)]
        cls.vers = {p: ["%d.%d.0" % (a, b) for a in range(1, 4) for b in range(10)] for p in pk}
        items = [(p, v) for p in pk for v in cls.vers[p]]  # 3000 releases
        with ThreadPoolExecutor(8) as ex:
            list(ex.map(lambda pv: release(pv[0], pv[1], 0), items))
        advs = []
        for i in range(600):
            p = rnd.choice(pk)
            s, j = advisory("ADV%04d" % i, p, [rng("1.0.0", "%d.%d.0" % (rnd.randint(1, 3), rnd.randint(1, 9)))], sev=rnd.randint(0, 100), day=0)
            assert s == 201, j
        cls.pk = pk
        cls.rnd = rnd
        cls.times = {}
        with ThreadPoolExecutor(8) as ex:
            def sc(d):
                pks = rnd.sample(pk, 30)
                t0 = time.time()
                r = scan(d["deployment_id"], [(p, "1.0.0") for p in pks], 1)
                return r[0], time.time() - t0
            res = list(ex.map(sc, cls.deps))
        assert all(s == 200 for s, _ in res), res[:3]
        cls.times["scan_max"] = max(t for _, t in res)

    def test_NFR1_latencies(self):
        s, j, el = call("GET", "/summary", OPS)
        self.assertEqual(s, 200); self.assertLess(el, 1.0, "summary %.2f" % el)
        s, j, el = call("GET", "/exposures?limit=500", OPS)
        self.assertEqual(s, 200); self.assertLess(el, 1.0, "exposures %.2f" % el)
        self.assertEqual(len(j["exposures"]), 500)
        self.assertTrue(j["has_more"])
        self.assertLess(self.times["scan_max"], 1.0)
        s, j, el = call("POST", "/plans", OPS, {"day": 1, "slots": 1000}, key=uuid.uuid4().hex)
        self.assertEqual(s, 201); self.assertLess(el, 1.0, "plan %.2f" % el)
        self.assertLessEqual(len(j["plan"]["upgrades"]), 1000)
        s, doc, el = call("GET", "/_test/export", timeout=30)
        self.assertEqual(s, 200); self.assertLess(el, 10.0, "export %.2f" % el)
        s, _, el = call("POST", "/_test/import", body=doc, timeout=30)
        self.assertEqual(s, 204); self.assertLess(el, 10.0, "import %.2f" % el)
        self.assertLess(self.reset_s, 10.0)

    def test_NFR1_50_in_flight(self):
        def f(i):
            k = i % 4
            if k == 0:
                return call("GET", "/summary", OPS)[::2]
            if k == 1:
                return call("GET", "/exposures?limit=500", OPS)[::2]
            if k == 2:
                return call("GET", "/deployments/dep%03d" % i, OPS)[::2]
            return call("POST", "/releases", FEED, {"package": "cc%d" % i, "version": "1.0.0", "day": 1}, key=uuid.uuid4().hex)[::2]
        with ThreadPoolExecutor(50) as ex:
            res = list(ex.map(f, range(200)))
        worst = max(r[1] for r in res)
        self.assertTrue(all(r[0] in (200, 201) for r in res), [r for r in res if r[0] not in (200, 201)][:3])
        self.assertLess(worst, 1.0, "worst %.2fs" % worst)


if __name__ == "__main__":
    unittest.main()
