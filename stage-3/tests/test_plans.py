"""Plans: rules 3 and 4 plus an independent, naive implementation of the section 14 policy."""
import random
import unittest

from support import Svc, TOK


def vt(s):
    return tuple(int(x) for x in s.split("."))


def inside(ranges, v):
    for r in ranges:
        lo = vt(r["introduced"]) if r["introduced"] else None
        hi = vt(r["fixed"]) if r["fixed"] else None
        if (lo is None or vt(v) >= lo) and (hi is None or vt(v) < hi):
            return True
    return False


def sla(sev):
    return 7 if sev >= 90 else 30 if sev >= 70 else 90 if sev >= 40 else 180


class Model(object):
    """Naive re-statement of the spec used only as an oracle."""

    def __init__(self):
        self.releases = {}   # pkg -> set(version)
        self.advs = {}       # id -> dict
        self.deps = {}       # id -> dict(crit, windows, pk)
        self.expo = {}       # (dep, adv) -> fix_by

    def holds(self, dep, adv):
        v = self.deps[dep]["pk"].get(self.advs[adv]["package"])
        return v is not None and inside(self.advs[adv]["ranges"], v)

    def refresh(self, day, only_dep=None, only_adv=None):
        for d in self.deps:
            for a in self.advs:
                if only_dep not in (None, d) or only_adv not in (None, a):
                    continue
                h = self.holds(d, a)
                if h and (d, a) not in self.expo:
                    self.expo[(d, a)] = day + sla(self.advs[a]["severity"])
                if not h and (d, a) in self.expo:
                    del self.expo[(d, a)]

    def weight(self, d, a, day):
        w = self.deps[d]["crit"] * self.advs[a]["severity"]
        ex = self.advs[a].get("exploited_day")
        if ex is not None and ex <= day:
            w *= 10
        if day > self.expo[(d, a)]:
            w *= 5
        return w

    def baseline(self, day, slots):
        cand = []
        for (d, a) in self.expo:
            if day % 7 not in self.deps[d]["windows"]:
                continue
            adv = self.advs[a]
            cur = self.deps[d]["pk"][adv["package"]]
            newer = sorted(vt(v) for v in self.releases[adv["package"]] if vt(v) > vt(cur) and not inside(adv["ranges"], v))
            if newer:
                cand.append((-self.weight(d, a, day), d, a, ".".join(map(str, newer[0]))))
        cand.sort()
        out = {}
        for _, d, a, v in cand:
            if len(out) >= slots:
                break
            pkg = self.advs[a]["package"]
            if (d, pkg) not in out:
                out[(d, pkg)] = v
        return sorted(({"deployment_id": d, "ecosystem": "plain", "package": p, "version": v} for (d, p), v in out.items()),
                      key=lambda u: (u["deployment_id"], u["package"]))

    def closers(self, day):
        """Pairs allowed by rule 3 that would close at least one open exposure."""
        pairs = set()
        for (d, a) in self.expo:
            if day % 7 not in self.deps[d]["windows"]:
                continue
            adv = self.advs[a]
            cur = self.deps[d]["pk"][adv["package"]]
            if any(vt(v) > vt(cur) and not inside(adv["ranges"], v) for v in self.releases[adv["package"]]):
                pairs.add((d, adv["package"]))
        return pairs


def random_fleet(s, rnd, ndeps=12, npk=5):
    s.reset(deployments=[{"deployment_id": "d%02d" % i, "team_id": "t1", "criticality": rnd.randint(1, 5),
                          "windows": sorted(rnd.sample(range(7), rnd.randint(1, 7)))} for i in range(ndeps)])
    m = Model()
    pkgs = ["p%d" % i for i in range(npk)]
    for p in pkgs:
        m.releases[p] = set()
        for _ in range(rnd.randint(2, 7)):
            v = "%d.%d.%d" % (rnd.randint(0, 2), rnd.randint(0, 5), rnd.randint(0, 3))
            if v not in m.releases[p]:
                s.release(p, v)
                m.releases[p].add(v)
    for d in range(ndeps):
        info = {"crit": 0, "windows": [], "pk": {}}
        m.deps["d%02d" % d] = info
    for d, dep in m.deps.items():
        g = s.get("ops", "/deployments/" + d)[1]["deployment"]
        dep["crit"], dep["windows"] = g["criticality"], g["windows"]
    for i in range(rnd.randint(3, 10)):
        p = rnd.choice(pkgs)
        ranges = []
        for _ in range(rnd.randint(1, 3)):
            vs = sorted(rnd.sample(sorted(m.releases[p]), 2), key=vt)
            ranges.append({"introduced": rnd.choice([vs[0], None]), "fixed": rnd.choice([vs[1], None])})
        aid = "A%02d" % i
        sev = rnd.choice([10, 45, 75, 95, 100, 0])
        s.advisory(aid, p, ranges, sev=sev, day=0)
        m.advs[aid] = {"package": p, "ranges": ranges, "severity": sev}
        if rnd.random() < 0.3:
            s.post("feed", "/advisories/%s/exploited" % aid, {"day": 0})
            m.advs[aid]["exploited_day"] = 0
    m.refresh(0)
    for d, dep in m.deps.items():
        pk = {p: rnd.choice(sorted(m.releases[p])) for p in rnd.sample(pkgs, rnd.randint(0, npk))}
        s.scan(d, sorted(pk.items()), 1)
        dep["pk"] = pk
    m.refresh(1)
    return m


class TestPlans(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.s = Svc().start()

    @classmethod
    def tearDownClass(cls):
        cls.s.stop()

    def test_baseline_matches_oracle_and_rules(self):
        for seed in range(25):
            rnd = random.Random(seed)
            m = random_fleet(self.s, rnd)
            day = 1 + seed % 9
            slots = rnd.choice([0, 1, 2, 3, 5, 8, 50])
            st, b = self.s.post("ops", "/plans", {"day": day, "slots": slots})
            self.assertEqual(st, 201, b)
            plan = b["plan"]
            self.assertEqual((plan["day"], plan["slots"]), (day, slots))
            ups = plan["upgrades"]
            self.assertEqual(ups, m.baseline(day, slots), "seed %d" % seed)
            # rule 3
            pairs = set()
            for u in ups:
                dep = m.deps[u["deployment_id"]]
                self.assertIn(day % 7, dep["windows"])
                self.assertIn(u["package"], dep["pk"])
                self.assertIn(u["version"], m.releases[u["package"]])
                self.assertGreater(vt(u["version"]), vt(dep["pk"][u["package"]]))
                self.assertNotIn((u["deployment_id"], u["package"]), pairs)
                pairs.add((u["deployment_id"], u["package"]))
            self.assertLessEqual(len(ups), slots)
            # rule 4 (and every upgrade closes something)
            self.assertEqual(len(ups), min(slots, len(m.closers(day))), "seed %d" % seed)
            for u in ups:
                closes = [a for (d, a) in m.expo if d == u["deployment_id"] and m.advs[a]["package"] == u["package"]
                          and not inside(m.advs[a]["ranges"], u["version"])]
                self.assertTrue(closes)
            # nothing about the fleet changed (rule 1)
            for d, dep in m.deps.items():
                got = self.s.get("ops", "/deployments/" + d)[1]["deployment"]["packages"]
                self.assertEqual(got, [{"ecosystem": "plain", "package": p, "version": v} for p, v in sorted(dep["pk"].items())])
            self.assertEqual(self.s.get("ops", "/summary")[1]["day"], day)

    def test_already_planned_window_and_order(self):
        self.s.reset()
        self.s.release("p", "1.0.0")
        self.s.release("p", "1.1.0")
        self.s.advisory("A", "p", [{"introduced": None, "fixed": "1.1.0"}], sev=80)
        self.s.scan("d1", [("p", "1.0.0")], 1)   # windows [0, 3]
        self.s.scan("d2", [("p", "1.0.0")], 1)   # windows [1]
        st, b = self.s.post("ops", "/plans", {"day": 3, "slots": 5})
        self.assertEqual(b["plan"]["upgrades"], [{"deployment_id": "d1", "ecosystem": "plain", "package": "p", "version": "1.1.0"}])
        self.assertEqual(self.s.post("ops", "/plans", {"day": 3, "slots": 5})[1]["error"]["code"], "already_planned")
        self.assertEqual(self.s.post("ops", "/plans", {"day": 2, "slots": 5})[1]["error"]["code"], "stale_time")
        st, b = self.s.post("ops", "/plans", {"day": 8, "slots": 0})
        self.assertEqual((st, b["plan"]["upgrades"]), (201, []))
        for bad in ({"day": 9, "slots": -1}, {"day": 9, "slots": 1001}, {"day": 9}, {"day": 9, "slots": 1, "x": 1}, {"day": 9, "slots": 1.0}):
            self.assertEqual(self.s.post("ops", "/plans", bad)[0], 422)
        self.assertEqual(self.s.post("ops", "/plans", {"day": 9, "slots": 1000})[0], 201)

    def test_newer_only_and_never_downgrade(self):
        self.s.reset()
        for v in ("1.0.0", "1.5.0", "2.0.0"):
            self.s.release("p", v)
        self.s.advisory("A", "p", [{"introduced": "1.4.0", "fixed": "2.0.0"}], sev=50)
        self.s.scan("d1", [("p", "1.5.0")], 1)
        b = self.s.post("ops", "/plans", {"day": 0 + 7, "slots": 3})[1]
        self.assertEqual(b["plan"]["upgrades"], [{"deployment_id": "d1", "ecosystem": "plain", "package": "p", "version": "2.0.0"}])
        # an exposure no newer release closes yields no upgrade even with free slots
        self.s.reset()
        self.s.release("p", "1.0.0")
        self.s.advisory("A", "p", [{"introduced": None, "fixed": None}], sev=50)
        self.s.scan("d1", [("p", "1.0.0")], 1)
        self.assertEqual(self.s.post("ops", "/plans", {"day": 7, "slots": 3})[1]["plan"]["upgrades"], [])


if __name__ == "__main__":
    unittest.main()
