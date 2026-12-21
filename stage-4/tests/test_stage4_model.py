"""Randomised histories against the naive model (model4.py): late scans, amendments,
withdrawals, `since` flags, acceptances and changes; every read (live, as_of, as_of + known) is
compared with the model, also in the middle of the history (cache invalidation), after a hard
restart and after export/import."""
import os
import random
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from model4 import Model   # noqa: E402
from support import Svc, TOK   # noqa: E402

DEPS = [
    {"deployment_id": "d1", "team_id": "t1", "criticality": 3, "windows": [0, 3]},
    {"deployment_id": "d2", "team_id": "t2", "criticality": 2, "windows": [1, 2, 3]},
    {"deployment_id": "d3", "team_id": "t1", "criticality": 5, "windows": [0, 1, 2, 3, 4, 5, 6]},
]
PKGS = ["p1", "p2", "p3"]
VERS = ["1.0.0", "1.1.0", "1.2.0", "2.0.0"]
N_ADV = 7


def rand_ranges(rng):
    out = []
    for _ in range(rng.choice([1, 1, 2])):
        lo = rng.choice([None] + VERS[:-1])
        hi = rng.choice([None] + VERS[1:])
        if lo is not None and hi is not None and VERS.index(lo) >= VERS.index(hi):
            lo = None
        out.append({"introduced": lo, "fixed": hi})
    return out


class Driver(object):
    def __init__(self, svc, rng):
        self.svc = svc
        self.rng = rng
        self.model = Model(DEPS)
        self.day = 0
        self.advs = {}           # id -> published_day
        self.withdrawn = set()
        self.flagged = set()
        self.k = 0
        svc.reset(deployments=DEPS)
        for p in PKGS:
            for v in VERS:
                svc.release(p, v, 0)

    def key(self):
        self.k += 1
        return "m%d" % self.k

    def post(self, path, body, who):
        return self.svc.call("POST", path, body, token=TOK[who], key=self.key())

    def step(self):
        rng = self.rng
        hi = self.model.highest
        r = rng.random()
        if rng.random() < 0.3:
            self.day = max(self.day, hi) + rng.choice([0, 1, 1, 2, 5])
        if r < 0.40:
            dep = rng.choice(DEPS)["deployment_id"]
            lag = rng.choice([0, 0, 0, 1, 2, 3, 7, 13, 14, 15, 16])
            day = max(0, max(self.day, hi) - lag)
            pk = [(p, rng.choice(VERS)) for p in PKGS if rng.random() < 0.7]
            st, b = self.post("/deployments/%s/scans" % dep, {
                "day": day, "packages": [{"package": p, "version": v} for p, v in pk]}, "scanner")
            expect = 200 if day >= hi - 14 else 409
            assert st == expect, (st, b, day, hi)
            if st == 200:
                self.model.add("scan", day, dep=dep, packages=dict(pk))
        elif r < 0.52 and len(self.advs) < N_ADV:
            aid = "A%d" % (len(self.advs) + 1)
            day = max(self.day, hi)
            rg = rand_ranges(rng)
            sev = rng.choice([10, 45, 75, 95])
            st, b = self.post("/advisories", {
                "advisory_id": aid, "package": rng.choice(PKGS), "ranges": rg, "severity": sev,
                "likelihood": 100, "day": day}, "feed")
            assert st == 201, (st, b)
            pkg = b["advisory"]["package"]
            self.model.add("advisory", day, id=aid, package=pkg, ranges=rg, severity=sev)
            self.advs[aid] = day
        elif r < 0.62 and self.advs:
            aid = rng.choice(sorted(self.advs))
            day = max(self.day, hi)
            body = {"day": day}
            rg = sev = None
            if rng.random() < 0.7:
                rg = rand_ranges(rng)
                body["ranges"] = rg
            if rng.random() < 0.6 or rg is None:
                sev = rng.choice([10, 45, 75, 95])
                body["severity"] = sev
            st, b = self.post("/advisories/%s/amendments" % aid, body, "feed")
            if aid in self.withdrawn:
                assert st == 409 and b["error"]["code"] == "withdrawn", (st, b)
            else:
                assert st == 200, (st, b)
                self.model.add("amend", day, id=aid, ranges=rg, severity=sev)
        elif r < 0.66 and self.advs:
            aid = rng.choice(sorted(self.advs))
            day = max(self.day, hi)
            st, b = self.post("/advisories/%s/withdrawal" % aid, {"day": day}, "feed")
            if aid in self.withdrawn:
                assert st == 409, (st, b)
            else:
                assert st == 200, (st, b)
                self.withdrawn.add(aid)
                self.model.add("withdraw", day, id=aid)
        elif r < 0.74 and self.advs:
            aid = rng.choice(sorted(self.advs))
            day = max(self.day, hi)
            since = rng.choice([None, rng.randint(0, day)])
            body = {"day": day}
            if since is not None:
                body["since"] = since
            st, b = self.post("/advisories/%s/exploited" % aid, body, "feed")
            if aid in self.withdrawn:
                assert st == 409 and b["error"]["code"] == "withdrawn", (st, b)
            elif aid in self.flagged:
                assert st == 409 and b["error"]["code"] == "already_exploited", (st, b)
            elif since is not None and since < self.advs[aid]:
                assert st == 409 and b["error"]["code"] == "before_publication", (st, b)
            else:
                assert st == 200, (st, b)
                self.flagged.add(aid)
                self.model.add("flag", day, id=aid, since=since)
        elif r < 0.84 and self.advs:
            aid = rng.choice(sorted(self.advs))
            dep = rng.choice(DEPS)["deployment_id"]
            day = max(self.day, hi)
            st, b = self.post("/acceptances", {
                "deployment_id": dep, "advisory_id": aid, "until": day + rng.choice([0, 1, 3, 10]),
                "day": day}, "ops")
            if st == 201:
                self.model.add("accept", day, dep=dep, adv=aid, until=b["acceptance"]["until"])
            else:
                assert st == 409 and b["error"]["code"] == "not_exposed", (st, b)
                assert (dep, aid) not in self.model.open_exposures(self.model.highest)
        elif r < 0.90:
            dep = rng.choice(DEPS)["deployment_id"]
            day = max(self.day, hi)
            crit = rng.randint(1, 5)
            st, b = self.post("/deployments/%s/changes" % dep, {"day": day, "criticality": crit}, "ops")
            assert st == 200, (st, b)
            self.model.add("change", day, dep=dep, criticality=crit)
        elif r < 0.95:
            day = max(self.day, hi)
            st, b = self.post("/plans", {"day": day, "slots": rng.randint(0, 4)}, "ops")
            if st == 201:
                self.model.add("plan", day)
        else:
            day = max(self.day, hi)
            st, b = self.post("/releases", {"package": "p%d" % (rng.randint(4, 9)),
                                            "version": "%d.0.0" % rng.randint(1, 9), "day": day}, "feed")
            if st == 201:
                self.model.add("release", day)

    # --- reads --------------------------------------------------------------------------
    def check_read(self, as_of=None, known=None):
        m = self.model
        q = []
        if as_of is not None:
            q.append("as_of=%d" % as_of)
        if known is not None:
            q.append("known=%d" % known)
        qs = ("?" + "&".join(q)) if q else ""
        day = m.highest if as_of is None else as_of
        kn = None if known is None or known >= m.highest else known
        want = m.public_rows(day, kn)
        st, b = self.svc.get("ops", "/exposures?limit=500" + ("&" + "&".join(q) if q else ""))
        assert st == 200, (st, b, qs)
        assert b["exposures"] == want and b["has_more"] is False, (qs, b["exposures"], want)
        st, b = self.svc.get("ops", "/summary" + qs)
        assert st == 200, (st, b, qs)
        assert b == m.summary(day, kn), (qs, b, m.summary(day, kn))
        # a team sees its own
        st, b = self.svc.get("t1", "/exposures?limit=500" + ("&" + "&".join(q) if q else ""))
        assert st == 200
        assert b["exposures"] == m.public_rows(day, kn, team="t1"), (qs, "team")

    def check_some(self, n):
        rng = self.rng
        hi = self.model.highest
        self.check_read()
        for _ in range(n):
            a = rng.randint(0, hi)
            self.check_read(a)
            self.check_read(a, rng.randint(a, hi))

    def check_all(self):
        hi = self.model.highest
        self.check_read()
        for a in range(0, hi + 1):
            self.check_read(a)
            ks = set(range(a, hi + 1)) if os.environ.get("MODEL_FULL") else {
                a, hi, max(a, hi - 1), self.rng.randint(a, hi), self.rng.randint(a, hi)}
            for k in sorted(ks):
                self.check_read(a, k)


class TestModel(unittest.TestCase):
    def run_seed(self, seed, steps, restart=True):
        rng = random.Random(seed)
        svc = Svc().start()
        try:
            d = Driver(svc, rng)
            for i in range(steps):
                d.step()
                if i % 3 == 0:
                    d.check_some(2)
            d.check_all()
            # export, restart, import into a fresh state: answers do not change
            st, doc = svc.call("GET", "/_test/export", token=None)
            self.assertEqual(st, 200)
            if restart:
                svc.restart()
                d.check_all()
            svc.reset(deployments=DEPS)
            self.assertEqual(svc.call("POST", "/_test/import", doc)[0], 204)
            d.check_all()
            st, doc2 = svc.call("GET", "/_test/export", token=None)
            self.assertEqual(doc, doc2)
            svc.restart()
            d.check_all()
            # the history goes on after all of it
            for i in range(steps // 2):
                d.step()
            d.check_all()
        finally:
            svc.stop()

    def test_random_histories(self):
        n = int(os.environ.get("MODEL_N", "6"))
        base = int(os.environ.get("MODEL_SEED", "1"))
        for seed in range(base, base + n):
            with self.subTest(seed=seed):
                self.run_seed(seed, int(os.environ.get("MODEL_STEPS", "70")))


if __name__ == "__main__":
    unittest.main()
