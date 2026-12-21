"""The planner oracle of stage 3 (brute force from the spec's sentences) extended with stage 4:
amended ranges, withdrawn advisories, a late scan that changes what a deployment runs, and
exposures accepted on the plan's day (left off the list and not counted by rule 4)."""
import os
import random
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import test_stage3 as t3   # noqa: E402


class FleetS4(t3.Fleet):
    def __init__(self, rnd, big=False):
        t3.Fleet.__init__(self, rnd, big)
        self.accepted = set()

    def exposures(self):
        return [(d, a) for d, a in t3.Fleet.exposures(self) if (d, a["id"]) not in self.accepted]

    def open_now(self):
        return t3.Fleet.exposures(self)

    def mutate(self, case):
        rnd = self.rnd
        s = case.s
        st, b = s.post("feed", "/releases", {"package": "zz", "version": "1.0.0", "day": 5})
        assert st == 201, b
        for a in list(self.advs):
            r = rnd.random()
            if r < 0.3:
                lo = rnd.choice([None, 1, 2])
                hi = rnd.choice([None, 2, 3, 4])
                if lo is not None and hi is not None and lo >= hi:
                    hi = None
                st, b = s.post("feed", "/advisories/%s/amendments" % a["id"], {"day": 5, "ranges": [
                    t3.rng(None if lo is None else self.ver(a["pkg"], lo),
                           None if hi is None else self.ver(a["pkg"], hi))]})
                assert st == 200, b
                a["lo"], a["hi"] = lo, hi
            elif r < 0.4:
                st, b = s.post("feed", "/advisories/%s/withdrawal" % a["id"], {"day": 5})
                assert st == 200, b
                self.advs.remove(a)
        for d, info in sorted(self.deps.items()):
            if rnd.random() < 0.4:
                run = {}
                for p in rnd.sample(self.pool, rnd.randint(1, len(self.pool))):
                    run[p] = rnd.choice(sorted(self.releases[p])[:3])
                body = {"day": 3, "packages": [
                    dict({"package": p, "version": self.ver(p, v)}, **({"ecosystem": "wren"} if p in self.wren else {}))
                    for p, v in sorted(run.items())]}
                st, b = s.post("scanner", "/deployments/%s/scans" % d, body)
                assert st == 200, b
                info["run"] = run
        for d, a in self.open_now():
            if rnd.random() < 0.35:
                until = rnd.choice([5, 6, 6, 9])
                st, b = s.post("ops", "/acceptances", {"deployment_id": d, "advisory_id": a["id"],
                                                       "until": until, "day": 5})
                assert st == 201, b
                if until >= 6:
                    self.accepted.add((d, a["id"]))


class TestPlanOracleS4(t3.Case):
    def run_oracle(self, big, env_n, default_n, default_seed):
        rnd = random.Random(int(os.environ.get("ORACLE_SEED", default_seed)))
        nonempty = accepted_n = 0
        for n in range(int(os.environ.get(env_n, default_n))):
            fl = FleetS4(rnd, big)
            self.s.reset(deployments=[
                {"deployment_id": d, "team_id": "t1", "criticality": info["crit"],
                 "windows": [0, 1, 2, 3, 4, 5, 6]} for d, info in sorted(fl.deps.items())])
            fl.load(self)
            fl.mutate(self)
            slots = rnd.randint(0, 6)
            st, b = self.s.post("ops", "/plans", {"day": 6, "slots": slots})
            self.assertEqual(st, 201, b)
            got = {d: {} for d in fl.deps}
            for u in b["plan"]["upgrades"]:
                got[u["deployment_id"]][u["package"]] = int(u["version"].split(".")[0])
            want = fl.policy(slots)
            self.assertEqual(got, want, (n, slots, vars(fl)))
            self.assertLessEqual(len(fl.slot_set(got)), slots)
            for d, ups in got.items():
                for p, v in ups.items():
                    self.assertIn(v, fl.newer(d, p))
                self.assertTrue(fl.allowed_together(d, ups), (n, d, ups))
            if len(fl.slot_set(got)) < slots:
                self.assertFalse(fl.closing_set_exists(got, slots), (n, got))
            nonempty += any(got.values())
            accepted_n += bool(fl.accepted)
        if env_n not in os.environ:
            self.assertGreater(nonempty, default_n // 6)
            self.assertGreater(accepted_n, default_n // 6)

    def test_random_small_fleets(self):
        self.run_oracle(False, "ORACLE4_N", 80, 20261221)

    def test_random_larger_fleets(self):
        self.run_oracle(True, "ORACLE4_BIG_N", 20, 4242)


if __name__ == "__main__":
    unittest.main()
