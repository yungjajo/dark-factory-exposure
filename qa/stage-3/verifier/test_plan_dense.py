"""D7/D9 dense-instance planner probe: one library, N clients whose releases pin the library's range; the only closing set
is library + every client. Plan must exist, be consistent, and POST /plans must answer < 1 s. Test ids DN*."""
import time
import unittest
from common import *

ALL = list(range(7))


def build(n, variants, eco=None):
    std_reset(deployments=[{"deployment_id": "d1", "team_id": "t1", "criticality": 3, "windows": ALL}])
    for v in ["1.0.0", "1.1.0", "2.0.0"]:
        assert release("libz", v, 0, eco=eco)[0] == 201
    names = ["c%02d" % i for i in range(n)]
    for c in names:
        assert release(c, "1.0.0", 0, eco=eco, requires=[req("libz", None, "1.1.0")])[0] == 201
        assert release(c, "2.0.0", 0, eco=eco, requires=[req("libz", "1.1.0", "2.0.0")])[0] == 201
        if variants >= 3:
            assert release(c, "3.0.0", 0, eco=eco, requires=[req("libz", "2.0.0", None)])[0] == 201
    assert advisory("A1", "libz", [rng(None, "1.1.0")], sev=60, eco=eco)[0] == 201
    assert scan("d1", [("libz", "1.0.0")] + [(c, "1.0.0") for c in names], 1)[0] == 200
    return names


class Dense(unittest.TestCase):
    def run_case(self, n, variants, slots):
        names = build(n, variants)
        t0 = time.time()
        s, j = post("/plans", OPS, {"day": 7, "slots": slots}, timeout=20)
        el = time.time() - t0
        self.assertEqual(s, 201, j)
        self.assertLess(el, 1.0, "plan took %.3f s" % el)
        ups = {u["package"]: u["version"] for u in j["plan"]["upgrades"]}
        self.assertEqual(ups.get("libz"), "1.1.0", ups)       # oldest closing version the requirements allow
        self.assertEqual(sorted(k for k in ups if k != "libz"), names)
        for c in names:
            self.assertEqual(ups[c], "2.0.0", c)
        return el

    def test_DN1_20_clients_2_variants(self):
        self.run_case(20, 2, 1000)

    def test_DN2_20_clients_3_variants(self):
        el = self.run_case(20, 3, 1000)

    def test_DN3_enough_slots_exactly_and_one_short(self):
        build(10, 2)
        s, j = post("/plans", OPS, {"day": 7, "slots": 11})
        self.assertEqual(len(j["plan"]["upgrades"]), 11)
        build(10, 2)
        s, j = post("/plans", OPS, {"day": 7, "slots": 10})
        self.assertEqual(j["plan"]["upgrades"], [])      # 11 needed: none fits, rule 4 holds

    def test_DN4_ten_requirements_each_and_many_packages_stay_fast(self):
        """30 packages in one deployment, each release with 10 requirements on the others (range wide): plan < 1 s, repeatedly."""
        std_reset(deployments=[{"deployment_id": "d1", "team_id": "t1", "criticality": 3, "windows": ALL}])
        P = ["p%02d" % i for i in range(30)]
        for p in P:
            others = [q for q in P if q != p]
            for k, v in enumerate(["1.0.0", "1.1.0", "1.2.0"]):
                rq = [req(q, "1.0.0", None) if (i + k) % 3 else req(q, None, "9.0.0") for i, q in enumerate(others[:10])]
                assert release(p, v, 0, requires=rq)[0] == 201
        advisory("A1", "p00", [rng(None, "1.2.0")], sev=60)
        advisory("A2", "p07", [rng(None, "1.1.0")], sev=80)
        scan("d1", [(p, "1.0.0") for p in P], 1)
        for day in (7, 8, 9):
            t0 = time.time()
            s, j = post("/plans", OPS, {"day": day, "slots": 1000 if day != 8 else 40}, timeout=20)
            self.assertEqual(s, 201)
            self.assertLess(time.time() - t0, 1.0, day)


if __name__ == "__main__":
    unittest.main()
