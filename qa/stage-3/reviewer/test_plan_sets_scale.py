"""R5 rule 4 on larger coordinated sets (stage-3.md "Plans", rule 4): no set of upgrades of one deployment that rule 3
allows together may close an open exposure when the plan takes fewer than `slots` slots.  The only permitted exception
is the time valve (requirements note D9, ~700 ms).  Each instance has exactly one family of closing sets:
libz -> 1.1.0 plus every client moved to one of its 2.x versions (each client has three distinguishable versions).

The expected plan: closes the exposure (libz 1.1.0 and every client upgraded) within the time budget.
Spec-first, black-box.  N_CLIENTS env var overrides the default list of sizes."""
import os
import time
import unittest

from lib import *

R = req


VARIANTS = int(os.environ.get("VARIANTS", "3"))


def build(n):
    reset(base_reset(deployments=[{"deployment_id": "d1", "team_id": "t1", "criticality": 3, "windows": [0, 1, 2, 3, 4, 5, 6]}]))
    for v in ("1.0.0", "1.1.0"):
        assert release("libz", v, 0).status == 201
    ents = [("libz", "1.0.0")]
    for i in range(n):
        c = f"client{i:02d}"
        assert release(c, "1.0.0", 0, requires=[R("libz", None, "1.1.0")]).status == 201
        for j, hi in enumerate((None, "3.0.0", "4.0.0", "5.0.0")[:VARIANTS]):
            assert release(c, f"2.{j}.0", 0, requires=[R("libz", "1.1.0", hi)]).status == 201
        ents.append((c, "1.0.0"))
    assert advisory("A1", "libz", [{"introduced": None, "fixed": "1.1.0"}], 80, 1).status == 201
    assert scan("d1", 2, ents).status == 200


class TestCoordinatedSet(unittest.TestCase):
    def test_sets_of_many_upgrades_are_found(self):
        sizes = [int(x) for x in os.environ.get("N_CLIENTS", "3,6,10,14,20").split(",")]
        day = 7
        for n in sizes:
            with self.subTest(clients=n):
                build(n)
                t = time.time()
                r = plan(day, 1000)
                dt = time.time() - t
                self.assertEqual(r.status, 201, r)
                self.assertLess(dt, 1.0, (n, dt))
                ups = {u["package"]: u["version"] for u in r.body["plan"]["upgrades"]}
                self.assertEqual(ups.get("libz"), "1.1.0", (n, dt, "rule 4: a closing set of %d upgrades exists" % (n + 1), sorted(ups)))
                for i in range(n):
                    self.assertIn(ups.get(f"client{i:02d}", ""), ("2.0.0", "2.1.0", "2.2.0", "2.3.0"), (n, i))
            day += 7


if __name__ == "__main__":
    unittest.main()
