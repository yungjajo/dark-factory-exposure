"""D7/D9 layered probe: library <- mids <- apps (client/app chains). Only closing sets move the library plus every mid and app.
Checks: answer < 1 s, plan consistent under rule 3 (model3.d6_ok), closes the exposure, minimum size 2n+1. Test ids LY*."""
import time
import unittest
import model3
from common import *

ALL = list(range(7))


def layered(n, variants, depth):
    std_reset(deployments=[{"deployment_id": "d1", "team_id": "t1", "criticality": 3, "windows": ALL}])
    w = model3.W()
    w.dep["d1"] = {"crit": 3, "windows": ALL}
    lay = [["libz"]] + [["l%d-%02d" % (d, i) for i in range(n)] for d in range(1, depth + 1)]
    rel = {}

    def R(p, v, rq):
        assert release(p, v, 0, requires=rq)[0] == 201, (p, v)
        w.releases.setdefault(("plain", p), []).append((v, rq))
    vs = ["1.0.0", "2.0.0", "3.0.0"][:variants]
    for v in ["1.0.0", "1.1.0", "2.0.0"] if variants < 3 else ["1.0.0", "1.1.0", "2.0.0", "3.0.0"]:
        R("libz", v, [])
    for d in range(1, depth + 1):
        for p in lay[d]:
            below = lay[d - 1]
            for k, v in enumerate(vs):
                lo = "%d.0.0" % (k + 1)
                hi = "%d.0.0" % (k + 2)
                # k-th variant needs every package of the layer below at generation k+? : variant 1 pins to the old generation
                if d == 1:
                    rq = [req("libz", None, "1.1.0")] if k == 0 else [req("libz", "1.1.0", "2.0.0")] if k == 1 else [req("libz", "2.0.0", None)]
                else:
                    rq = [req(q, None, "2.0.0") if k == 0 else req(q, "2.0.0", "3.0.0") if k == 1 else req(q, "3.0.0", None) for q in below[: min(10, len(below))]]
                R(p, v, rq)
    assert advisory("A1", "libz", [rng(None, "1.1.0")], sev=60)[0] == 201
    run = [("libz", "1.0.0")] + [(p, "1.0.0") for d in range(1, depth + 1) for p in lay[d]]
    assert scan("d1", run, 1)[0] == 200
    w.adv["A1"] = {"eco": "plain", "pkg": "libz", "ranges": [rng(None, "1.1.0")], "sev": 60, "exploited_day": None}
    w.run["d1"] = {("plain", p): v for p, v in run}
    return w, run


class Layered(unittest.TestCase):
    def case(self, n, variants, depth):
        w, run = layered(n, variants, depth)
        t0 = time.time()
        s, j = post("/plans", OPS, {"day": 7, "slots": 1000}, timeout=20)
        el = time.time() - t0
        self.assertEqual(s, 201, j)
        self.assertLess(el, 1.0, "plan took %.3f s (n=%d variants=%d depth=%d)" % (el, n, variants, depth))
        E = {("plain", u["package"]): u["version"] for u in j["plan"]["upgrades"]}
        self.assertTrue(w.d6_ok(w.run["d1"], E), "rule 3 broken by %s" % E)
        self.assertIn(("plain", "libz"), E, "exposure left open although a set fits in 1000 slots")
        self.assertFalse(w.inside("plain", E[("plain", "libz")], w.adv["A1"]["ranges"]))
        self.assertEqual(len(E), 1 + n * depth, "minimum closing set is the library plus every layer package")
        return el

    def test_LY1_3_variants_n5_depth2(self):
        self.case(5, 3, 2)

    def test_LY2_3_variants_n12_depth2(self):
        self.case(12, 3, 2)

    def test_LY3_2_variants_n12_depth2(self):
        self.case(12, 2, 2)

    def test_LY4_depth3_chain(self):
        self.case(8, 3, 3)

    def test_LY6_apps_require_ten_mids_each(self):
        self.case(10, 3, 2)

    def test_LY7_depth3_ten_wide_would_exceed_30_packages_so_use_9(self):
        self.case(9, 3, 3)

    def test_LY5_wide_30_packages(self):
        self.case(14, 3, 2)      # 1 + 28 = 29 packages


if __name__ == "__main__":
    unittest.main()
