"""The planner's time: a search that cannot finish gets only its share of the time, so the
deployments after it are still planned (in process, with a stand-in for a hard search);
the shortcuts the walk takes agree with rule 3 stated plainly."""
import json
import os
import sys
import tempfile
import time
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from app import planner  # noqa: E402
from app.service import Service  # noqa: E402


class Inproc(object):
    def __init__(self):
        self.svc = Service(tempfile.mkdtemp(prefix="planner-share-"))
        self.svc.load()
        self.n = 0
        st, _ = self.svc.handle("POST", "/_test/reset", {}, json.dumps({
            "teams": [{"team_id": "t1", "token": "tt1"}],
            "deployments": [{"deployment_id": "d%d" % i, "team_id": "t1", "criticality": 3,
                             "windows": list(range(7))} for i in range(1, 7)],
            "feed_token": "F", "scanner_token": "S", "ops_token": "O"}).encode())
        assert st == 204

    def call(self, method, path, who, body=None):
        self.n += 1
        hdr = {"Authorization": "Bearer " + who, "Idempotency-Key": "k%d" % self.n}
        st, text = self.svc.handle(method, path, hdr, json.dumps(body).encode() if body is not None else b"")
        return st, (json.loads(text) if text else None)

    def rel(self, pkg, ver, requires=None):
        st, b = self.call("POST", "/releases", "F", {"package": pkg, "version": ver, "day": 1,
                                                       "requires": requires or []})
        assert st == 201, b

    def example(self, tag, dep, severity):
        """The spec's libz/api/worker example for one deployment (closing needs a set)."""
        lib, api, wk = tag + "libz", tag + "api", tag + "worker"
        for v in ("1.0.0", "1.1.0", "2.0.0"):
            self.rel(lib, v)

        def r(lo, hi):
            return [{"package": lib, "range": {"introduced": lo, "fixed": hi}}]
        self.rel(api, "1.0.0", r(None, "1.1.0"))
        self.rel(wk, "1.0.0", r(None, "1.1.0"))
        self.rel(api, "2.0.0", r("1.1.0", None))
        self.rel(wk, "2.0.0", r("1.1.0", "2.0.0"))
        st, b = self.call("POST", "/advisories", "F", {
            "advisory_id": "A" + tag, "package": lib, "severity": severity, "likelihood": 1, "day": 1,
            "ranges": [{"introduced": None, "fixed": "1.1.0"}]})
        assert st == 201, b
        st, b = self.call("POST", "/deployments/%s/scans" % dep, "S", {"day": 1, "packages": [
            {"ecosystem": "plain", "package": n, "version": "1.0.0"} for n in (lib, api, wk)]})
        assert st == 200, b

    def plan(self, day, slots):
        t0 = time.time()
        st, b = self.call("POST", "/plans", "O", {"day": day, "slots": slots})
        assert st == 201, b
        return {(u["deployment_id"], u["package"]): u["version"] for u in b["plan"]["upgrades"]}, time.time() - t0


class TestTimeShare(unittest.TestCase):
    def setUp(self):
        self.env = Inproc()
        for i in range(1, 6):
            self.env.example("e%d" % i, "d%d" % i, 95 - i)     # d1 first in the walk, d5 last
        self.orig = planner.Plan.find_set
        self.budget = planner.TIME_BUDGET
        self.consts = (planner.SLICE_K, planner.MIN_SLICE)

    def tearDown(self):
        planner.Plan.find_set = self.orig
        planner.TIME_BUDGET = self.budget
        planner.SLICE_K, planner.MIN_SLICE = self.consts

    def hard_first_two(self):
        """A stand-in for a search that never finishes, for the first two deployments."""
        orig = self.orig

        def find_set(plan, c):
            if c[1] in ("d1", "d2"):
                while time.monotonic() < plan.slice_deadline:
                    pass
                if time.monotonic() > plan.deadline:
                    raise planner._Stop()
                return False, set()
            return orig(plan, c)
        planner.Plan.find_set = find_set

    def test_every_deployment_is_planned_when_nothing_is_hard(self):
        got, _ = self.env.plan(2, 100)
        for i in range(1, 6):
            self.assertEqual((got.get(("d%d" % i, "e%dlibz" % i)), got.get(("d%d" % i, "e%dapi" % i)),
                              got.get(("d%d" % i, "e%dworker" % i))), ("1.1.0", "2.0.0", "2.0.0"), i)

    def test_a_search_that_does_not_finish_does_not_starve_the_deployments_after_it(self):
        planner.TIME_BUDGET = 0.4
        self.hard_first_two()
        got, took = self.env.plan(2, 100)
        self.assertLess(took, 0.6)
        for i in (3, 4, 5):
            self.assertEqual((got.get(("d%d" % i, "e%dlibz" % i)), got.get(("d%d" % i, "e%dapi" % i)),
                              got.get(("d%d" % i, "e%dworker" % i))), ("1.1.0", "2.0.0", "2.0.0"), i)
        for i in (1, 2):        # their searches were given up, not answered
            self.assertIsNone(got.get(("d%d" % i, "e%dlibz" % i)))

    def test_without_shares_the_same_stand_in_starves_them(self):
        # the control: with the whole budget available to every search, the first one uses it all
        planner.TIME_BUDGET = 0.4
        planner.SLICE_K, planner.MIN_SLICE = 1e9, 1e9
        self.hard_first_two()
        got, took = self.env.plan(2, 100)
        self.assertEqual([k for k in got if k[1].startswith("e3") or k[1].startswith("e4") or k[1].startswith("e5")], [])

    def test_walk_shortcuts_agree_with_rule_3(self):
        # PLAN_CHECK compares can_add and the refusals it remembers with the plain statement of
        # rule 3 on every candidate the walk looks at
        old = planner.CHECK
        planner.CHECK = True
        try:
            got, _ = self.env.plan(2, 100)
        finally:
            planner.CHECK = old
        self.assertEqual(got[("d3", "e3libz")], "1.1.0")


if __name__ == "__main__":
    unittest.main()
