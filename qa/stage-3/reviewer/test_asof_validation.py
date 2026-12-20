"""R6: `as_of` validation, order of checks, auth, reset (stage-3.md "Reading the past", D11 of the requirements note).
Spec-first, black-box."""
import unittest

from lib import *


def world():
    reset(base_reset())
    release("libz", "1.0.0", 0)
    plan(5, 0)  # highest accepted day = 5


class TestAsOfRange(unittest.TestCase):
    def setUp(self):
        world()

    def test_bounds_on_all_three_endpoints(self):
        for path in ("/exposures", "/summary", "/deployments/d1"):
            for v, st in (("0", 200), ("1", 200), ("5", 200), ("6", 422), ("100", 422), ("-1", 422), ("abc", 422),
                          ("1.5", 422), ("", 422), ("1e2", 422), ("0x1", 422), ("null", 422), ("true", 422),
                          ("99999999999999999999", 422)):
                r = call("GET", f"{path}?as_of={v}", token=OPS)
                self.assertEqual(r.status, st, (path, v, r))
                if st == 422:
                    self.assertEqual(r.code, "validation_failed", (path, v, r))

    def test_repeated_or_empty_as_of_is_422(self):
        for path in ("/exposures", "/summary", "/deployments/d1"):
            r = call("GET", f"{path}?as_of=1&as_of=2", token=OPS)
            self.assertEqual((r.status, r.code), (422, "validation_failed"), (path, r))
            r = call("GET", f"{path}?as_of", token=OPS)
            self.assertEqual((r.status, r.code), (422, "validation_failed"), (path, r))

    def test_upper_bound_moves_with_highest_day(self):
        self.assertEqual(summary("?as_of=6").status, 422)
        self.assertEqual(plan(9, 0).status, 201)
        self.assertEqual(summary("?as_of=6").status, 200)
        self.assertEqual(summary("?as_of=9").body["day"], 9)
        self.assertEqual(summary("?as_of=10").status, 422)

    def test_a_refused_write_does_not_move_the_upper_bound(self):
        r = release("libz", "1.0.0", 7)  # already_released
        self.assertEqual(r.status, 409)
        self.assertEqual(summary("?as_of=7").status, 422)
        self.assertEqual(summary("?as_of=5").status, 200)

    def test_reads_do_not_move_highest(self):
        for _ in range(3):
            summary("?as_of=5")
        self.assertEqual(summary().body["day"], 5)

    def test_summary_day_is_as_of(self):
        for d in (0, 3, 5):
            self.assertEqual(summary(f"?as_of={d}").body["day"], d)
        self.assertEqual(summary().body["day"], 5)

    def test_reset_clears_history(self):
        reset(base_reset())
        self.assertEqual(summary("?as_of=0").status, 200)
        self.assertEqual(summary("?as_of=1").status, 422)
        self.assertEqual(exposures(OPS, "?as_of=5").code, "validation_failed")

    def test_zero_is_valid_on_fresh_state(self):
        reset(base_reset())
        self.assertEqual(summary("?as_of=0").body, {"day": 0, "open_exposures": 0, "overdue": 0, "exploited_open": 0, "risk": 0})
        self.assertEqual(exposures(OPS, "?as_of=0").body, {"exposures": [], "has_more": False})
        d = deployment("d1", qs="?as_of=0").body["deployment"]
        self.assertEqual((d["criticality"], d["windows"], d["packages"], d["last_scan_day"]), (3, [0, 3], [], None))


class TestOrderOfChecks(unittest.TestCase):
    def setUp(self):
        world()

    def test_auth_before_as_of(self):
        r = call("GET", "/summary?as_of=zzz")
        self.assertEqual((r.status, r.code), (401, "unauthenticated"))
        r = call("GET", "/summary?as_of=zzz", token="bad")
        self.assertEqual((r.status, r.code), (401, "unauthenticated"))
        r = call("GET", "/exposures?as_of=zzz", token="bad")
        self.assertEqual(r.status, 401)
        r = call("GET", "/deployments/d1?as_of=zzz", token="bad")
        self.assertEqual(r.status, 401)

    def test_team_on_summary_is_403_first(self):
        r = call("GET", "/summary?as_of=zzz", token=T1)
        self.assertEqual((r.status, r.code), (403, "forbidden"))
        r = call("GET", "/summary?as_of=1", token=T1)
        self.assertEqual((r.status, r.code), (403, "forbidden"))
        r = call("GET", "/summary?as_of=1", token=FEED)
        self.assertEqual(r.status, 403)

    def test_deployment_path_404_before_as_of_422(self):
        r = call("GET", "/deployments/nope?as_of=zzz", token=OPS)
        self.assertEqual((r.status, r.code), (404, "not_found"))
        r = call("GET", "/deployments/d3?as_of=zzz", token=T1)   # another team's
        self.assertEqual((r.status, r.code), (404, "not_found"))
        r = call("GET", "/deployments/d1?as_of=zzz", token=T1)
        self.assertEqual((r.status, r.code), (422, "validation_failed"))
        r = call("GET", "/deployments/d1?as_of=3", token=T1)
        self.assertEqual(r.status, 200)
        self.assertEqual(call("GET", "/deployments/d1?as_of=3", token=SCAN).status, 403)

    def test_422_for_each_bad_parameter_alone_and_together(self):
        for qs in ("?limit=0&as_of=1", "?limit=501&as_of=1", "?limit=x&as_of=1", "?after=nodash&as_of=1",
                   "?limit=0&as_of=zzz", "?after=nodash&as_of=zzz", "?as_of=zzz&limit=10", "?as_of=zzz&after=a/b",
                   "?ecosystem=nope&as_of=1", "?as_of=1&ecosystem=nope"):
            r = call("GET", "/exposures" + qs, token=OPS)
            self.assertEqual((r.status, r.code), (422, "validation_failed"), (qs, r))
        r = call("GET", "/exposures?limit=10&after=a/b&as_of=5&ecosystem=wren", token=OPS)
        self.assertEqual(r.status, 200, r)

    def test_team_sees_only_own_with_as_of(self):
        reset(base_reset())
        release("libz", "1.0.0", 0)
        advisory("A1", "libz", [{"introduced": None, "fixed": None}], 50, 0)
        scan("d1", 1, [("libz", "1.0.0")])
        scan("d3", 1, [("libz", "1.0.0")])
        plan(2, 0)
        self.assertEqual([e["deployment_id"] for e in exposures(T1, "?as_of=1").body["exposures"]], ["d1"])
        self.assertEqual([e["deployment_id"] for e in exposures(T2, "?as_of=1").body["exposures"]], ["d3"])
        self.assertEqual([e["deployment_id"] for e in exposures(OPS, "?as_of=1").body["exposures"]], ["d1", "d3"])
        r = exposures(T1, "?as_of=1&deployment_id=d3")
        self.assertEqual((r.status, r.code), (404, "not_found"))


if __name__ == "__main__":
    unittest.main()
