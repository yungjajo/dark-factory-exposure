import json
import unittest

from support import Svc, TOK


class ApiCase(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.s = Svc().start()

    @classmethod
    def tearDownClass(cls):
        cls.s.stop()

    def setUp(self):
        self.s.reset()

    def err(self, resp, status, code):
        st, b = resp
        self.assertEqual(st, status, b)
        self.assertEqual(b["error"]["code"], code)


class TestRuntime(ApiCase):
    def test_health_and_routes(self):
        self.assertEqual(self.s.call("GET", "/health")[0], 200)
        self.err(self.s.call("GET", "/nope"), 404, "not_found")
        self.err(self.s.call("DELETE", "/releases", token=TOK["feed"]), 405, "method_not_allowed")

    def test_reset_validation_changes_nothing(self):
        self.s.release("libz", "1.0.0")
        bad = {"teams": [{"team_id": "t1", "token": "a"}], "deployments": [],
               "feed_token": "a", "scanner_token": "b", "ops_token": "c"}  # duplicate token
        self.err(self.s.call("POST", "/_test/reset", bad), 422, "validation_failed")
        self.assertEqual(self.s.post("feed", "/releases", {"package": "libz", "version": "1.0.0", "day": 0})[0], 409)
        for mut in (lambda b: b.update(extra=1),
                    lambda b: b["teams"].append({"team_id": "t9", "token": "zz", "x": 1}),
                    lambda b: b["deployments"].append(
                        {"deployment_id": "q", "team_id": "nope", "criticality": 1, "windows": [1]}),
                    lambda b: b["deployments"].append(
                        {"deployment_id": "q", "team_id": "t1", "criticality": 6, "windows": [1]}),
                    lambda b: b["deployments"].append(
                        {"deployment_id": "q", "team_id": "t1", "criticality": 1, "windows": [1, 1]}),
                    lambda b: b["deployments"].append(
                        {"deployment_id": "q", "team_id": "t1", "criticality": True, "windows": [1]}),
                    lambda b: b["deployments"].append(
                        {"deployment_id": "q", "team_id": "t1", "criticality": 1.0, "windows": [1]}),
                    lambda b: b["deployments"].append(
                        {"deployment_id": "q", "team_id": "t1", "criticality": 1, "windows": []}),
                    lambda b: b.update(ops_token="")):
            body = {"teams": [{"team_id": "t1", "token": "x1"}], "deployments": [],
                    "feed_token": "f", "scanner_token": "s", "ops_token": "o"}
            mut(body)
            self.err(self.s.call("POST", "/_test/reset", body), 422, "validation_failed")
        self.err(self.s.call("POST", "/_test/reset", raw=b"{not json"), 422, "validation_failed")

    def test_reset_clears_everything(self):
        self.s.release("libz", "1.0.0", day=5)
        self.s.reset()
        self.assertEqual(self.s.get("ops", "/summary")[1]["day"], 0)
        self.err(self.s.post("scanner", "/deployments/d1/scans",
                             {"day": 0, "packages": [{"package": "libz", "version": "1.0.0"}]}), 409, "unknown_release")


class TestAuth(ApiCase):
    def test_401_403_404(self):
        self.err(self.s.call("GET", "/summary"), 401, "unauthenticated")
        self.err(self.s.call("GET", "/summary", token="nope"), 401, "unauthenticated")
        self.err(self.s.call("GET", "/summary", headers={"Authorization": "Basic abc"}), 401, "unauthenticated")
        self.err(self.s.get("t1", "/summary"), 403, "forbidden")
        self.err(self.s.post("ops", "/releases", {"package": "a", "version": "1.0.0", "day": 0}), 403, "forbidden")
        self.err(self.s.post("feed", "/plans", {"day": 0, "slots": 1}), 403, "forbidden")
        self.err(self.s.get("feed", "/exposures"), 403, "forbidden")
        self.err(self.s.get("t1", "/advisories/A1"), 403, "forbidden")
        # 403 before 404 before 422; 401 before everything
        self.err(self.s.call("POST", "/releases", raw=b"junk"), 401, "unauthenticated")
        self.err(self.s.post("t1", "/deployments/zzz/scans", {}), 403, "forbidden")
        self.err(self.s.post("scanner", "/deployments/zzz/scans", {}), 404, "not_found")
        self.assertEqual(self.s.get("t1", "/deployments/d1")[0], 200)
        self.err(self.s.get("t1", "/deployments/d2"), 404, "not_found")
        self.assertEqual(self.s.get("ops", "/deployments/d2")[0], 200)
        self.err(self.s.get("ops", "/deployments/bad%20id"), 404, "not_found")

    def test_token_rotation(self):
        st, b = self.s.post("ops", "/tokens", {"team_id": "t1", "token": "new-t1", "day": 12})
        self.assertEqual((st, b), (200, {"token": {"team_id": "t1", "day": 12}}))
        self.err(self.s.get("t1", "/deployments/d1"), 401, "unauthenticated")
        self.assertEqual(self.s.get("new-t1", "/deployments/d1")[0], 200)
        # token held now or ever, by anyone
        for tok in ("new-t1", TOK["t1"], TOK["ops"], TOK["feed"], TOK["t2"]):
            self.err(self.s.post("ops", "/tokens", {"team_id": "t2", "token": tok, "day": 12}), 409, "token_taken")
        self.err(self.s.post("ops", "/tokens", {"team_id": "zz", "token": "q", "day": 12}), 404, "not_found")
        self.assertEqual(self.s.post("ops", "/tokens", {"feed": True, "token": "feed2", "day": 12})[1],
                         {"token": {"feed": True, "day": 12}})
        self.err(self.s.post("feed", "/releases", {"package": "a", "version": "1.0.0", "day": 12}), 401, "unauthenticated")
        self.assertEqual(self.s.post("feed2", "/releases", {"package": "a", "version": "1.0.0", "day": 12})[0], 201)
        self.assertEqual(self.s.post("ops", "/tokens", {"role": "scanner", "token": "sc2", "day": 12})[0], 200)
        for bad in ({"token": "x", "day": 12}, {"token": "x", "day": 12, "feed": True, "scanner": True},
                    {"token": "x", "day": 12, "feed": False}, {"team_id": "t1", "day": 12},
                    {"team_id": "t1", "token": "", "day": 12}, {"team_id": "t1", "token": "x", "day": 12, "z": 1}):
            self.err(self.s.post("ops", "/tokens", bad), 422, "validation_failed")

    def test_idempotency_scoped_to_caller_not_token(self):
        body = {"package": "a", "version": "1.0.0", "day": 1}
        st, first = self.s.post("feed", "/releases", body, key="K1")
        self.assertEqual(st, 201)
        self.s.post("ops", "/tokens", {"feed": True, "token": "feed2", "day": 1})
        self.assertEqual(self.s.post("feed2", "/releases", body, key="K1"), (201, first))


class TestValidation(ApiCase):
    def test_versions(self):
        for v in ("1.2", "01.2.3", "1.2.3.4", "1.2.3 ", "1.2.x", "", "1.2.1234567890", "-1.0.0", "1.2.3\n", "１.2.3"):
            self.err(self.s.post("feed", "/releases", {"package": "a", "version": v, "day": 0}), 422, "validation_failed")
        for v in ("0.0.0", "999999999.999999999.999999999", "10.0.0"):
            self.assertEqual(self.s.post("feed", "/releases", {"package": "a", "version": v, "day": 0})[0], 201)

    def test_names_ids_ints(self):
        for p in ("A", "-a", "a_b", "", "a" * 65):
            self.err(self.s.post("feed", "/releases", {"package": p, "version": "1.0.0", "day": 0}), 422, "validation_failed")
        self.assertEqual(self.s.post("feed", "/releases", {"package": "a" * 64, "version": "1.0.0", "day": 0})[0], 201)
        for d in (-1, 1.0, True, "1", None, 10 ** 30 if False else 1.5):
            self.err(self.s.post("feed", "/releases", {"package": "a", "version": "1.0.0", "day": d}), 422, "validation_failed")
        self.err(self.s.post("feed", "/releases", {"package": "a", "version": "1.0.0", "day": 0, "x": 1}), 422, "validation_failed")
        self.err(self.s.post("feed", "/releases", {"package": "a", "version": "1.0.0"}), 422, "validation_failed")
        self.err(self.s.call("POST", "/releases", raw=b'{"package":"a","version":"1.0.0","day":1e2}',
                             token=TOK["feed"], key="kk"), 422, "validation_failed")
        self.err(self.s.call("POST", "/releases", raw=b'{"package":"a","version":"1.0.0","day":0,"day":1}',
                             token=TOK["feed"], key="kk"), 422, "validation_failed")
        self.err(self.s.call("POST", "/releases", raw=b'[]', token=TOK["feed"], key="kk"), 422, "validation_failed")
        huge = 10 ** 40
        st, b = self.s.post("feed", "/releases", {"package": "big", "version": "1.0.0", "day": huge})
        self.assertEqual((st, b["release"]["day"]), (201, huge))
        self.assertEqual(self.s.get("ops", "/summary")[1]["day"], huge)

    def test_idempotency_key_header(self):
        body = {"package": "a", "version": "1.0.0", "day": 0}
        for key in (None, "", "x" * 201, "bad\x7fkey"):
            st, _ = self.s.call("POST", "/releases", body, token=TOK["feed"], key=key)
            self.assertEqual(st, 422, repr(key))
        self.assertEqual(self.s.call("POST", "/releases", body, token=TOK["feed"], key="x" * 200)[0], 201)

    def test_ranges(self):
        for rng in ([], [{"introduced": "1.0.0"}], [{"introduced": "2.0.0", "fixed": "1.0.0"}],
                    [{"introduced": "1.0.0", "fixed": "1.0.0"}], [{"introduced": "x", "fixed": None}],
                    [{"introduced": None, "fixed": None, "z": 1}], [{"introduced": None, "fixed": None}] * 11, "x"):
            self.err(self.s.post("feed", "/advisories", {"advisory_id": "A", "package": "p", "ranges": rng,
                                                         "severity": 1, "likelihood": 1, "day": 0}), 422, "validation_failed")
        for sev, lik in ((101, 0), (-1, 0), (0, 1001), (0, -1), (1.5, 1)):
            self.err(self.s.post("feed", "/advisories", {"advisory_id": "A", "package": "p", "ranges": [{"introduced": None, "fixed": None}],
                                                         "severity": sev, "likelihood": lik, "day": 0}), 422, "validation_failed")
        self.assertEqual(len([1 for _ in range(10)]), 10)
        ok = [{"introduced": None, "fixed": None}] * 10
        self.assertEqual(self.s.post("feed", "/advisories", {"advisory_id": "A", "package": "p", "ranges": ok,
                                                             "severity": 100, "likelihood": 1000, "day": 0})[0], 201)

    def test_check_order_validation_before_state(self):
        self.err(self.s.post("scanner", "/deployments/d1/scans", {"day": 0, "packages": [
            {"package": "a", "version": "1.0.0"}, {"package": "a", "version": "1.0.1"}]}), 422, "validation_failed")
        self.err(self.s.post("scanner", "/deployments/d1/scans", {"day": 0, "packages": [
            {"package": "a", "version": "1.0.0"}]}), 409, "unknown_release")


class TestDomain(ApiCase):
    def test_releases_and_advisories(self):
        st, b = self.s.post("feed", "/releases", {"package": "libz", "version": "1.2.0", "day": 0})
        self.assertEqual((st, b), (201, {"release": {"ecosystem": "plain", "package": "libz", "version": "1.2.0", "day": 0, "requires": []}}))
        self.err(self.s.post("feed", "/releases", {"package": "libz", "version": "1.2.0", "day": 1}), 409, "already_released")
        rng = [{"introduced": "1.0.0", "fixed": "1.2.0"}]
        b = self.s.advisory("A1", "libz", rng, sev=75, lik=120, day=3)
        self.assertEqual(b, {"advisory": {"advisory_id": "A1", "ecosystem": "plain", "package": "libz", "ranges": rng, "severity": 75,
                                          "likelihood": 120, "published_day": 3, "exploited_day": None,
                                          "amended_day": None, "withdrawn_day": None}})
        self.err(self.s.post("feed", "/advisories", {"advisory_id": "A1", "package": "libz", "ranges": rng,
                                                     "severity": 1, "likelihood": 1, "day": 3}), 409, "already_exists")
        st, b = self.s.post("feed", "/advisories/A1/exploited", {"day": 9})
        self.assertEqual((st, b["advisory"]["exploited_day"]), (200, 9))
        self.err(self.s.post("feed", "/advisories/A1/exploited", {"day": 10}), 409, "already_exploited")
        self.err(self.s.post("feed", "/advisories/ZZ/exploited", {"day": 10}), 404, "not_found")
        self.assertEqual(self.s.get("ops", "/advisories/A1")[1]["advisory"]["exploited_day"], 9)
        self.err(self.s.get("ops", "/advisories/ZZ"), 404, "not_found")

    def test_stale_time(self):
        self.s.release("a", "1.0.0", day=10)
        self.err(self.s.post("feed", "/releases", {"package": "a", "version": "1.0.1", "day": 9}), 409, "stale_time")
        self.assertEqual(self.s.post("feed", "/releases", {"package": "a", "version": "1.0.1", "day": 10})[0], 201)
        # refusals with 409 other than stale do not raise the highest day
        self.err(self.s.post("feed", "/releases", {"package": "a", "version": "1.0.1", "day": 50}), 409, "already_released")
        self.assertEqual(self.s.get("ops", "/summary")[1]["day"], 10)
        self.err(self.s.post("feed", "/releases", {"package": "a", "version": "1.0.2", "day": 9}), 409, "stale_time")
        # stale beats state errors
        self.err(self.s.post("feed", "/releases", {"package": "a", "version": "1.0.1", "day": 9}), 409, "stale_time")

    def test_scan_exposure_lifecycle(self):
        for v in ("1.0.0", "1.1.0", "1.2.0"):
            self.s.release("libz", v)
        self.s.advisory("A1", "libz", [{"introduced": "1.0.0", "fixed": "1.2.0"}], sev=75, day=1)
        st, b = self.s.post("scanner", "/deployments/d1/scans", {"day": 4, "packages": [{"package": "libz", "version": "1.0.0"}]})
        self.assertEqual(b, {"deployment": {"deployment_id": "d1", "team_id": "t1", "criticality": 3, "windows": [0, 3],
                                            "packages": [{"ecosystem": "plain", "package": "libz", "version": "1.0.0"}], "last_scan_day": 4}})
        ex = self.s.get("ops", "/exposures")[1]
        self.assertEqual(ex, {"exposures": [{"deployment_id": "d1", "advisory_id": "A1", "ecosystem": "plain", "package": "libz", "version": "1.0.0",
                                             "via": ["libz"], "opened_day": 4, "fix_by": 34, "exploited": False, "overdue": False, "accepted_until": None}], "has_more": False})
        self.s.scan("d1", [("libz", "1.1.0")], 6)  # still exposed: same exposure, new version
        e = self.s.get("ops", "/exposures")[1]["exposures"][0]
        self.assertEqual((e["version"], e["opened_day"], e["fix_by"]), ("1.1.0", 4, 34))
        self.s.scan("d1", [("libz", "1.2.0")], 8)
        self.assertEqual(self.s.get("ops", "/exposures")[1]["exposures"], [])
        self.s.scan("d1", [("libz", "1.0.0")], 20)  # holds again => new exposure
        e = self.s.get("ops", "/exposures")[1]["exposures"][0]
        self.assertEqual((e["opened_day"], e["fix_by"], e["overdue"]), (20, 50, False))
        self.s.scan("d1", [], 21)
        self.assertEqual(self.s.get("ops", "/exposures")[1]["exposures"], [])
        self.assertEqual(self.s.get("ops", "/deployments/d1")[1]["deployment"]["packages"], [])
        # advisory publication opens exposures for deployments already running
        self.s.scan("d1", [("libz", "1.0.0")], 22)
        self.s.advisory("A2", "libz", [{"introduced": None, "fixed": None}], sev=95, day=25)
        ids = {(x["advisory_id"], x["opened_day"], x["fix_by"]) for x in self.s.get("ops", "/exposures")[1]["exposures"]}
        self.assertEqual(ids, {("A1", 22, 52), ("A2", 25, 32)})

    def test_overdue_exploited_summary_weights(self):
        self.s.release("p", "1.0.0")
        self.s.advisory("A", "p", [{"introduced": None, "fixed": None}], sev=40, day=0)   # +90
        self.s.advisory("B", "p", [{"introduced": None, "fixed": None}], sev=95, day=0)   # +7
        self.s.scan("d1", [("p", "1.0.0")], 1)                                            # crit 3
        self.s.post("feed", "/advisories/B/exploited", {"day": 2})
        self.assertEqual(self.s.get("ops", "/summary")[1],
                         {"day": 2, "open_exposures": 2, "overdue": 0, "exploited_open": 1, "risk": 3 * 40 + 3 * 95 * 10})
        self.s.post("ops", "/deployments/d1/changes", {"day": 9, "criticality": 5})
        # day 9 > fix_by 8 for B => overdue, x5
        self.assertEqual(self.s.get("ops", "/summary")[1],
                         {"day": 9, "open_exposures": 2, "overdue": 1, "exploited_open": 1, "risk": 5 * 40 + 5 * 95 * 10 * 5})
        e = self.s.get("ops", "/exposures")[1]["exposures"]
        self.assertEqual([(x["advisory_id"], x["exploited"], x["overdue"]) for x in e], [("A", False, False), ("B", True, True)])

    def test_exposure_listing_paging_and_access(self):
        self.s.reset(deployments=[{"deployment_id": "d%d" % i, "team_id": "t1" if i % 2 else "t2", "criticality": 1, "windows": [0]}
                                  for i in range(1, 6)])
        self.s.release("p", "1.0.0")
        for a in ("A3", "A1", "A2"):
            self.s.advisory(a, "p", [{"introduced": None, "fixed": None}], sev=10)
        for i in range(1, 6):
            self.s.scan("d%d" % i, [("p", "1.0.0")], 1)
        full = self.s.get("ops", "/exposures?limit=500")[1]
        keys = [(x["deployment_id"], x["advisory_id"]) for x in full["exposures"]]
        self.assertEqual(keys, sorted(keys))
        self.assertEqual(len(keys), 15)
        got, after = [], None
        while True:
            q = "/exposures?limit=4" + ("&after=%s/%s" % after if after else "")
            b = self.s.get("ops", q)[1]
            got += [(x["deployment_id"], x["advisory_id"]) for x in b["exposures"]]
            if not b["has_more"]:
                break
            after = got[-1]
        self.assertEqual(got, keys)
        self.assertEqual(self.s.get("ops", "/exposures?limit=15")[1]["has_more"], False)
        self.assertEqual(self.s.get("ops", "/exposures?limit=14")[1]["has_more"], True)
        t1 = self.s.get("t1", "/exposures")[1]["exposures"]
        self.assertEqual({x["deployment_id"] for x in t1}, {"d1", "d3", "d5"})
        self.assertEqual(len(self.s.get("ops", "/exposures?deployment_id=d2")[1]["exposures"]), 3)
        self.err(self.s.get("t1", "/exposures?deployment_id=d2"), 404, "not_found")
        self.err(self.s.get("ops", "/exposures?deployment_id=nope"), 404, "not_found")
        for q in ("limit=0", "limit=501", "limit=abc", "limit=-1", "limit=", "after=d1", "after=d1/", "after=/A1", "after=a/b/c"):
            self.err(self.s.get("ops", "/exposures?" + q), 422, "validation_failed")
        self.assertEqual(self.s.get("ops", "/exposures?after=d5/A3")[1], {"exposures": [], "has_more": False})

    def test_changes(self):
        self.s.release("p", "1.0.0")
        self.s.advisory("A", "p", [{"introduced": None, "fixed": None}], sev=50)
        self.s.scan("d1", [("p", "1.0.0")], 2)
        st, b = self.s.post("ops", "/deployments/d1/changes", {"day": 20, "criticality": 5, "windows": [1, 4]})
        self.assertEqual((st, b["deployment"]["criticality"], b["deployment"]["windows"]), (200, 5, [1, 4]))
        self.assertEqual(self.s.get("ops", "/exposures")[1]["exposures"][0]["fix_by"], 92)
        self.err(self.s.post("ops", "/deployments/d1/changes", {"day": 21}), 422, "validation_failed")
        self.err(self.s.post("ops", "/deployments/d1/changes", {"day": 21, "criticality": 0}), 422, "validation_failed")
        self.err(self.s.post("ops", "/deployments/d1/changes", {"day": 5, "criticality": 2}), 409, "stale_time")
        self.err(self.s.post("ops", "/deployments/nope/changes", {"day": 21, "criticality": 2}), 404, "not_found")


class TestIdempotency(ApiCase):
    def test_replay_and_reuse(self):
        body = {"package": "a", "version": "1.0.0", "day": 3}
        r1 = self.s.post("feed", "/releases", body, key="same")
        self.assertEqual(r1[0], 201)
        self.assertEqual(self.s.post("feed", "/releases", body, key="same"), r1)
        self.err(self.s.post("feed", "/releases", dict(body, version="1.0.1"), key="same"), 409, "idempotency_key_reuse")
        self.err(self.s.post("feed", "/advisories", {"advisory_id": "X", "package": "a", "ranges": [{"introduced": None, "fixed": None}],
                                                     "severity": 1, "likelihood": 1, "day": 3}, key="same"), 409, "idempotency_key_reuse")
        # different caller, same key: independent
        self.assertEqual(self.s.post("ops", "/plans", {"day": 3, "slots": 1}, key="same")[0], 201)

    def test_refusals_are_replayed_and_stale_does_not_hide_repeats(self):
        self.s.release("a", "1.0.0", day=5)
        body = {"package": "a", "version": "1.0.0", "day": 5}
        r = self.s.post("feed", "/releases", body, key="r1")
        self.assertEqual(r[0], 409)
        self.assertEqual(self.s.post("feed", "/releases", body, key="r1"), r)
        ok = {"package": "a", "version": "1.0.1", "day": 5}
        first = self.s.post("feed", "/releases", ok, key="r2")
        self.s.release("a", "1.0.2", day=9)  # time moves on
        self.assertEqual(self.s.post("feed", "/releases", ok, key="r2"), first)  # not stale_time
        stale = {"package": "a", "version": "1.0.3", "day": 1}
        s1 = self.s.post("feed", "/releases", stale, key="r3")
        self.assertEqual(s1[1]["error"]["code"], "stale_time")
        self.assertEqual(self.s.post("feed", "/releases", stale, key="r3"), s1)
        # no second release, no second plan
        p = self.s.post("ops", "/plans", {"day": 12, "slots": 3}, key="pl")
        self.assertEqual(self.s.post("ops", "/plans", {"day": 12, "slots": 3}, key="pl"), p)
        self.err(self.s.post("ops", "/plans", {"day": 12, "slots": 3}, key="pl2"), 409, "already_planned")

    def test_validation_errors_are_not_stored(self):
        self.err(self.s.post("feed", "/releases", {"package": "A", "version": "1.0.0", "day": 0}, key="v"), 422, "validation_failed")
        self.assertEqual(self.s.post("feed", "/releases", {"package": "a", "version": "1.0.0", "day": 0}, key="v")[0], 201)


if __name__ == "__main__":
    unittest.main()
