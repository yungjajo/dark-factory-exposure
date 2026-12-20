"""Spec-derived black-box checks. Test names carry the requirement id (R-ids of the architect catalog).
Run: EXPOSURE_BASE=http://127.0.0.1:8080 python -m unittest -v test_contract
"""
import unittest
import uuid
from common import *


class Base(unittest.TestCase):
    def setUp(self):
        std_reset()


class R6_Runtime(Base):
    def test_R6_health(self):
        s, j, _ = call("GET", "/health")
        self.assertEqual(s, 200)

    def test_R6_reset_204_and_invalid_changes_nothing(self):
        release("p1", "1.0.0", 5)
        bad = {"teams": [{"team_id": "t1", "token": "a"}], "deployments": [
            {"deployment_id": "x", "team_id": "nope", "criticality": 3, "windows": [0]}],
               "feed_token": "f", "scanner_token": "s", "ops_token": "o"}
        s, j, _ = call("POST", "/_test/reset", body=bad)
        self.assertEqual((s, err_code(j)), (422, "validation_failed"))
        # old state intact
        s, j = release("p1", "1.0.0", 5)
        self.assertEqual((s, err_code(j)), (409, "already_released"))

    def test_R6_reset_validation_cases(self):
        base = lambda **kw: dict({"teams": [{"team_id": "t1", "token": "a"}],
                                  "deployments": [{"deployment_id": "d1", "team_id": "t1", "criticality": 3, "windows": [0]}],
                                  "feed_token": "f", "scanner_token": "s", "ops_token": "o"}, **kw)
        dep = lambda **kw: [dict({"deployment_id": "d1", "team_id": "t1", "criticality": 3, "windows": [0]}, **kw)]
        cases = {
            "crit0": base(deployments=dep(criticality=0)),
            "crit6": base(deployments=dep(criticality=6)),
            "crit_float": base(deployments=dep(criticality=3.0)),
            "crit_bool": base(deployments=dep(criticality=True)),
            "windows_empty": base(deployments=dep(windows=[])),
            "windows_dup": base(deployments=dep(windows=[1, 1])),
            "windows_7": base(deployments=dep(windows=[7])),
            "windows_neg": base(deployments=dep(windows=[-1])),
            "dup_token": base(feed_token="a"),
            "dup_ops_scan": base(ops_token="s"),
            "empty_token": base(ops_token=""),
            "bad_dep_id": base(deployments=dep(deployment_id="a b")),
            "dup_dep": base(deployments=dep() + dep()),
            "dup_team": base(teams=[{"team_id": "t1", "token": "a"}, {"team_id": "t1", "token": "b"}]),
            "extra_top": base(extra=1),
            "extra_dep": base(deployments=dep(zzz=1)),
            "extra_team": base(teams=[{"team_id": "t1", "token": "a", "x": 1}]),
            "missing_ops": {k: v for k, v in base().items() if k != "ops_token"},
            "id65": base(deployments=dep(deployment_id="a" * 65)),
        }
        for name, body in cases.items():
            s, j, _ = call("POST", "/_test/reset", body=body)
            self.assertEqual((s, err_code(j)), (422, "validation_failed"), name)
        s, j, _ = call("POST", "/_test/reset", raw="{not json")
        self.assertEqual(s, 422)
        # valid edge: 64-char id, all 7 windows, crit 1 and 5
        ok = base(deployments=dep(deployment_id="A" * 64, criticality=5, windows=[0, 1, 2, 3, 4, 5, 6]))
        s, j, _ = call("POST", "/_test/reset", body=ok)
        self.assertEqual(s, 204)
        std_reset()

    def test_R6_reset_clears_everything(self):
        release("p1", "1.0.0", 9)
        advisory("A1", "p1", [rng(None, None)], day=9)
        scan("d1", [("p1", "1.0.0")], 9)
        std_reset()
        self.assertEqual(expos()["exposures"], [])
        s, j = get("/advisories/A1", OPS)
        self.assertEqual(s, 404)
        s, j = release("p1", "1.0.0", 0)  # highest day back to 0 and release gone
        self.assertEqual(s, 201)
        s, j = get("/summary", OPS)
        self.assertEqual(j, {"day": 0, "open_exposures": 0, "overdue": 0, "exploited_open": 0, "risk": 0})

    def test_R6_error_shape_unknown_field_nested(self):
        s, j = post("/releases", FEED, {"package": "p", "version": "1.0.0", "day": 0, "x": 1})
        self.assertEqual((s, err_code(j)), (422, "validation_failed"))
        self.assertIsInstance(j["error"]["message"], str)
        s, j = advisory("A1", "p", [{"introduced": None, "fixed": None, "z": 1}])
        self.assertEqual((s, err_code(j)), (422, "validation_failed"))
        s, j = post("/deployments/d1/scans", SCAN, {"day": 0, "packages": [{"package": "p", "version": "1.0.0", "z": 1}]})
        self.assertEqual((s, err_code(j)), (422, "validation_failed"))
        s, j = post("/releases", FEED, [1])
        self.assertEqual((s, err_code(j)), (422, "validation_failed"))
        s, j = post("/releases", FEED, None)
        self.assertEqual(s, 422)

    def test_R6_check_order(self):
        # token before role before path before body before key-reuse before stale before state
        s, j = post("/deployments/nope/scans", "bogus", {"day": 0, "packages": []})
        self.assertEqual((s, err_code(j)), (401, "unauthenticated"))
        s, j = post("/deployments/nope/scans", FEED, {"day": 0, "packages": []})
        self.assertEqual((s, err_code(j)), (403, "forbidden"))
        s, j = post("/deployments/nope/scans", SCAN, {"day": "x"})
        self.assertEqual((s, err_code(j)), (404, "not_found"))
        s, j = release("p", "1.0.0", 10)
        self.assertEqual(s, 201)
        s, j = post("/releases", FEED, {"package": "p", "version": "bad", "day": 3})  # stale + invalid -> 422
        self.assertEqual((s, err_code(j)), (422, "validation_failed"))
        s, j = release("p", "1.0.0", 3)  # stale + already_released -> stale_time
        self.assertEqual((s, err_code(j)), (409, "stale_time"))
        s, j = scan("d1", [("zz", "1.0.0")], 3)  # stale + unknown_release -> stale_time
        self.assertEqual((s, err_code(j)), (409, "stale_time"))
        s, j = scan("d1", [("zz", "1.0.0")], 10)
        self.assertEqual((s, err_code(j)), (409, "unknown_release"))
        # team token on a ops endpoint with an unknown deployment: 403 not 404
        s, j = post("/deployments/nope/changes", T1, {"day": 10, "criticality": 2})
        self.assertEqual(s, 403)
        # missing Authorization on a GET
        s, j, _ = call("GET", "/summary")
        self.assertEqual((s, err_code(j)), (401, "unauthenticated"))
        # key problems are body-level 422, before auth? (auth first)
        s, j, _ = call("POST", "/releases", None, {"package": "p", "version": "1.0.0", "day": 0}, key=None)
        self.assertEqual(s, 401)

    def test_R6_unknown_path_ids_404(self):
        for tok in (OPS,):
            self.assertEqual(get("/deployments/zzz", tok)[0], 404)
            self.assertEqual(get("/advisories/zzz", tok)[0], 404)
        s, j = post("/advisories/zzz/exploited", FEED, {"day": 0})
        self.assertEqual((s, err_code(j)), (404, "not_found"))


class R4_Days(Base):
    def test_R4_stale_time_and_equal_day_ok(self):
        self.assertEqual(release("p", "1.0.0", 10)[0], 201)
        self.assertEqual(release("p", "1.0.1", 10)[0], 201)
        s, j = release("p", "1.0.2", 9)
        self.assertEqual((s, err_code(j)), (409, "stale_time"))
        s, j = get("/summary", OPS)
        self.assertEqual(j["day"], 10)

    def test_R4_day_only_rises_on_success(self):
        release("p", "1.0.0", 5)
        s, j = release("p", "1.0.0", 50)  # 409 already_released must not raise the day
        self.assertEqual(s, 409)
        self.assertEqual(get("/summary", OPS)[1]["day"], 5)
        s, j = scan("d1", [("zz", "1.0.0")], 60)  # unknown_release
        self.assertEqual(s, 409)
        self.assertEqual(get("/summary", OPS)[1]["day"], 5)
        s, j = post("/releases", FEED, {"package": "q", "version": "x", "day": 70})
        self.assertEqual(s, 422)
        self.assertEqual(get("/summary", OPS)[1]["day"], 5)
        self.assertEqual(release("q", "1.0.0", 6)[0], 201)

    def test_R4_day_validation(self):
        for d in (-1, "3", 1.5, True, None, 3.0):
            s, j = post("/releases", FEED, {"package": "p", "version": "1.0.0", "day": d})
            self.assertEqual((s, err_code(j)), (422, "validation_failed"), repr(d))
        s, j = post("/releases", FEED, {"package": "p", "version": "1.0.0"})
        self.assertEqual(s, 422)
        self.assertEqual(release("p", "1.0.0", 0)[0], 201)

    def test_R4_huge_day_exact(self):
        big = 10 ** 30 + 7
        s, j = release("p", "1.0.0", big)
        self.assertEqual(s, 201, j)
        self.assertEqual(j["release"]["day"], big)
        self.assertEqual(get("/summary", OPS)[1]["day"], big)
        s, j = release("p", "1.0.1", big - 1)
        self.assertEqual(err_code(j), "stale_time")

    def test_R4_all_mutating_endpoints_carry_day(self):
        release("p", "1.0.0", 0)
        advisory("A1", "p", [rng(None, None)], day=0)
        for path, tok, body in [
            ("/advisories/A1/exploited", FEED, {}),
            ("/deployments/d1/scans", SCAN, {"packages": []}),
            ("/deployments/d1/changes", OPS, {"criticality": 2}),
            ("/tokens", OPS, {"team_id": "t1", "token": "newtok"}),
            ("/plans", OPS, {"slots": 1}),
        ]:
            s, j = post(path, tok, body)
            self.assertEqual((s, err_code(j)), (422, "validation_failed"), path)


class R5_Validation(Base):
    def test_R5_versions(self):
        bad = ["01.0.0", "1.0", "1.0.0.0", "a.b.c", "1.0.0 ", " 1.0.0", "-1.0.0", "1.0.+1", "1..0", "", "1.0.00",
               "1234567890.0.0", "1.0.1234567890", "v1.0.0", "1.0.0-rc1", "١.٠.٠", "1.0.0\n"]
        for v in bad:
            s, j = post("/releases", FEED, {"package": "p", "version": v, "day": 0})
            self.assertEqual((s, err_code(j)), (422, "validation_failed"), repr(v))
        for v in (1, None, ["1.0.0"], 1.0):
            s, j = post("/releases", FEED, {"package": "p", "version": v, "day": 0})
            self.assertEqual(s, 422, repr(v))
        for v in ("0.0.0", "999999999.999999999.999999999", "10.20.30"):
            s, j = release("p", v, 0)
            self.assertEqual(s, 201, v)
            self.assertEqual(j["release"]["version"], v)

    def test_R5_version_numeric_compare(self):
        release("p", "1.9.0"); release("p", "1.10.0")
        advisory("A1", "p", [rng("1.0.0", "1.10.0")])
        scan("d1", [("p", "1.9.0")], 0)
        self.assertEqual(len(expos()["exposures"]), 1)
        scan("d1", [("p", "1.10.0")], 0)
        self.assertEqual(len(expos()["exposures"]), 0)

    def test_R5_names_and_ids(self):
        for n in ("A", "-a", "a_b", "a" * 65, "", "a b", "a.b", "é"):
            s, j = post("/releases", FEED, {"package": n, "version": "1.0.0", "day": 0})
            self.assertEqual((s, err_code(j)), (422, "validation_failed"), repr(n))
        for n in ("0", "a-", "a" * 64, "0-0"):
            self.assertEqual(release(n, "1.0.0")[0], 201, n)
        for i in ("", "a" * 65, "a b", "a/b", "a#", "é"):
            s, j = advisory(i, "p", [rng()])
            self.assertEqual(s, 422, repr(i))
        for i in ("A_.:-", "a" * 64, "1"):
            self.assertEqual(advisory(i, "p", [rng()])[0], 201, i)

    def test_R5_ranges(self):
        for rs in ([], [rng("1.0.0", "1.0.0")], [rng("2.0.0", "1.0.0")], [rng()] * 11, "x", [None],
                   [{"introduced": "1.0.0"}], [{"fixed": "1.0.0"}], [{"introduced": "01.0.0", "fixed": None}]):
            s, j = advisory("Ax", "p", rs)
            self.assertEqual((s, err_code(j)), (422, "validation_failed"), repr(rs))
        for rs in ([rng()], [rng("1.0.0", None)], [rng(None, "1.0.0")], [rng("1.0.0", "1.0.1")], [rng()] * 10):
            s, j = advisory("A" + uuid.uuid4().hex[:8], "p", rs)
            self.assertEqual(s, 201, repr(rs))

    def test_R5_severity_likelihood(self):
        for sev, lik in ((101, 0), (-1, 0), (0, 1001), (0, -1), (True, 0), (0, True), ("5", 0), (5.5, 0), (5.0, 0), (None, 0)):
            s, j = advisory("Ax", "p", [rng()], sev=sev, lik=lik)
            self.assertEqual((s, err_code(j)), (422, "validation_failed"), (sev, lik))
        self.assertEqual(advisory("A1", "p", [rng()], sev=0, lik=0)[0], 201)
        self.assertEqual(advisory("A2", "p", [rng()], sev=100, lik=1000)[0], 201)


class R7_Auth(Base):
    def test_R7_matrix(self):
        release("p", "1.0.0", 0)
        advisory("A1", "p", [rng()], day=0)
        # (method, path, body, allowed token, forbidden tokens)
        rows = [
            ("POST", "/releases", {"package": "q", "version": "1.0.0", "day": 0}, FEED, [SCAN, OPS, T1]),
            ("POST", "/advisories", {"advisory_id": "Z", "package": "p", "ranges": [rng()], "severity": 1, "likelihood": 1, "day": 0}, FEED, [SCAN, OPS, T1]),
            ("POST", "/advisories/A1/exploited", {"day": 0}, FEED, [SCAN, OPS, T1]),
            ("POST", "/deployments/d1/scans", {"day": 0, "packages": []}, SCAN, [FEED, OPS, T1]),
            ("POST", "/deployments/d1/changes", {"day": 0, "criticality": 2}, OPS, [FEED, SCAN, T1]),
            ("POST", "/plans", {"day": 0, "slots": 1}, OPS, [FEED, SCAN, T1]),
            ("GET", "/summary", None, OPS, [FEED, SCAN, T1]),
            ("GET", "/advisories/A1", None, OPS, [FEED, SCAN, T1]),
            ("GET", "/exposures", None, OPS, [FEED, SCAN]),
            ("GET", "/deployments/d1", None, OPS, [FEED, SCAN]),
            ("POST", "/tokens", {"team_id": "t1", "token": "zz1", "day": 0}, OPS, [FEED, SCAN, T1]),
        ]
        for m, path, body, ok, bad in rows:
            for tok in bad:
                s, j, _ = call(m, path, tok, body, key=uuid.uuid4().hex)
                self.assertEqual((s, err_code(j)), (403, "forbidden"), (path, tok))
            for tok in (None, "nope"):
                s, j, _ = call(m, path, tok, body, key=uuid.uuid4().hex)
                self.assertEqual((s, err_code(j)), (401, "unauthenticated"), (path, tok))
            s, j, _ = call(m, path, ok, body, key=uuid.uuid4().hex)
            self.assertIn(s, (200, 201), (path, j))

    def test_R7_malformed_authorization(self):
        for h in ("Basic abc", "Bearer", OPS, "Bearer  " + OPS):
            s, j, _ = call("GET", "/summary", headers={"Authorization": h})
            self.assertEqual(s, 401, h)

    def test_R7_team_isolation(self):
        s, j = get("/deployments/d1", T1)
        self.assertEqual(s, 200)
        self.assertEqual(j["deployment"]["last_scan_day"], None)
        self.assertEqual(j["deployment"]["packages"], [])
        s, j = get("/deployments/d3", T1)
        self.assertEqual((s, err_code(j)), (404, "not_found"))
        s, j = get("/deployments/d3", T2)
        self.assertEqual(s, 200)
        release("p", "1.0.0")
        advisory("A1", "p", [rng()])
        scan("d1", [("p", "1.0.0")], 0); scan("d3", [("p", "1.0.0")], 0)
        self.assertEqual([e["deployment_id"] for e in expos(T1)["exposures"]], ["d1"])
        self.assertEqual([e["deployment_id"] for e in expos(T2)["exposures"]], ["d3"])
        self.assertEqual([e["deployment_id"] for e in expos(OPS)["exposures"]], ["d1", "d3"])
        s, j = get("/exposures?deployment_id=d3", T1)
        self.assertEqual((s, err_code(j)), (404, "not_found"))
        s, j = get("/exposures?deployment_id=nope", OPS)
        self.assertEqual((s, err_code(j)), (404, "not_found"))
        self.assertEqual([e["deployment_id"] for e in expos(T1, "?deployment_id=d1")["exposures"]], ["d1"])
        self.assertEqual(expos(T1, "?deployment_id=d2")["exposures"], [])

    def test_R7_tokens_rotation(self):
        s, j = post("/tokens", OPS, {"team_id": "t1", "token": "T1-new", "day": 3})
        self.assertEqual(s, 200)
        self.assertEqual(j, {"token": {"team_id": "t1", "day": 3}})
        self.assertNotIn("T1-new", json.dumps(j))
        self.assertEqual(get("/deployments/d1", T1)[0], 401)
        self.assertEqual(get("/deployments/d1", "T1-new")[0], 200)
        # rotated-away token is "held"; so are every other caller's
        for t in (T1, T2, FEED, SCAN, OPS, "T1-new"):
            s, j = post("/tokens", OPS, {"team_id": "t2", "token": t, "day": 3})
            self.assertEqual((s, err_code(j)), (409, "token_taken"), t)
        s, j = post("/tokens", OPS, {"team_id": "nope", "token": "zzz", "day": 3})
        self.assertEqual((s, err_code(j)), (404, "not_found"))
        for body in ({"team_id": "t1", "token": "q", "day": 3, "x": 1}, {"token": "q", "day": 3},
                     {"team_id": "t1", "token": "", "day": 3}, {"team_id": "t1", "day": 3},
                     {"team_id": "t1", "token": 5, "day": 3}):
            s, j = post("/tokens", OPS, body)
            self.assertEqual((s, err_code(j)), (422, "validation_failed"), body)
        # feed rotation
        s, j = post("/tokens", OPS, {"feed": True, "token": "feed2", "day": 4})
        if s == 200:  # selector spelling is ambiguous in spec (A1): informational
            self.assertEqual(release("p", "1.0.0", 4, token=FEED)[0], 401)
            self.assertEqual(release("p", "1.0.0", 4, token="feed2")[0], 201)
        # ops itself keeps working
        self.assertEqual(get("/summary", OPS)[0], 200)

    def test_R7_rotation_keeps_idempotency_keys(self):
        k = "keep-" + uuid.uuid4().hex
        s1, j1, _ = call("POST", "/releases", FEED, {"package": "p", "version": "1.0.0", "day": 0}, key=k)
        self.assertEqual(s1, 201)
        post("/tokens", OPS, {"feed": True, "token": "feed-new", "day": 0})
        s2, j2, _ = call("POST", "/releases", "feed-new", {"package": "p", "version": "1.0.0", "day": 0}, key=k)
        if s2 != 401:  # only meaningful if the feed selector spelling was accepted
            self.assertEqual((s2, j2), (s1, j1))


class R8_R9_ReleasesAdvisories(Base):
    def test_R8_release_shape_and_duplicates(self):
        s, j = release("libz", "1.2.0", 0)
        self.assertEqual((s, j), (201, {"release": {"package": "libz", "version": "1.2.0", "day": 0}}))
        s, j = release("libz", "1.2.0", 1)
        self.assertEqual((s, err_code(j)), (409, "already_released"))
        self.assertEqual(release("libz", "1.2.1", 1)[0], 201)
        self.assertEqual(release("libx", "1.2.0", 1)[0], 201)

    def test_R9_advisory_shape_exploit(self):
        rs = [{"introduced": "1.0.0", "fixed": "1.2.0"}]
        s, j = advisory("A1", "libz", rs, sev=75, lik=120, day=3)
        self.assertEqual(s, 201)
        self.assertEqual(j, {"advisory": {"advisory_id": "A1", "package": "libz", "ranges": rs, "severity": 75,
                                          "likelihood": 120, "published_day": 3, "exploited_day": None}})
        s, j = advisory("A1", "libz", rs, day=4)
        self.assertEqual((s, err_code(j)), (409, "already_exists"))
        s, j = post("/advisories/A1/exploited", FEED, {"day": 9})
        self.assertEqual(s, 200)
        self.assertEqual(j["advisory"]["exploited_day"], 9)
        self.assertEqual(j["advisory"]["published_day"], 3)
        s, j = post("/advisories/A1/exploited", FEED, {"day": 10})
        self.assertEqual((s, err_code(j)), (409, "already_exploited"))
        s, j = get("/advisories/A1", OPS)
        self.assertEqual((s, j["advisory"]["exploited_day"], j["advisory"]["ranges"]), (200, 9, rs))
        s, j = post("/advisories/A1/exploited", FEED, {"day": 9, "x": 1})
        self.assertEqual(s, 422)

    def test_R9_exploited_stale(self):
        release("p", "1.0.0", 20)
        advisory("A1", "p", [rng()], day=20)
        s, j = post("/advisories/A1/exploited", FEED, {"day": 19})
        self.assertEqual((s, err_code(j)), (409, "stale_time"))
        self.assertIsNone(get("/advisories/A1", OPS)[1]["advisory"]["exploited_day"])


class R10_Scans(Base):
    def test_R10_scan_replace_and_order(self):
        for p, v in (("b", "1.0.0"), ("a", "1.0.0"), ("c", "2.0.0"), ("a", "1.1.0")):
            release(p, v)
        s, j = scan("d1", [("c", "2.0.0"), ("a", "1.0.0"), ("b", "1.0.0")], 4)
        self.assertEqual(s, 200)
        dep = j["deployment"]
        self.assertEqual(dep, {"deployment_id": "d1", "team_id": "t1", "criticality": 3, "windows": [0, 3],
                               "packages": [{"package": "a", "version": "1.0.0"}, {"package": "b", "version": "1.0.0"},
                                            {"package": "c", "version": "2.0.0"}], "last_scan_day": 4})
        s, j = scan("d1", [("a", "1.1.0")], 5)
        self.assertEqual(j["deployment"]["packages"], [{"package": "a", "version": "1.1.0"}])
        self.assertEqual(get("/deployments/d1", OPS)[1]["deployment"]["last_scan_day"], 5)
        s, j = scan("d1", [], 6)
        self.assertEqual((s, j["deployment"]["packages"], j["deployment"]["last_scan_day"]), (200, [], 6))

    def test_R10_scan_errors_change_nothing(self):
        release("a", "1.0.0"); release("a", "1.1.0")
        scan("d1", [("a", "1.0.0")], 1)
        s, j = scan("d1", [("a", "1.0.0"), ("a", "1.1.0")], 2)
        self.assertEqual((s, err_code(j)), (422, "validation_failed"))
        s, j = scan("d1", [("a", "9.9.9")], 2)
        self.assertEqual((s, err_code(j)), (409, "unknown_release"))
        s, j = scan("d1", [("a", "1.0.0"), ("zz", "1.0.0")], 2)
        self.assertEqual((s, err_code(j)), (409, "unknown_release"))
        d = get("/deployments/d1", OPS)[1]["deployment"]
        self.assertEqual((d["packages"], d["last_scan_day"]), ([{"package": "a", "version": "1.0.0"}], 1))
        s, j = post("/deployments/d1/scans", SCAN, {"day": 2, "packages": "x"})
        self.assertEqual(s, 422)
        s, j = post("/deployments/d1/scans", SCAN, {"day": 2})
        self.assertEqual(s, 422)

    def test_R10_changes(self):
        s, j = post("/deployments/d1/changes", OPS, {"day": 20, "criticality": 5, "windows": [1, 4]})
        self.assertEqual(s, 200)
        d = j["deployment"]
        self.assertEqual((d["criticality"], d["windows"]), (5, [1, 4]))
        self.assertEqual(get("/deployments/d1", T1)[1]["deployment"]["windows"], [1, 4])
        s, j = post("/deployments/d1/changes", OPS, {"day": 21, "criticality": 2})
        self.assertEqual((j["deployment"]["criticality"], j["deployment"]["windows"]), (2, [1, 4]))
        s, j = post("/deployments/d1/changes", OPS, {"day": 22, "windows": [6]})
        self.assertEqual((j["deployment"]["criticality"], j["deployment"]["windows"]), (2, [6]))
        for body in ({"day": 23}, {"day": 23, "criticality": 0}, {"day": 23, "criticality": 6},
                     {"day": 23, "windows": []}, {"day": 23, "windows": [1, 1]}, {"day": 23, "windows": [7]},
                     {"day": 23, "criticality": 1, "x": 1}, {"day": 23, "team_id": "t2"}):
            s, j = post("/deployments/d1/changes", OPS, body)
            self.assertEqual((s, err_code(j)), (422, "validation_failed"), body)
        s, j = post("/deployments/d1/changes", OPS, {"day": 5, "criticality": 1})
        self.assertEqual((s, err_code(j)), (409, "stale_time"))
        self.assertEqual(get("/deployments/d1", OPS)[1]["deployment"]["criticality"], 2)

    def test_R10_scan_does_not_require_unchanged_windows_etc(self):
        release("p", "1.0.0")
        s, j = scan("d2", [("p", "1.0.0")], 0)
        self.assertEqual(j["deployment"]["windows"], [1])


class R11_Exposures(Base):
    def test_R11_open_by_scan_and_shape(self):
        release("libz", "1.0.0", 0); release("libz", "1.2.0", 0)
        advisory("A1", "libz", [rng("1.0.0", "1.2.0")], sev=75, lik=120, day=3)
        self.assertEqual(expos()["exposures"], [])
        scan("d1", [("libz", "1.0.0")], 4)
        self.assertEqual(expos(), {"exposures": [{"deployment_id": "d1", "advisory_id": "A1", "package": "libz",
                                                  "version": "1.0.0", "opened_day": 4, "fix_by": 34,
                                                  "exploited": False, "overdue": False}], "has_more": False})
        scan("d1", [("libz", "1.2.0")], 5)
        self.assertEqual(expos()["exposures"], [])

    def test_R11_open_by_advisory_publication_even_without_release(self):
        release("p", "1.0.0", 0)
        scan("d1", [("p", "1.0.0")], 1)
        advisory("A1", "p", [rng(None, "2.0.0")], sev=95, day=8)
        e = expos()["exposures"]
        self.assertEqual([(x["opened_day"], x["fix_by"]) for x in e], [(8, 15)])
        s, j = advisory("A2", "nopkg", [rng()], day=8)  # no release of that package: fine
        self.assertEqual(s, 201)
        # a later release of nopkg does not alter anything running
        self.assertEqual(len(expos()["exposures"]), 1)

    def test_R11_fix_by_thresholds(self):
        release("p", "1.0.0")
        scan("d1", [("p", "1.0.0")], 0)
        for sev, add in ((100, 7), (90, 7), (89, 30), (70, 30), (69, 90), (40, 90), (39, 180), (0, 180)):
            advisory("S%d" % sev, "p", [rng()], sev=sev, day=10)
        got = {e["advisory_id"]: e["fix_by"] - e["opened_day"] for e in expos()["exposures"]}
        want = {"S100": 7, "S90": 7, "S89": 30, "S70": 30, "S69": 90, "S40": 90, "S39": 180, "S0": 180}
        self.assertEqual(got, want)

    def test_R11_overdue_exploited_strict(self):
        release("p", "1.0.0")
        advisory("A1", "p", [rng()], sev=95, day=0)
        scan("d1", [("p", "1.0.0")], 0)  # opened 0 fix_by 7
        release("q", "1.0.0", 7)
        e = expos()["exposures"][0]
        self.assertEqual((e["overdue"], e["fix_by"]), (False, 7))
        release("q", "1.0.1", 8)
        self.assertTrue(expos()["exposures"][0]["overdue"])
        self.assertFalse(expos()["exposures"][0]["exploited"])
        post("/advisories/A1/exploited", FEED, {"day": 8})
        self.assertTrue(expos()["exposures"][0]["exploited"])

    def test_R11_fixby_never_changes_and_reopen_is_new(self):
        release("p", "1.0.0"); release("p", "2.0.0"); release("p", "1.5.0")
        advisory("A1", "p", [rng("1.0.0", "2.0.0")], sev=50, day=0)
        scan("d1", [("p", "1.0.0")], 1)
        scan("d1", [("p", "1.5.0")], 5)  # still inside: same exposure, version updates
        e = expos()["exposures"][0]
        self.assertEqual((e["opened_day"], e["fix_by"], e["version"]), (1, 91, "1.5.0"))
        post("/deployments/d1/changes", OPS, {"day": 6, "criticality": 5})
        self.assertEqual(expos()["exposures"][0]["fix_by"], 91)
        scan("d1", [("p", "2.0.0")], 7)
        self.assertEqual(expos()["exposures"], [])
        scan("d1", [("p", "1.0.0")], 20)
        e = expos()["exposures"][0]
        self.assertEqual((e["opened_day"], e["fix_by"]), (20, 110))
        scan("d1", [], 21)
        self.assertEqual(expos()["exposures"], [])

    def test_R11_two_ranges_one_exposure_and_multiple_advisories(self):
        for v in ("1.0.0", "3.0.0", "2.0.0"):
            release("p", v)
        advisory("A1", "p", [rng("1.0.0", "1.5.0"), rng("2.5.0", None)])
        advisory("A2", "p", [rng("3.0.0", None)])
        scan("d1", [("p", "1.0.0")], 0)
        scan("d3", [("p", "3.0.0")], 0)
        self.assertEqual([(e["deployment_id"], e["advisory_id"]) for e in expos()["exposures"]],
                         [("d1", "A1"), ("d3", "A1"), ("d3", "A2")])
        scan("d1", [("p", "2.0.0")], 0)  # gap between ranges
        self.assertEqual([(e["deployment_id"], e["advisory_id"]) for e in expos()["exposures"]],
                         [("d3", "A1"), ("d3", "A2")])

    def test_R11_ordering_pagination(self):
        deps = ["D1", "d1", "d10", "d2", "d_1", "d:1", "d.1", "d-1"]
        std_reset(deployments=[{"deployment_id": d, "team_id": "t1", "criticality": 1, "windows": [0]} for d in deps])
        release("p", "1.0.0")
        advs = ["B", "a", "A", "a1", "_x"]
        for a in advs:
            advisory(a, "p", [rng()])
        for d in deps:
            scan(d, [("p", "1.0.0")], 0)
        want = [(d, a) for d in sorted(deps) for a in sorted(advs)]
        j = expos(OPS, "?limit=500")
        self.assertEqual([(e["deployment_id"], e["advisory_id"]) for e in j["exposures"]], want)
        self.assertFalse(j["has_more"])
        # default limit is 100 (40 total here) and walk with limit=7
        seen, after = [], None
        while True:
            qs = "?limit=7" + ("&after=%s" % after if after else "")
            j = expos(OPS, qs)
            self.assertLessEqual(len(j["exposures"]), 7)
            seen += [(e["deployment_id"], e["advisory_id"]) for e in j["exposures"]]
            if not j["has_more"]:
                break
            last = j["exposures"][-1]
            after = last["deployment_id"] + "/" + last["advisory_id"]
        self.assertEqual(seen, want)
        # exactly-full page: has_more false
        j = expos(OPS, "?limit=40")
        self.assertEqual((len(j["exposures"]), j["has_more"]), (40, False))
        j = expos(OPS, "?limit=39")
        self.assertEqual((len(j["exposures"]), j["has_more"]), (39, True))
        # `after` need not exist
        j = expos(OPS, "?after=d1/zzz&limit=2")
        self.assertEqual([(e["deployment_id"], e["advisory_id"]) for e in j["exposures"]], [("d10", "A"), ("d10", "B")])
        # filter
        j = expos(OPS, "?deployment_id=d2")
        self.assertEqual([e["advisory_id"] for e in j["exposures"]], sorted(advs))

    def test_R11_query_validation(self):
        for qs in ("?limit=0", "?limit=501", "?limit=-1", "?limit=x", "?limit=", "?limit=1.5", "?after=a", "?after=a/b/c",
                   "?after=/b", "?after=a/", "?after=", "?after=a%20b/c"):
            s, j = get("/exposures" + qs, OPS)
            self.assertEqual((s, err_code(j)), (422, "validation_failed"), qs)
        for qs in ("?limit=1", "?limit=500", "?after=x/y"):
            self.assertEqual(get("/exposures" + qs, OPS)[0], 200, qs)
        s, j = get("/exposures?deployment_id=nope&limit=0", OPS)  # path/id before query validation? either; must be an error
        self.assertIn(s, (404, 422))


class R12_Plans(Base):
    def test_R12_basic_shape_window_already_planned(self):
        release("libz", "1.0.0"); release("libz", "1.2.0")
        advisory("A1", "libz", [rng("1.0.0", "1.2.0")], sev=75)
        scan("d1", [("libz", "1.0.0")], 0)
        scan("d2", [("libz", "1.0.0")], 0)
        s, j = post("/plans", OPS, {"day": 7, "slots": 12})  # 7 mod 7 = 0: d1 only (d2 windows [1])
        self.assertEqual((s, j), (201, {"plan": {"day": 7, "slots": 12, "upgrades": [
            {"deployment_id": "d1", "package": "libz", "version": "1.2.0"}]}}))
        s, j = post("/plans", OPS, {"day": 7, "slots": 3})
        self.assertEqual((s, err_code(j)), (409, "already_planned"))
        # plans don't change what runs
        self.assertEqual(get("/deployments/d1", OPS)[1]["deployment"]["packages"], [{"package": "libz", "version": "1.0.0"}])
        self.assertEqual(len(expos()["exposures"]), 2)
        # day 8 -> d2
        s, j = post("/plans", OPS, {"day": 8, "slots": 0})
        self.assertEqual((s, j["plan"]["upgrades"]), (201, []))
        s, j = post("/plans", OPS, {"day": 15, "slots": 5})
        self.assertEqual([u["deployment_id"] for u in j["plan"]["upgrades"]], ["d2"])  # 15 mod 7 = 1

    def test_R12_validation_stale(self):
        for body in ({"day": 1, "slots": -1}, {"day": 1, "slots": 1001}, {"day": 1, "slots": 1.0}, {"day": 1, "slots": "1"},
                     {"day": 1}, {"slots": 1}, {"day": 1, "slots": 1, "x": 1}, {"day": 1, "slots": True}):
            s, j = post("/plans", OPS, body)
            self.assertEqual((s, err_code(j)), (422, "validation_failed"), body)
        self.assertEqual(post("/plans", OPS, {"day": 5, "slots": 1000})[0], 201)
        s, j = post("/plans", OPS, {"day": 4, "slots": 1})
        self.assertEqual((s, err_code(j)), (409, "stale_time"))
        self.assertEqual(get("/summary", OPS)[1]["day"], 5)

    def test_R12_no_downgrade_no_unreleased_newer_only(self):
        release("p", "1.0.0"); release("p", "1.5.0"); release("p", "2.0.0")
        advisory("A1", "p", [rng(None, "1.8.0")], sev=60)
        scan("d3", [("p", "1.5.0")], 0)  # exposed; upgrade 2.0.0 only (1.0.0 is older)
        s, j = post("/plans", OPS, {"day": 0, "slots": 5})
        self.assertEqual(j["plan"]["upgrades"], [{"deployment_id": "d3", "package": "p", "version": "2.0.0"}])

    def test_R12_rule4_fills_slots_when_closable_and_not_beyond(self):
        # three deployments exposed, slots=2 -> exactly 2 upgrades; slots=10 -> exactly 3
        std_reset(deployments=[{"deployment_id": "x%d" % i, "team_id": "t1", "criticality": 1 + i, "windows": [0]} for i in range(3)])
        release("p", "1.0.0"); release("p", "2.0.0")
        advisory("A1", "p", [rng(None, "2.0.0")], sev=50)
        for i in range(3):
            scan("x%d" % i, [("p", "1.0.0")], 0)
        s, j = post("/plans", OPS, {"day": 0, "slots": 2})
        self.assertEqual(len(j["plan"]["upgrades"]), 2)
        std_reset(deployments=[{"deployment_id": "x%d" % i, "team_id": "t1", "criticality": 1 + i, "windows": [0]} for i in range(3)])
        release("p", "1.0.0"); release("p", "2.0.0")
        advisory("A1", "p", [rng(None, "2.0.0")], sev=50)
        for i in range(3):
            scan("x%d" % i, [("p", "1.0.0")], 0)
        s, j = post("/plans", OPS, {"day": 0, "slots": 10})
        self.assertEqual(len(j["plan"]["upgrades"]), 3)

    def test_R12_one_per_deployment_package_and_picks_closing_version(self):
        release("p", "1.0.0"); release("p", "1.1.0"); release("p", "2.0.0"); release("p", "3.0.0")
        advisory("A1", "p", [rng(None, "2.0.0")], sev=80)   # 1.0.0, 1.1.0 exposed
        advisory("A2", "p", [rng("2.0.0", "3.0.0")], sev=80)  # 2.0.0 is exposed to A2
        scan("d3", [("p", "1.0.0")], 0)
        s, j = post("/plans", OPS, {"day": 0, "slots": 100})
        ups = j["plan"]["upgrades"]
        self.assertEqual(len(ups), 1)  # one per deployment+package
        self.assertIn(ups[0]["version"], ("1.1.0", "2.0.0", "3.0.0"))
        self.assertNotEqual(ups[0]["version"], "1.0.0")
        # must close A1 at least: 1.1.0 is still in A1 range -> not allowed to close; 2.0.0 or 3.0.0
        self.assertIn(ups[0]["version"], ("2.0.0", "3.0.0"))

    def test_R12_only_non_closing_upgrades_not_added(self):
        release("p", "1.0.0"); release("p", "1.1.0")
        advisory("A1", "p", [rng(None, None)], sev=80)  # nothing closes it
        scan("d3", [("p", "1.0.0")], 0)
        s, j = post("/plans", OPS, {"day": 0, "slots": 10})
        self.assertEqual(j["plan"]["upgrades"], [])

    def test_R12_not_exposed_not_upgraded(self):
        release("p", "1.0.0"); release("p", "2.0.0")
        scan("d3", [("p", "1.0.0")], 0)
        s, j = post("/plans", OPS, {"day": 0, "slots": 10})
        self.assertEqual(j["plan"]["upgrades"], [])

    def test_R12_uses_changed_windows_and_day_mod(self):
        release("p", "1.0.0"); release("p", "2.0.0")
        advisory("A1", "p", [rng(None, "2.0.0")])
        scan("d1", [("p", "1.0.0")], 0)
        post("/deployments/d1/changes", OPS, {"day": 1, "windows": [2]})
        j = post("/plans", OPS, {"day": 7, "slots": 5})[1]  # 7 mod 7 = 0, no longer in window
        self.assertEqual(j["plan"]["upgrades"], [])
        j = post("/plans", OPS, {"day": 9, "slots": 5})[1]
        self.assertEqual(len(j["plan"]["upgrades"]), 1)

    def test_R12_highest_weight_first_when_slots_scarce(self):
        # policy §14 ranks by weight: criticality 5 deployment must win the single slot over crit 1 one
        std_reset(deployments=[{"deployment_id": "lo", "team_id": "t1", "criticality": 1, "windows": [0]},
                               {"deployment_id": "hi", "team_id": "t1", "criticality": 5, "windows": [0]}])
        release("p", "1.0.0"); release("p", "2.0.0")
        advisory("A1", "p", [rng(None, "2.0.0")], sev=50)
        scan("lo", [("p", "1.0.0")], 0); scan("hi", [("p", "1.0.0")], 0)
        j = post("/plans", OPS, {"day": 0, "slots": 1})[1]
        self.assertEqual([u["deployment_id"] for u in j["plan"]["upgrades"]], ["hi"])

    def test_R12_policy_tie_break_lower_deployment_id(self):
        std_reset(deployments=[{"deployment_id": n, "team_id": "t1", "criticality": 2, "windows": [0]} for n in ("b", "a", "c")])
        release("p", "1.0.0"); release("p", "2.0.0")
        advisory("A1", "p", [rng(None, "2.0.0")], sev=50)
        for n in ("a", "b", "c"):
            scan(n, [("p", "1.0.0")], 0)
        j = post("/plans", OPS, {"day": 0, "slots": 2})[1]
        self.assertEqual(sorted(u["deployment_id"] for u in j["plan"]["upgrades"]), ["a", "b"])


class R13_Summary(Base):
    def test_R13_summary_weights(self):
        release("p", "1.0.0"); release("q", "1.0.0")
        advisory("A1", "p", [rng()], sev=50, day=0)    # d1 crit3: 150
        advisory("A2", "q", [rng()], sev=95, day=0)    # fix_by 7
        scan("d1", [("p", "1.0.0"), ("q", "1.0.0")], 0)
        scan("d3", [("p", "1.0.0")], 0)               # crit5: 250
        s, j = get("/summary", OPS)
        self.assertEqual(j, {"day": 0, "open_exposures": 3, "overdue": 0, "exploited_open": 0,
                             "risk": 150 + 3 * 95 + 250})
        post("/advisories/A2/exploited", FEED, {"day": 0})
        j = get("/summary", OPS)[1]
        self.assertEqual((j["exploited_open"], j["risk"]), (1, 150 + 3 * 95 * 10 + 250))
        release("z", "1.0.0", 8)  # day 8 > fix_by 7: A2 overdue x5 and exploited x10
        j = get("/summary", OPS)[1]
        self.assertEqual((j["day"], j["overdue"], j["exploited_open"], j["open_exposures"]), (8, 1, 1, 3))
        self.assertEqual(j["risk"], 150 + 3 * 95 * 10 * 5 + 250)

    def test_R13_exploited_after_day_not_yet_multiplied(self):
        release("p", "1.0.0")
        advisory("A1", "p", [rng()], sev=10, day=0)
        scan("d3", [("p", "1.0.0")], 0)
        post("/advisories/A1/exploited", FEED, {"day": 4})
        # exploited at day 4 and highest day 4 -> x10
        self.assertEqual(get("/summary", OPS)[1]["risk"], 500)

    def test_R13_summary_uses_current_criticality_after_change(self):
        release("p", "1.0.0")
        advisory("A1", "p", [rng()], sev=10, day=0)
        scan("d1", [("p", "1.0.0")], 0)
        self.assertEqual(get("/summary", OPS)[1]["risk"], 30)
        post("/deployments/d1/changes", OPS, {"day": 1, "criticality": 5})
        self.assertEqual(get("/summary", OPS)[1]["risk"], 50)

    def test_R13_empty_and_closed(self):
        release("p", "1.0.0"); release("p", "2.0.0")
        advisory("A1", "p", [rng(None, "2.0.0")], sev=10)
        scan("d1", [("p", "1.0.0")], 0)
        scan("d1", [("p", "2.0.0")], 0)
        self.assertEqual(get("/summary", OPS)[1], {"day": 0, "open_exposures": 0, "overdue": 0, "exploited_open": 0, "risk": 0})


class R14_Idempotency(Base):
    def test_R14_key_required_and_bounds(self):
        advisory("A", "p", [rng()])
        b = {"package": "p", "version": "1.0.0", "day": 0}
        for k in (None, "", "k" * 201):
            s, j, _ = call("POST", "/releases", FEED, b, key=k)
            self.assertEqual((s, err_code(j)), (422, "validation_failed"), repr(k))
        for k in ("k", "k" * 200):
            s, j, _ = call("POST", "/releases", FEED, dict(b, version=("1.0.%d" % len(k))), key=k)
            self.assertEqual(s, 201, len(k))
        for path, tok, body in [("/advisories/A/exploited", FEED, {"day": 0}), ("/deployments/d1/scans", SCAN, {"day": 0, "packages": []}),
                                ("/deployments/d1/changes", OPS, {"day": 0, "criticality": 1}),
                                ("/tokens", OPS, {"team_id": "t1", "token": "zq", "day": 0}), ("/plans", OPS, {"day": 0, "slots": 1}),
                                ("/advisories", FEED, {"advisory_id": "Q", "package": "p", "ranges": [rng()], "severity": 1, "likelihood": 1, "day": 0})]:
            s, j, _ = call("POST", path, tok, body, key=None)
            self.assertEqual((s, err_code(j)), (422, "validation_failed"), path)

    def test_R14_replay_same_response_all_endpoints(self):
        release("p", "1.0.0"); release("p", "2.0.0")
        advisory("A1", "p", [rng(None, "2.0.0")], sev=50)
        scan("d1", [("p", "1.0.0")], 0)
        calls = [
            ("POST", "/releases", FEED, {"package": "n", "version": "1.0.0", "day": 1}),
            ("POST", "/advisories", FEED, {"advisory_id": "A9", "package": "p", "ranges": [rng()], "severity": 1, "likelihood": 1, "day": 1}),
            ("POST", "/advisories/A9/exploited", FEED, {"day": 1}),
            ("POST", "/deployments/d2/scans", SCAN, {"day": 1, "packages": [{"package": "p", "version": "1.0.0"}]}),
            ("POST", "/deployments/d2/changes", OPS, {"day": 1, "criticality": 4}),
            ("POST", "/tokens", OPS, {"team_id": "t2", "token": "zz-new", "day": 1}),
            ("POST", "/plans", OPS, {"day": 1, "slots": 3}),
        ]
        for m, path, tok, body in calls:
            k = "rep-" + uuid.uuid4().hex
            r1 = call(m, path, tok, body, key=k)
            self.assertIn(r1[0], (200, 201), (path, r1))
            r2 = call(m, path, tok, body, key=k)
            self.assertEqual((r1[0], r1[1]), (r2[0], r2[1]), path)
        # changes happened once only
        # d1:{A1,A9} d2:{A1,A9}, each exactly once despite replays
        self.assertEqual(len(expos()["exposures"]), 4)

    def test_R14_replay_after_stale_and_after_later_state(self):
        k = "stale-" + uuid.uuid4().hex
        b = {"package": "p", "version": "1.0.0", "day": 2}
        r1 = call("POST", "/releases", FEED, b, key=k)
        self.assertEqual(r1[0], 201)
        release("zz", "1.0.0", 50)
        r2 = call("POST", "/releases", FEED, b, key=k)
        self.assertEqual((r2[0], r2[1]), (r1[0], r1[1]))  # replay before stale_time; not 409 already_released

    def test_R14_refusals_are_replayed(self):
        release("p", "1.0.0", 0)
        k = "ref-" + uuid.uuid4().hex
        b = {"package": "p", "version": "1.0.0", "day": 0}
        r1 = call("POST", "/releases", FEED, b, key=k)
        self.assertEqual((r1[0], err_code(r1[1])), (409, "already_released"))
        r2 = call("POST", "/releases", FEED, b, key=k)
        self.assertEqual((r2[0], r2[1]), (r1[0], r1[1]))
        # stale refusal replays as stale even when day no longer stale? (day only rises) - still stale
        release("q", "1.0.0", 10)
        k2 = "ref2-" + uuid.uuid4().hex
        b2 = {"package": "r", "version": "1.0.0", "day": 1}
        r1 = call("POST", "/releases", FEED, b2, key=k2)
        self.assertEqual(err_code(r1[1]), "stale_time")
        self.assertEqual(call("POST", "/releases", FEED, b2, key=k2)[:2], r1[:2])
        # a refused-by-state request replayed after state would now permit it still returns the refusal
        k3 = "ref3-" + uuid.uuid4().hex
        b3 = {"day": 10, "packages": [{"package": "nn", "version": "1.0.0"}]}
        r1 = call("POST", "/deployments/d1/scans", SCAN, b3, key=k3)
        self.assertEqual(err_code(r1[1]), "unknown_release")
        release("nn", "1.0.0", 10)
        r2 = call("POST", "/deployments/d1/scans", SCAN, b3, key=k3)
        self.assertEqual((r2[0], r2[1]), (r1[0], r1[1]))
        self.assertEqual(get("/deployments/d1", OPS)[1]["deployment"]["packages"], [])

    def test_R14_reuse_different_body_or_path(self):
        k = "reuse-" + uuid.uuid4().hex
        r = call("POST", "/releases", FEED, {"package": "p", "version": "1.0.0", "day": 0}, key=k)
        self.assertEqual(r[0], 201)
        r = call("POST", "/releases", FEED, {"package": "p", "version": "1.0.1", "day": 0}, key=k)
        self.assertEqual((r[0], err_code(r[1])), (409, "idempotency_key_reuse"))
        r = call("POST", "/advisories/x/exploited", FEED, {"day": 0}, key=k)  # different path (404 would come first? path check precedes)
        self.assertIn(r[0], (404, 409))
        advisory("A1", "p", [rng()])
        r = call("POST", "/advisories/A1/exploited", FEED, {"day": 0}, key=k)
        self.assertEqual((r[0], err_code(r[1])), (409, "idempotency_key_reuse"))
        self.assertIsNone(get("/advisories/A1", OPS)[1]["advisory"]["exploited_day"])
        # same key, same body, but body key order / day type variations are the same body
        k2 = "ord-" + uuid.uuid4().hex
        r1 = call("POST", "/releases", FEED, {"package": "o", "version": "1.0.0", "day": 0}, key=k2)
        r2 = call("POST", "/releases", FEED, {"day": 0, "version": "1.0.0", "package": "o"}, key=k2)
        self.assertEqual((r1[0], r1[1]), (r2[0], r2[1]))

    def test_R14_reuse_beats_stale(self):
        k = "rs-" + uuid.uuid4().hex
        call("POST", "/releases", FEED, {"package": "p", "version": "1.0.0", "day": 5}, key=k)
        r = call("POST", "/releases", FEED, {"package": "p", "version": "1.0.1", "day": 1}, key=k)
        self.assertEqual(err_code(r[1]), "idempotency_key_reuse")

    def test_R14_scope_is_caller(self):
        k = "scope-" + uuid.uuid4().hex
        r1 = call("POST", "/releases", FEED, {"package": "p", "version": "1.0.0", "day": 0}, key=k)
        r2 = call("POST", "/deployments/d1/scans", SCAN, {"day": 0, "packages": []}, key=k)  # other caller, same key: independent
        self.assertEqual((r1[0], r2[0]), (201, 200))
        r3 = call("POST", "/deployments/d1/changes", OPS, {"day": 0, "criticality": 1}, key=k)
        self.assertEqual(r3[0], 200)

    def test_R14_replay_does_not_apply_twice_plans(self):
        release("p", "1.0.0"); release("p", "2.0.0")
        advisory("A1", "p", [rng(None, "2.0.0")])
        scan("d3", [("p", "1.0.0")], 0)
        k = "pl-" + uuid.uuid4().hex
        a = call("POST", "/plans", OPS, {"day": 0, "slots": 5}, key=k)
        b = call("POST", "/plans", OPS, {"day": 0, "slots": 5}, key=k)
        self.assertEqual((a[0], a[1]), (b[0], b[1]))
        self.assertEqual(a[0], 201)


class R15_ExportImport(Base):
    def _populate(self):
        for p, v, d in (("p", "1.0.0", 0), ("p", "2.0.0", 0), ("q", "1.0.0", 1)):
            release(p, v, d)
        advisory("A1", "p", [rng(None, "2.0.0")], sev=95, day=1)
        advisory("A2", "q", [rng()], sev=20, day=1)
        scan("d1", [("p", "1.0.0"), ("q", "1.0.0")], 2)
        scan("d3", [("p", "1.0.0")], 2)
        post("/advisories/A1/exploited", FEED, {"day": 3})
        post("/deployments/d2/changes", OPS, {"day": 3, "criticality": 4, "windows": [2, 5]})
        post("/tokens", OPS, {"team_id": "t1", "token": "t1-rot", "day": 4})
        post("/plans", OPS, {"day": 7, "slots": 2})
        call("POST", "/releases", FEED, {"package": "k", "version": "1.0.0", "day": 8}, key="idem-1")

    def _snapshot(self):
        out = {}
        out["summary"] = get("/summary", OPS)[1]
        out["exp"] = expos(OPS, "?limit=500")
        for d in ("d1", "d2", "d3"):
            out[d] = get("/deployments/" + d, OPS)[1]
        out["A1"] = get("/advisories/A1", OPS)[1]
        return out

    def test_R15_roundtrip(self):
        self._populate()
        before = self._snapshot()
        s, doc, _ = call("GET", "/_test/export", timeout=30)
        self.assertEqual(s, 200)
        self.assertIsInstance(doc, (dict, list))
        std_reset()
        self.assertNotEqual(self._snapshot(), before)
        s, j, _ = call("POST", "/_test/import", body=doc, timeout=30)
        self.assertEqual(s, 204, j)
        self.assertEqual(self._snapshot(), before)
        # behaves as exporter: tokens rotate state, idempotency, days, plan, releases
        self.assertEqual(get("/deployments/d1", "t1-rot")[0], 200)
        self.assertEqual(get("/deployments/d1", T1)[0], 401)
        r = call("POST", "/releases", FEED, {"package": "k", "version": "1.0.0", "day": 8}, key="idem-1")
        self.assertEqual(r[0], 201)
        r = call("POST", "/releases", FEED, {"package": "k", "version": "1.0.1", "day": 8}, key="idem-1")
        self.assertEqual(err_code(r[1]), "idempotency_key_reuse")
        s, j = post("/plans", OPS, {"day": 7, "slots": 1}, key="fresh-" + uuid.uuid4().hex)
        self.assertEqual(err_code(j), "stale_time")  # highest day is 8
        s, j = release("p", "9.9.9", 7)
        self.assertEqual(err_code(j), "stale_time")
        s, j = post("/tokens", OPS, {"team_id": "t2", "token": T1, "day": 9})
        self.assertEqual(err_code(j), "token_taken")
        # export -> reset -> import -> export is exact
        doc1 = call("GET", "/_test/export", timeout=30)[1]
        std_reset()
        self.assertEqual(call("POST", "/_test/import", body=doc1, timeout=30)[0], 204)
        self.assertEqual(call("GET", "/_test/export", timeout=30)[1], doc1)

    def test_R15_fixby_survives_roundtrip(self):
        release("p", "1.0.0"); release("p", "2.0.0")
        advisory("A1", "p", [rng(None, "2.0.0")], sev=50, day=0)
        scan("d1", [("p", "1.0.0")], 3)
        doc = call("GET", "/_test/export")[1]
        std_reset()
        self.assertEqual(call("POST", "/_test/import", body=doc)[0], 204)
        e = expos()["exposures"][0]
        self.assertEqual((e["opened_day"], e["fix_by"]), (3, 93))

    def test_R15_bad_import_422_changes_nothing(self):
        self._populate()
        before = self._snapshot()
        doc = call("GET", "/_test/export")[1]
        bad = [{}, [], "x", None, 5, {"foo": "bar"}, {"teams": []}]
        if isinstance(doc, dict):
            d2 = json.loads(json.dumps(doc))
            k = sorted(d2)[0]
            d2.pop(k)
            bad.append(d2)
            d3 = json.loads(json.dumps(doc)); d3["zz_extra_unknown"] = 1
            bad.append(d3)
        for b in bad:
            s, j, _ = call("POST", "/_test/import", body=b)
            self.assertEqual((s, err_code(j)), (422, "validation_failed"), json.dumps(b)[:80])
        s, j, _ = call("POST", "/_test/import", raw="{nope")
        self.assertEqual(s, 422)
        self.assertEqual(self._snapshot(), before)


if __name__ == "__main__":
    unittest.main()
