"""Spec-first checks: runtime contract, callers, validation, days, versions, retries.
Each test names the spec section it traces to (S<section>.<tag>)."""
import json
import unittest

from lib import *


def setUpModule():
    r = call("GET", "/health")
    assert r.status == 200, r


class Base(unittest.TestCase):
    def setUp(self):
        reset()


class TestHealthReset(Base):
    def test_S4_health_no_auth(self):
        self.assertEqual(call("GET", "/health").status, 200)

    def test_S4_reset_204_and_state_wipe(self):
        release("libz", "1.0.0", 5)
        reset()
        s = summary().body
        self.assertEqual(s, {"day": 0, "open_exposures": 0, "overdue": 0, "exploited_open": 0, "risk": 0})
        # release is gone: same release is fine again, day 0 accepted again
        self.assertEqual(release("libz", "1.0.0", 0).status, 201)

    def test_S4_reset_no_auth_needed(self):
        self.assertEqual(call("POST", "/_test/reset", base_reset()).status, 204)

    def test_S4_reset_invalid_changes_nothing(self):
        release("libz", "1.0.0", 3)
        bad_bodies = [
            base_reset(deployments=[{"deployment_id": "d1", "team_id": "nope", "criticality": 3, "windows": [0]}]),
            base_reset(deployments=[{"deployment_id": "d1", "team_id": "t1", "criticality": 0, "windows": [0]}]),
            base_reset(deployments=[{"deployment_id": "d1", "team_id": "t1", "criticality": 6, "windows": [0]}]),
            base_reset(deployments=[{"deployment_id": "d1", "team_id": "t1", "criticality": 3, "windows": []}]),
            base_reset(deployments=[{"deployment_id": "d1", "team_id": "t1", "criticality": 3, "windows": [1, 1]}]),
            base_reset(deployments=[{"deployment_id": "d1", "team_id": "t1", "criticality": 3, "windows": [7]}]),
            base_reset(deployments=[{"deployment_id": "d1", "team_id": "t1", "criticality": 3, "windows": [-1]}]),
            base_reset(deployments=[{"deployment_id": "d1", "team_id": "t1", "criticality": 3, "windows": [0]},
                                    {"deployment_id": "d1", "team_id": "t1", "criticality": 3, "windows": [0]}]),
            base_reset(teams=[{"team_id": "t1", "token": "x"}, {"team_id": "t1", "token": "y"}]),
            base_reset(teams=[{"team_id": "t1", "token": "x"}, {"team_id": "t2", "token": "x"}]),
            base_reset(teams=[{"team_id": "t1", "token": ""}]),
            base_reset(feed_token=""),
            base_reset(feed_token=SCAN),  # tokens unique across callers
            base_reset(extra=1),
            base_reset(teams=[{"team_id": "t1", "token": "x", "zzz": 1}]),
            base_reset(deployments=[{"deployment_id": "bad id", "team_id": "t1", "criticality": 3, "windows": [0]}]),
        ]
        for i, b in enumerate(bad_bodies):
            r = call("POST", "/_test/reset", b)
            self.assertEqual((r.status, r.code), (422, "validation_failed"), (i, r))
        r = call("POST", "/_test/reset", raw_body="{not json")
        self.assertEqual(r.status, 422)
        r = call("POST", "/_test/reset", raw_body="[]")
        self.assertEqual(r.status, 422)
        # state intact: release still there, tokens still valid
        r = release("libz", "1.0.0", 3)
        self.assertEqual((r.status, r.code), (409, "already_released"))

    def test_S4_reset_missing_field(self):
        for k in ("teams", "deployments", "feed_token", "scanner_token", "ops_token"):
            b = base_reset()
            del b[k]
            r = call("POST", "/_test/reset", b)
            self.assertEqual((r.status, r.code), (422, "validation_failed"), k)

    def test_S4_reset_empty_lists_allowed(self):
        b = base_reset(teams=[], deployments=[])
        self.assertEqual(call("POST", "/_test/reset", b).status, 204)

    def test_S4_error_envelope(self):
        r = call("GET", "/summary")
        self.assertEqual(r.status, 401)
        self.assertEqual(set(r.body), {"error"})
        self.assertEqual(r.body["error"]["code"], "unauthenticated")
        self.assertIsInstance(r.body["error"]["message"], str)


class TestCallers(Base):
    PROTECTED = [
        ("POST", "/releases", {"package": "p", "version": "1.0.0", "day": 0}, True),
        ("POST", "/advisories", {"advisory_id": "A", "package": "p", "ranges": [{"introduced": None, "fixed": None}], "severity": 1, "likelihood": 1, "day": 0}, True),
        ("POST", "/advisories/A/exploited", {"day": 0}, True),
        ("GET", "/advisories/A", None, False),
        ("POST", "/deployments/d1/scans", {"day": 0, "packages": []}, True),
        ("GET", "/deployments/d1", None, False),
        ("POST", "/deployments/d1/changes", {"day": 0, "criticality": 2}, True),
        ("GET", "/exposures", None, False),
        ("POST", "/plans", {"day": 0, "slots": 1}, True),
        ("GET", "/summary", None, False),
        ("POST", "/tokens", {"team_id": "t1", "token": "n", "day": 0}, True),
    ]

    def test_S5_missing_or_unknown_token_401(self):
        for m, p, b, idem in self.PROTECTED:
            for tok in (None, "garbage-token"):
                r = call(m, p, b, token=tok, key=fresh_key() if idem else None)
                self.assertEqual((r.status, r.code), (401, "unauthenticated"), (m, p, tok, r))

    def test_S5_malformed_authorization_401(self):
        for hdr in ("Basic abc", "Bearer", OPS, ""):  # scheme is case-insensitive per RFC 7235, so lowercase bearer is not tested
            r = call("GET", "/summary", headers={"Authorization": hdr})
            self.assertEqual(r.status, 401, (hdr, r))

    def test_S5_role_matrix_403(self):
        allowed = {
            "POST /releases": {FEED},
            "POST /advisories": {FEED},
            "POST /advisories/A/exploited": {FEED},
            "GET /advisories/A": {OPS},
            "POST /deployments/d1/scans": {SCAN},
            "GET /deployments/d1": {OPS, T1},
            "POST /deployments/d1/changes": {OPS},
            "GET /exposures": {OPS, T1, T2},
            "POST /plans": {OPS},
            "GET /summary": {OPS},
            "POST /tokens": {OPS},
        }
        for m, p, b, idem in self.PROTECTED:
            for tok in (FEED, SCAN, OPS, T1):
                if tok in allowed[f"{m} {p}"]:
                    continue
                r = call(m, p, b, token=tok, key=fresh_key() if idem else None)
                self.assertEqual((r.status, r.code), (403, "forbidden"), (m, p, tok, r))

    def test_S5_403_before_path_and_body(self):
        # role check precedes path ids and body validation
        r = call("POST", "/deployments/nope/scans", {"junk": 1}, token=FEED, key=fresh_key())
        self.assertEqual(r.status, 403)
        r = call("GET", "/advisories/nope", token=T1)
        self.assertEqual(r.status, 403)
        r = call("POST", "/plans", {"junk": 1}, token=T1, key=fresh_key())
        self.assertEqual(r.status, 403)

    def test_S4_404_before_body(self):
        r = call("POST", "/deployments/nope/scans", {"junk": 1}, token=SCAN, key=fresh_key())
        self.assertEqual((r.status, r.code), (404, "not_found"))
        r = call("POST", "/deployments/nope/changes", {"junk": 1}, token=OPS, key=fresh_key())
        self.assertEqual((r.status, r.code), (404, "not_found"))
        r = call("POST", "/advisories/nope/exploited", {"junk": 1}, token=FEED, key=fresh_key())
        self.assertEqual((r.status, r.code), (404, "not_found"))

    def test_S5_team_sees_other_team_as_404(self):
        self.assertEqual(deployment("d1", T1).status, 200)
        r = deployment("d3", T1)
        self.assertEqual((r.status, r.code), (404, "not_found"))
        r = deployment("nope", T1)
        self.assertEqual((r.status, r.code), (404, "not_found"))
        self.assertEqual(deployment("d3", T2).status, 200)
        r = exposures(T1, "?deployment_id=d3")
        self.assertEqual((r.status, r.code), (404, "not_found"))
        r = exposures(OPS, "?deployment_id=zzz")
        self.assertEqual((r.status, r.code), (404, "not_found"))

    def test_S5_deployment_shape_and_null_scan_day(self):
        r = deployment("d1", T1)
        self.assertEqual(r.body, {"deployment": {"deployment_id": "d1", "team_id": "t1", "criticality": 3,
                                                 "windows": [0, 3], "packages": [], "last_scan_day": None}})

    def test_S5_tokens_rotation(self):
        r = post("/tokens", {"team_id": "t1", "token": "newt1", "day": 5}, OPS)
        self.assertEqual((r.status, r.body), (200, {"token": {"team_id": "t1", "day": 5}}))
        self.assertNotIn("newt1", r.raw)
        self.assertEqual(deployment("d1", T1).status, 401)  # old token unknown
        self.assertEqual(deployment("d1", "newt1").status, 200)
        self.assertEqual(deployment("d3", "newt1").status, 404)
        # tokens held now or ever are taken
        for t in ("newt1", T1, T2, FEED, SCAN, OPS):
            r = post("/tokens", {"team_id": "t2", "token": t, "day": 5}, OPS)
            self.assertEqual((r.status, r.code), (409, "token_taken"), t)
        r = post("/tokens", {"team_id": "nope", "token": "zz1", "day": 5}, OPS)
        self.assertEqual((r.status, r.code), (404, "not_found"))

    def test_S5_tokens_validation(self):
        for b in ({"team_id": "t1", "day": 5}, {"token": "x1", "day": 5}, {"team_id": "t1", "token": "", "day": 5},
                  {"team_id": "t1", "token": 5, "day": 5}, {"team_id": "t1", "token": "x1", "day": 5, "zzz": 1},
                  {"team_id": "t1", "token": "x1"}):
            r = post("/tokens", b, OPS)
            self.assertEqual((r.status, r.code), (422, "validation_failed"), b)

    def test_S5_tokens_day_stale(self):
        release("libz", "1.0.0", 10)
        r = post("/tokens", {"team_id": "t1", "token": "late", "day": 3}, OPS)
        self.assertEqual((r.status, r.code), (409, "stale_time"))
        self.assertEqual(deployment("d1", T1).status, 200)  # old token intact
        self.assertEqual(deployment("d1", "late").status, 401)

    def test_S5_rotated_token_not_reusable_by_other_after_rotation_again(self):
        post("/tokens", {"team_id": "t1", "token": "r1", "day": 1}, OPS)
        post("/tokens", {"team_id": "t1", "token": "r2", "day": 1}, OPS)
        self.assertEqual(deployment("d1", "r1").status, 401)
        self.assertEqual(deployment("d1", "r2").status, 200)
        r = post("/tokens", {"team_id": "t2", "token": "r1", "day": 1}, OPS)
        self.assertEqual((r.status, r.code), (409, "token_taken"))


class TestVersionsAndNames(Base):
    BAD_VERSIONS = ["1.2", "1.2.3.4", "01.2.3", "1.02.3", "1.2.03", "1.2.-3", "1.2.3-beta", "v1.2.3", " 1.2.3",
                    "1.2.3 ", "1.2.3\n", "1234567890.0.0", "0.1234567890.0", "0.0.1234567890", "", "a.b.c",
                    "1..3", ".1.2", "1.2.", "+1.2.3", "1.2.3+x", "\uff11.0.0", "1.0.0\u0000"]

    def test_S3_bad_versions_in_release(self):
        for v in self.BAD_VERSIONS:
            r = release("libz", v, 0)
            self.assertEqual((r.status, r.code), (422, "validation_failed"), repr(v))
        for v in (None, 1, 1.5, True, ["1.0.0"]):
            r = post("/releases", {"package": "libz", "version": v, "day": 0}, FEED)
            self.assertEqual(r.status, 422, repr(v))

    def test_S3_good_versions(self):
        for v in ("0.0.0", "999999999.999999999.999999999", "10.20.30", "0.10.0"):
            r = release("libz", v, 0)
            self.assertEqual(r.status, 201, (v, r))
            self.assertEqual(r.body, {"release": {"package": "libz", "version": v, "day": 0}})

    def test_S3_bad_versions_in_scan_and_ranges(self):
        release("libz", "1.0.0", 0)
        for v in ("1.0", "01.0.0", "1.0.0.0"):
            r = scan("d1", 1, [("libz", v)])
            self.assertEqual((r.status, r.code), (422, "validation_failed"), v)
            r = advisory("AX", "libz", [{"introduced": v, "fixed": None}], 10, 1)
            self.assertEqual(r.status, 422, v)
            r = advisory("AX", "libz", [{"introduced": None, "fixed": v}], 10, 1)
            self.assertEqual(r.status, 422, v)

    def test_S3_numeric_compare_not_string(self):
        for v in ("1.9.0", "1.10.0", "2.0.0", "1.2.0", "1.100.0"):
            release("libz", v, 0)
        scan("d1", 1, [("libz", "1.9.0")])
        scan("d2", 1, [("libz", "1.10.0")])
        r = advisory("A1", "libz", [{"introduced": None, "fixed": "1.10.0"}], 10, 2)
        self.assertEqual(r.status, 201)
        ex = exposures().body["exposures"]
        self.assertEqual([(e["deployment_id"], e["version"]) for e in ex], [("d1", "1.9.0")])
        # introduced inclusive, fixed exclusive
        r = advisory("A2", "libz", [{"introduced": "1.10.0", "fixed": "1.100.0"}], 10, 2)
        ex = exposures().body["exposures"]
        self.assertEqual([(e["deployment_id"], e["advisory_id"]) for e in ex], [("d1", "A1"), ("d2", "A2")])

    def test_S3_range_validation(self):
        good = [
            [{"introduced": None, "fixed": None}],
            [{"introduced": "1.0.0", "fixed": None}],
            [{"introduced": None, "fixed": "1.0.0"}],
            [{"introduced": "0.0.0", "fixed": "0.0.1"}],
        ]
        for i, rg in enumerate(good):
            r = advisory(f"G{i}", "libz", rg, 10, 0)
            self.assertEqual(r.status, 201, (rg, r))
        bad = [
            [],
            [{"introduced": "1.2.0", "fixed": "1.2.0"}],
            [{"introduced": "1.2.0", "fixed": "1.1.9"}],
            [{"introduced": None, "fixed": None}] * 11,
            [{"introduced": "1.0.0", "fixed": "2.0.0", "extra": 1}],
            "x", None, [None], [[]],
        ]
        for i, rg in enumerate(bad):
            r = advisory(f"B{i}", "libz", rg, 10, 0)
            self.assertEqual((r.status, r.code), (422, "validation_failed"), (rg, r))
        r = advisory("T10", "libz", [{"introduced": None, "fixed": None}] * 10, 10, 0)
        self.assertEqual(r.status, 201)

    def test_S3_names_and_ids(self):
        for p in ("a", "0", "a-b", "a" * 64, "9z"):
            self.assertEqual(release(p, "1.0.0", 0).status, 201, p)
        for p in ("", "A", "-a", "a_b", "a.b", "a" * 65, "a b", "é"):
            r = release(p, "1.0.0", 0)
            self.assertEqual((r.status, r.code), (422, "validation_failed"), repr(p))
        for aid in ("a", "A.b:c_d-1", "x" * 64):
            self.assertEqual(advisory(aid, "a", [{"introduced": None, "fixed": None}], 1, 0).status, 201, aid)
        for aid in ("", "x" * 65, "a b", "a/b", "a$"):
            r = advisory(aid, "a", [{"introduced": None, "fixed": None}], 1, 0)
            self.assertEqual((r.status, r.code), (422, "validation_failed"), repr(aid))

    def test_S6_release_shape_and_dup(self):
        r = release("libz", "1.2.0", 0)
        self.assertEqual(r.status, 201)
        r = release("libz", "1.2.0", 0)
        self.assertEqual((r.status, r.code), (409, "already_released"))
        self.assertEqual(release("libz", "1.2.1", 0).status, 201)
        self.assertEqual(release("libq", "1.2.0", 0).status, 201)


class TestDaysAndValidation(Base):
    def test_S3_day_validation(self):
        for d in (-1, 1.5, "3", True, None, [3], {"a": 1}):
            r = post("/releases", {"package": "libz", "version": "1.0.0", "day": d}, FEED)
            self.assertEqual((r.status, r.code), (422, "validation_failed"), repr(d))
        r = post("/releases", {"package": "libz", "version": "1.0.0"}, FEED)
        self.assertEqual(r.status, 422)
        # nothing was changed by the refusals
        self.assertEqual(release("libz", "1.0.0", 0).status, 201)

    def test_S3_stale_time_and_day_rises_only_on_success(self):
        self.assertEqual(release("libz", "1.0.0", 5).status, 201)
        r = release("libz", "1.1.0", 4)
        self.assertEqual((r.status, r.code), (409, "stale_time"))
        self.assertEqual(release("libz", "1.1.0", 5).status, 201)  # equal day ok
        # refusals with a high day must not raise the highest accepted day
        r = release("libz", "1.1.0", 99)  # already_released
        self.assertEqual((r.status, r.code), (409, "already_released"))
        r = post("/releases", {"package": "libz", "version": "bad", "day": 99}, FEED)
        self.assertEqual(r.status, 422)
        r = scan("d1", 99, [("libz", "9.9.9")])
        self.assertEqual((r.status, r.code), (409, "unknown_release"))
        self.assertEqual(summary().body["day"], 5)
        self.assertEqual(release("libz", "1.2.0", 6).status, 201)
        self.assertEqual(summary().body["day"], 6)

    def test_S3_stale_applies_to_every_mutation_and_changes_nothing(self):
        release("libz", "1.0.0", 10)
        release("libz", "1.1.0", 10)
        advisory("A1", "libz", [{"introduced": None, "fixed": "1.1.0"}], 50, 10)
        for path, body, tok in (
            ("/releases", {"package": "libq", "version": "1.0.0", "day": 9}, FEED),
            ("/advisories", {"advisory_id": "A2", "package": "libz", "ranges": [{"introduced": None, "fixed": None}],
                             "severity": 1, "likelihood": 1, "day": 9}, FEED),
            ("/advisories/A1/exploited", {"day": 9}, FEED),
            ("/deployments/d1/scans", {"day": 9, "packages": [{"package": "libz", "version": "1.0.0"}]}, SCAN),
            ("/deployments/d1/changes", {"day": 9, "criticality": 5}, OPS),
            ("/tokens", {"team_id": "t1", "token": "stl", "day": 9}, OPS),
            ("/plans", {"day": 9, "slots": 3}, OPS),
        ):
            r = post(path, body, tok)
            self.assertEqual((r.status, r.code), (409, "stale_time"), (path, r))
        self.assertEqual(call("GET", "/advisories/A2", token=OPS).status, 404)
        self.assertEqual(call("GET", "/advisories/A1", token=OPS).body["advisory"]["exploited_day"], None)
        self.assertEqual(deployment("d1").body["deployment"]["last_scan_day"], None)
        self.assertEqual(deployment("d1").body["deployment"]["criticality"], 3)
        self.assertEqual(release("libq", "1.0.0", 10).status, 201)

    def test_S4_stale_before_state_errors(self):
        release("libz", "1.0.0", 10)
        advisory("A1", "libz", [{"introduced": None, "fixed": None}], 50, 10)
        exploited("A1", 10)
        for path, body, tok in (
            ("/releases", {"package": "libz", "version": "1.0.0", "day": 2}, FEED),               # already_released
            ("/advisories", {"advisory_id": "A1", "package": "libz", "ranges": [{"introduced": None, "fixed": None}],
                             "severity": 1, "likelihood": 1, "day": 2}, FEED),                    # already_exists
            ("/advisories/A1/exploited", {"day": 2}, FEED),                                       # already_exploited
            ("/deployments/d1/scans", {"day": 2, "packages": [{"package": "nope", "version": "1.0.0"}]}, SCAN),
        ):
            r = post(path, body, tok)
            self.assertEqual((r.status, r.code), (409, "stale_time"), (path, r))
        plan(10, 1)
        r = plan(10, 2)
        self.assertEqual((r.status, r.code), (409, "already_planned"))
        release("libz", "1.0.1", 11)
        r = plan(10, 2)
        self.assertEqual((r.status, r.code), (409, "stale_time"))

    def test_S4_validation_before_stale(self):
        release("libz", "1.0.0", 10)
        r = post("/releases", {"package": "libz", "version": "bad", "day": 2}, FEED)
        self.assertEqual(r.status, 422)
        r = post("/plans", {"day": 2, "slots": 5000}, OPS)
        self.assertEqual(r.status, 422)

    def test_S4_unknown_and_extra_fields(self):
        r = post("/releases", {"package": "libz", "version": "1.0.0", "day": 0, "extra": 1}, FEED)
        self.assertEqual((r.status, r.code), (422, "validation_failed"))
        r = post("/plans", {"day": 0, "slots": 1, "extra": 1}, OPS)
        self.assertEqual(r.status, 422)
        r = post("/deployments/d1/scans", {"day": 0, "packages": [], "extra": 1}, SCAN)
        self.assertEqual(r.status, 422)
        r = post("/deployments/d1/scans", {"day": 0, "packages": [{"package": "libz", "version": "1.0.0", "x": 1}]}, SCAN)
        self.assertEqual(r.status, 422)
        r = post("/advisories/A1/exploited", {"day": 0, "extra": 1}, FEED)
        self.assertIn(r.status, (404, 422))
        for raw in ("", "null", "[]", "5", "\"x\"", "{", "{\"day\":1,}"):
            r = call("POST", "/releases", raw_body=raw, token=FEED, key=fresh_key())
            self.assertEqual((r.status, r.code), (422, "validation_failed"), raw)

    def test_S7_advisory_value_ranges(self):
        rg = [{"introduced": None, "fixed": None}]
        for sev, lik, ok in ((0, 0, True), (100, 1000, True), (-1, 0, False), (101, 0, False), (0, -1, False),
                             (0, 1001, False), (1.5, 0, False), ("5", 0, False), (5, True, False), (None, 5, False)):
            r = advisory(f"S{sev}-{lik}".replace(".", "_"), "libz", rg, sev, 0, lik=lik)
            self.assertEqual(r.status, 201 if ok else 422, (sev, lik, r))

    def test_S7_advisory_flow(self):
        rg = [{"introduced": "1.0.0", "fixed": "1.2.0"}]
        r = advisory("A1", "libz", rg, 75, 3, lik=120)  # package has no release yet
        self.assertEqual(r.status, 201)
        self.assertEqual(r.body, {"advisory": {"advisory_id": "A1", "package": "libz", "ranges": rg, "severity": 75,
                                               "likelihood": 120, "published_day": 3, "exploited_day": None}})
        r = advisory("A1", "libz", rg, 75, 3)
        self.assertEqual((r.status, r.code), (409, "already_exists"))
        r = call("GET", "/advisories/A1", token=OPS)
        self.assertEqual(r.status, 200)
        self.assertEqual(r.body["advisory"]["exploited_day"], None)
        r = exploited("A1", 9)
        self.assertEqual(r.status, 200)
        self.assertEqual(r.body["advisory"]["exploited_day"], 9)
        self.assertEqual(r.body["advisory"]["published_day"], 3)
        r = exploited("A1", 10)
        self.assertEqual((r.status, r.code), (409, "already_exploited"))
        self.assertEqual(call("GET", "/advisories/A1", token=OPS).body["advisory"]["exploited_day"], 9)
        r = call("GET", "/advisories/nope", token=OPS)
        self.assertEqual((r.status, r.code), (404, "not_found"))
        r = exploited("nope", 10)
        self.assertEqual((r.status, r.code), (404, "not_found"))

    def test_S7_exploited_day_validation(self):
        advisory("A1", "libz", [{"introduced": None, "fixed": None}], 5, 0)
        for d in (-1, "x", 1.5, None):
            r = post("/advisories/A1/exploited", {"day": d}, FEED)
            self.assertEqual(r.status, 422, d)
        r = post("/advisories/A1/exploited", {}, FEED)
        self.assertEqual(r.status, 422)
        self.assertEqual(exploited("A1", 0).status, 200)


class TestIdempotency(Base):
    def test_S12_key_required_everywhere(self):
        release("libz", "1.0.0", 0)
        advisory("A1", "libz", [{"introduced": None, "fixed": None}], 5, 0)
        reqs = [
            ("/releases", {"package": "libq", "version": "1.0.0", "day": 0}, FEED),
            ("/advisories", {"advisory_id": "A9", "package": "libz", "ranges": [{"introduced": None, "fixed": None}],
                             "severity": 1, "likelihood": 1, "day": 0}, FEED),
            ("/advisories/A1/exploited", {"day": 0}, FEED),
            ("/deployments/d1/scans", {"day": 0, "packages": []}, SCAN),
            ("/deployments/d1/changes", {"day": 0, "criticality": 2}, OPS),
            ("/tokens", {"team_id": "t1", "token": "nn", "day": 0}, OPS),
            ("/plans", {"day": 0, "slots": 1}, OPS),
        ]
        for path, body, tok in reqs:
            r = call("POST", path, body, token=tok)
            self.assertEqual((r.status, r.code), (422, "validation_failed"), (path, r))
            for bad in ("", "k" * 201):
                r = call("POST", path, body, token=tok, key=bad, headers={} if bad else {})
                self.assertEqual((r.status, r.code), (422, "validation_failed"), (path, len(bad), r))
        # nothing applied
        self.assertEqual(call("GET", "/advisories/A9", token=OPS).status, 404)
        self.assertEqual(deployment("d1").body["deployment"]["criticality"], 3)
        self.assertEqual(release("libq", "1.0.0", 0).status, 201)
        # 200 chars is fine, 1 char is fine
        self.assertEqual(release("libx", "1.0.0", 0, key="k" * 200).status, 201)
        self.assertEqual(release("liby", "1.0.0", 0, key="k").status, 201)

    def test_S12_replay_returns_first_response_for_every_endpoint(self):
        release("libz", "1.0.0", 0)
        release("libz", "1.1.0", 0)
        scan("d1", 1, [("libz", "1.0.0")])
        cases = [
            ("/releases", {"package": "libq", "version": "1.0.0", "day": 2}, FEED),
            ("/advisories", {"advisory_id": "A1", "package": "libz", "ranges": [{"introduced": None, "fixed": "1.1.0"}],
                             "severity": 50, "likelihood": 5, "day": 2}, FEED),
            ("/advisories/A1/exploited", {"day": 3}, FEED),
            ("/deployments/d1/scans", {"day": 3, "packages": [{"package": "libz", "version": "1.1.0"}]}, SCAN),
            ("/deployments/d1/changes", {"day": 4, "criticality": 4}, OPS),
            ("/tokens", {"team_id": "t2", "token": "rot", "day": 4}, OPS),
            ("/plans", {"day": 7, "slots": 5}, OPS),
        ]
        firsts = []
        for i, (path, body, tok) in enumerate(cases):
            k = f"replay-{i}"
            r1 = call("POST", path, body, token=tok, key=k)
            self.assertIn(r1.status, (200, 201), (path, r1))
            firsts.append((k, path, body, tok, r1))
        s_before = summary().body
        for k, path, body, tok, r1 in firsts:
            tok2 = "rot" if tok == T2 else tok
            r2 = call("POST", path, body, token=tok, key=k)
            self.assertEqual((r2.status, r2.body), (r1.status, r1.body), path)
        self.assertEqual(summary().body, s_before)
        # replay of a release does not 409 and did not make a second release
        self.assertEqual(release("libq", "1.0.0", 7).code, "already_released")
        # replay of the plan: still one plan for the day
        self.assertEqual(plan(7, 5).code, "already_planned")

    def test_S12_replay_of_refusal(self):
        r1 = scan("d1", 1, [("libz", "1.0.0")], key="kref")
        self.assertEqual((r1.status, r1.code), (409, "unknown_release"))
        release("libz", "1.0.0", 1)
        r2 = scan("d1", 1, [("libz", "1.0.0")], key="kref")
        self.assertEqual((r2.status, r2.body), (r1.status, r1.body))
        self.assertEqual(deployment("d1").body["deployment"]["packages"], [])
        self.assertEqual(deployment("d1").body["deployment"]["last_scan_day"], None)
        # a fresh key now succeeds
        self.assertEqual(scan("d1", 1, [("libz", "1.0.0")]).status, 200)
        # 422 / 409 refusals replay too
        r1 = release("libz", "1.0.0", 1, key="kdup")
        self.assertEqual(r1.code, "already_released")
        r2 = release("libz", "1.0.0", 1, key="kdup")
        self.assertEqual((r2.status, r2.body), (r1.status, r1.body))

    def test_S12_reuse_different_body_or_path(self):
        self.assertEqual(release("libz", "1.0.0", 0, key="kk").status, 201)
        r = release("libz", "1.1.0", 0, key="kk")
        self.assertEqual((r.status, r.code), (409, "idempotency_key_reuse"))
        r = release("libz", "1.0.0", 1, key="kk")
        self.assertEqual((r.status, r.code), (409, "idempotency_key_reuse"))
        r = post("/advisories", {"advisory_id": "A1", "package": "libz", "ranges": [{"introduced": None, "fixed": None}],
                                 "severity": 1, "likelihood": 1, "day": 0}, FEED, key="kk")
        self.assertEqual((r.status, r.code), (409, "idempotency_key_reuse"))
        self.assertEqual(call("GET", "/advisories/A1", token=OPS).status, 404)
        self.assertEqual(release("libz", "1.1.0", 0).status, 201)  # no side effects from the refused reuse

    def test_S12_replay_same_body_key_order_irrelevant(self):
        raw1 = '{"package":"libz","version":"1.0.0","day":0}'
        raw2 = '{"day":0,"version":"1.0.0","package":"libz"}'
        r1 = call("POST", "/releases", raw_body=raw1, token=FEED, key="ord")
        r2 = call("POST", "/releases", raw_body=raw2, token=FEED, key="ord")
        self.assertEqual((r1.status, r2.status, r2.body), (201, 201, r1.body))

    def test_S12_repeat_before_stale_and_reuse_before_stale(self):
        r1 = release("libz", "1.0.0", 5, key="first")
        self.assertEqual(r1.status, 201)
        release("libz", "1.1.0", 20)
        r2 = release("libz", "1.0.0", 5, key="first")  # now stale by day but a repeat
        self.assertEqual((r2.status, r2.body), (201, r1.body))
        r3 = release("libz", "1.0.1", 6, key="first")  # reuse, also stale -> reuse wins
        self.assertEqual((r3.status, r3.code), (409, "idempotency_key_reuse"))
        r4 = release("libz", "1.0.2", 6)
        self.assertEqual((r4.status, r4.code), (409, "stale_time"))

    def test_S4_body_validation_before_repeated_key(self):
        release("libz", "1.0.0", 0, key="kv")
        r = post("/releases", {"package": "libz", "version": "bad", "day": 0}, FEED, key="kv")
        self.assertEqual((r.status, r.code), (422, "validation_failed"))

    def test_S12_keys_scoped_per_caller_not_global(self):
        r1 = release("libz", "1.0.0", 0, key="shared")
        self.assertEqual(r1.status, 201)
        r2 = scan("d1", 0, [("libz", "1.0.0")], key="shared")  # scanner, different caller
        self.assertEqual((r2.status, r2.body["deployment"]["packages"]), (200, [{"package": "libz", "version": "1.0.0"}]))
        r3 = post("/plans", {"day": 0, "slots": 1}, OPS, key="shared")  # ops
        self.assertEqual(r3.status, 201)

    def test_S12_keys_survive_team_token_rotation(self):
        # ops/feed/scanner keep their keys regardless of what happens to team tokens
        r1 = release("libz", "1.0.0", 0, key="kk1")
        post("/tokens", {"team_id": "t1", "token": "rot1", "day": 0}, OPS)
        r2 = release("libz", "1.0.0", 0, key="kk1")
        self.assertEqual((r2.status, r2.body), (201, r1.body))

    def test_S12_replayed_plan_is_not_replanned(self):
        release("libz", "1.0.0", 0)
        release("libz", "1.1.0", 0)
        scan("d3", 1, [("libz", "1.0.0")])
        advisory("A1", "libz", [{"introduced": None, "fixed": "1.1.0"}], 50, 2)
        r1 = plan(7, 3, key="pk")
        self.assertEqual(r1.status, 201)
        self.assertEqual(r1.body["plan"]["upgrades"], [{"deployment_id": "d3", "package": "libz", "version": "1.1.0"}])
        scan("d3", 7, [("libz", "1.1.0")])
        release("libz", "1.2.0", 8)
        r2 = plan(7, 3, key="pk")
        self.assertEqual((r2.status, r2.body), (r1.status, r1.body))
        r3 = plan(7, 3)  # day moved to 8 meanwhile: stale_time precedes state (S4 order)
        self.assertEqual((r3.status, r3.code), (409, "stale_time"))


if __name__ == "__main__":
    unittest.main()
