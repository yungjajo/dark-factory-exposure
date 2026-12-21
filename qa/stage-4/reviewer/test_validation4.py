"""R1-R4, R8 (validation part), R9: validation / authorization / check-order / idempotency tables for amendments,
withdrawals, `since`, acceptances and `known` (stage-4.md; stage-1.md §4, §5, §12).  Spec-first, black-box.
Each test name carries the requirement it traces to (see TRACEABILITY.md)."""
import unittest

from lib import *

R = lambda a, b: {"introduced": a, "fixed": b}


def world():
    reset(base_reset())
    for v in ("1.0.0", "1.1.0", "1.2.0", "1.3.0"):
        assert release("libz", v, 0).status == 201
    assert advisory("A1", "libz", [R("1.0.0", "1.2.0")], 75, 3).status == 201
    assert advisory("A2", "libz", [R("1.0.0", "1.2.0")], 20, 3).status == 201
    assert advisory("A9", "nopkg", [R("1.0.0", "1.2.0")], 20, 3).status == 201      # nothing runs it
    assert scan("d1", 4, [("libz", "1.0.0")]).status == 200                           # d1 exposed to A1, A2
    assert scan("d3", 4, [("libz", "1.0.0")]).status == 200                           # t2's d3 too
    # highest accepted day = 4


BAD_INT = [-1, "5", 5.5, True, None, [], {}]


class TestAmendmentValidation(unittest.TestCase):
    def setUp(self):
        world()

    def test_R1_auth_matrix(self):
        b = {"day": 5, "severity": 10}
        self.assertEqual(call("POST", "/advisories/A1/amendments", b, key="k1").status, 401)
        self.assertEqual(call("POST", "/advisories/A1/amendments", b, token="nope", key="k1").status, 401)
        for tok in (SCAN, OPS, T1, T2):
            r = call("POST", "/advisories/A1/amendments", b, token=tok, key="k1")
            self.assertEqual((r.status, r.code), (403, "forbidden"), tok)
        # authorization beats path and body
        r = call("POST", "/advisories/nope/amendments", {}, token=OPS, key="k1")
        self.assertEqual(r.status, 403)
        self.assertEqual(amend("A1", 5, severity=10).status, 200)

    def test_R1_unknown_advisory_404_before_body(self):
        for b in ({"day": 5, "severity": 10}, {}, {"day": "x"}):
            r = call("POST", "/advisories/NOPE/amendments", b, token=FEED, key=fresh_key())
            self.assertEqual((r.status, r.code), (404, "not_found"), b)

    def test_R1_body_table(self):
        good = {"day": 5, "ranges": [R("1.0.0", "1.3.0")], "severity": 85}
        bad = [{}, {"day": 5}, {"severity": 5}, {"ranges": [R(None, "1.3.0")]}, {**good, "extra": 1},
               {**good, "likelihood": 5}, {**good, "ecosystem": "plain"}, {"day": 5, "ranges": []},
               {"day": 5, "ranges": [R("1.0.0", "1.3.0")] * 11}, {"day": 5, "ranges": None, "severity": 5},
               {"day": 5, "ranges": "x"}, {"day": 5, "ranges": [R("1.3.0", "1.0.0")]},
               {"day": 5, "ranges": [R("1.0.0", "1.0.0")]}, {"day": 5, "ranges": [R("01.0.0", None)]},
               {"day": 5, "ranges": [R("1.0", None)]}, {"day": 5, "ranges": [{"introduced": "1.0.0"}]},
               {"day": 5, "ranges": [{**R(None, None), "x": 1}]}, {"day": 5, "ranges": [5]},
               {"day": 5, "severity": 101}, {"day": 5, "severity": -1}, {"day": 5, "severity": "7"},
               {"day": 5, "severity": 7.5}, {"day": 5, "severity": True}, {"day": 5, "severity": None}]
        for v in BAD_INT:
            bad.append({**good, "day": v})
            if v is not None:
                bad.append({**good, "severity": v})
        for b in bad:
            r = call("POST", "/advisories/A1/amendments", b, token=FEED, key=fresh_key())
            self.assertEqual((r.status, r.code), (422, "validation_failed"), b)
        r = call("POST", "/advisories/A1/amendments", raw_body="not json", token=FEED, key=fresh_key())
        self.assertEqual(r.status, 422)
        r = call("POST", "/advisories/A1/amendments", raw_body="[1]", token=FEED, key=fresh_key())
        self.assertEqual(r.status, 422)
        self.assertEqual(summary().body["day"], 4, "refused amendments must not move the highest day")

    def test_R1_good_bodies_and_boundaries(self):
        self.assertEqual(amend("A1", 4, severity=0).status, 200)                       # day == highest
        self.assertEqual(amend("A1", 4, severity=100).status, 200)
        self.assertEqual(amend("A1", 4, ranges=[R(None, None)]).status, 200)
        self.assertEqual(amend("A1", 4, ranges=[R("1.0.0", "1.3.0")] * 10).status, 200)   # 10 ranges
        self.assertEqual(amend("A1", 4, ranges=[R("1.0.0", "1.1.0")], severity=50).status, 200)

    def test_R1_range_bounds_follow_the_advisorys_ecosystem(self):
        reset(base_reset())
        self.assertEqual(release("w", "1.0.0", 0, eco="wren").status, 201)
        self.assertEqual(advisory("W1", "w", [R("1.0.0-rc.1", "2.0.0")], 50, 1, eco="wren").status, 201)
        self.assertEqual(amend("W1", 2, ranges=[R("1.0.0-rc.2+build", "2.0.0-alpha")]).status, 200)
        self.assertEqual(amend("W1", 2, ranges=[R("1.0.0-01", "2.0.0")]).status, 422)      # numeric identifier with leading zero
        self.assertEqual(advisory("P1", "p", [R("1.0.0", "2.0.0")], 50, 3).status, 201)
        self.assertEqual(amend("P1", 3, ranges=[R("1.0.0-rc.1", "2.0.0")]).status, 422)    # plain has no pre-release
        self.assertEqual(release("h", "1.0", 3, eco="heron").status, 201)
        self.assertEqual(advisory("H1", "h", [R("1!0.3", "2.0rc1")], 50, 3, eco="heron").status, 201)
        self.assertEqual(amend("H1", 3, ranges=[R("1.0.post3", "2.0.dev1")]).status, 200)
        self.assertEqual(amend("H1", 3, ranges=[R("1.0.0.0.0.0", None)]).status, 422)      # more than 5 components

    def test_R1_range_text_is_kept_as_written(self):
        reset(base_reset())
        self.assertEqual(advisory("H1", "h", [R("1.0", "2.0")], 50, 0, eco="heron").status, 201)
        r = amend("H1", 1, ranges=[R("1.0.0", "2.0.0")])
        self.assertEqual(r.body["advisory"]["ranges"], [R("1.0.0", "2.0.0")])
        self.assertEqual(get_adv("H1").body["advisory"]["ranges"], [R("1.0.0", "2.0.0")])

    def test_R1_requires_idempotency_key(self):
        for h in (None, "", "x" * 201):
            r = call("POST", "/advisories/A1/amendments", {"day": 5, "severity": 1}, token=FEED, key=h)
            self.assertEqual((r.status, r.code), (422, "validation_failed"), repr(h))
        r = call("POST", "/advisories/A1/amendments", {"day": 5, "severity": 1}, token=FEED, key="x" * 200)
        self.assertEqual(r.status, 200)

    def test_R1_idempotent_replay_and_key_reuse(self):
        b = {"day": 6, "severity": 91}
        r1 = call("POST", "/advisories/A1/amendments", b, token=FEED, key="am1")
        self.assertEqual(r1.status, 200)
        self.assertEqual(amend("A1", 7, severity=10, key="am2").status, 200)
        r2 = call("POST", "/advisories/A1/amendments", b, token=FEED, key="am1")        # replay before stale_time
        self.assertEqual((r2.status, r2.raw), (r1.status, r1.raw))
        self.assertEqual(get_adv("A1").body["advisory"]["severity"], 10, "a replay changes nothing")
        r3 = call("POST", "/advisories/A1/amendments", {**b, "severity": 92}, token=FEED, key="am1")
        self.assertEqual((r3.status, r3.code), (409, "idempotency_key_reuse"))
        r4 = call("POST", "/advisories/A2/amendments", b, token=FEED, key="am1")
        self.assertEqual((r4.status, r4.code), (409, "idempotency_key_reuse"))
        r5 = call("POST", "/advisories/A1/withdrawal", {"day": 7}, token=FEED, key="am1")
        self.assertEqual((r5.status, r5.code), (409, "idempotency_key_reuse"))
        self.assertEqual(summary().body["day"], 7)

    def test_R1_refusal_is_replayed_too(self):
        r1 = call("POST", "/advisories/A1/amendments", {"day": 2, "severity": 5}, token=FEED, key="st1")
        self.assertEqual((r1.status, r1.code), (409, "stale_time"))
        r2 = call("POST", "/advisories/A1/amendments", {"day": 2, "severity": 5}, token=FEED, key="st1")
        self.assertEqual((r2.status, r2.raw), (r1.status, r1.raw))

    def test_R1_stale_time_and_day_rise(self):
        r = amend("A1", 3, severity=5)
        self.assertEqual((r.status, r.code), (409, "stale_time"))
        self.assertEqual(get_adv("A1").body["advisory"]["severity"], 75)
        self.assertEqual(amend("A1", 30, severity=5).status, 200)
        self.assertEqual(summary().body["day"], 30)
        self.assertEqual(amend("A1", 29, severity=6).code, "stale_time")
        # 404 does not raise the day
        self.assertEqual(amend("NOPE", 99, severity=1).status, 404)
        self.assertEqual(summary().body["day"], 30)
        # a 422 does not either
        self.assertEqual(amend("A1", 99, severity=101).status, 422)
        self.assertEqual(summary().body["day"], 30)

    def test_R1_stale_time_before_state_and_422_before_stale(self):
        self.assertEqual(amend("A1", 30, severity=5).status, 200)
        self.assertEqual(withdraw("A2", 30).status, 200)
        # stale beats withdrawn
        self.assertEqual(amend("A2", 10, severity=5).code, "stale_time")
        self.assertEqual(withdraw("A2", 10).code, "stale_time")
        self.assertEqual(flag("A2", 10).code, "stale_time")
        # 422 beats stale
        self.assertEqual(amend("A1", 10, severity=500).status, 422)

    def test_R1_amendment_record_and_field_wise_values(self):
        r = amend("A1", 6, ranges=[R("1.0.0", "1.3.0")], severity=85, key="m1")
        self.assertEqual(r.status, 200)
        a = r.body["advisory"]
        self.assertEqual(a, {"advisory_id": "A1", "ecosystem": "plain", "package": "libz", "ranges": [R("1.0.0", "1.3.0")],
                             "severity": 85, "likelihood": 100, "published_day": 3, "exploited_day": None,
                             "amended_day": 6, "withdrawn_day": None})
        a = amend("A1", 8, severity=5).body["advisory"]
        self.assertEqual((a["ranges"], a["severity"], a["amended_day"]), ([R("1.0.0", "1.3.0")], 5, 8))
        a = amend("A1", 9, ranges=[R(None, "1.1.0")]).body["advisory"]
        self.assertEqual((a["ranges"], a["severity"], a["amended_day"]), ([R(None, "1.1.0")], 5, 9))
        for t in (OPS, T1, T2):
            self.assertEqual(get_adv("A1", t).status, 200 if t == OPS else 403)
        self.assertEqual(get_adv("A1").body["advisory"], a)
        self.assertEqual(amend("A1", 9, severity=5).body["advisory"]["amended_day"], 9)   # same values still an amendment

    def test_R3_advisory_records_always_carry_amended_and_withdrawn_day(self):
        a = get_adv("A1").body["advisory"]
        self.assertIn("amended_day", a)
        self.assertIn("withdrawn_day", a)
        self.assertIsNone(a["amended_day"])
        self.assertIsNone(a["withdrawn_day"])
        r = advisory("A5", "libz", [R(None, None)], 5, 5)
        self.assertEqual(r.status, 201)
        self.assertEqual((r.body["advisory"]["amended_day"], r.body["advisory"]["withdrawn_day"]), (None, None))
        r = flag("A5", 6)
        self.assertEqual((r.body["advisory"]["amended_day"], r.body["advisory"]["withdrawn_day"]), (None, None))
        r = withdraw("A5", 7)
        self.assertEqual((r.body["advisory"]["amended_day"], r.body["advisory"]["withdrawn_day"]), (None, 7))
        self.assertEqual(get_adv("A5").body["advisory"]["withdrawn_day"], 7)


class TestWithdrawal(unittest.TestCase):
    def setUp(self):
        world()

    def test_R2_auth_and_path(self):
        self.assertEqual(call("POST", "/advisories/A1/withdrawal", {"day": 5}, key="w").status, 401)
        for tok in (SCAN, OPS, T1):
            self.assertEqual(call("POST", "/advisories/A1/withdrawal", {"day": 5}, token=tok, key="w").status, 403)
        self.assertEqual(withdraw("NOPE", 5).status, 404)
        self.assertEqual(call("POST", "/advisories/NOPE/withdrawal", {}, token=FEED, key="w").status, 404)

    def test_R2_body_table(self):
        for b in ({}, {"day": 5, "severity": 5}, {"day": 5, "extra": 1}, {"day": -1}, {"day": "5"}, {"day": 5.0},
                  {"day": True}, {"day": None}, {"days": 5}):
            r = call("POST", "/advisories/A1/withdrawal", b, token=FEED, key=fresh_key())
            self.assertEqual((r.status, r.code), (422, "validation_failed"), b)
        for h in (None, "", "x" * 201):
            r = call("POST", "/advisories/A1/withdrawal", {"day": 5}, token=FEED, key=h)
            self.assertEqual(r.status, 422)
        self.assertEqual(summary().body["day"], 4)

    def test_R2_withdrawal_semantics_and_withdrawn_409s(self):
        r = withdraw("A1", 6, key="wd1")
        self.assertEqual(r.status, 200)
        self.assertEqual(r.body["advisory"]["withdrawn_day"], 6)
        self.assertEqual(set(r.body), {"advisory"})
        self.assertEqual(withdraw("A1", 7).code, "withdrawn")
        self.assertEqual(withdraw("A1", 7).status, 409)
        self.assertEqual(amend("A1", 7, severity=5).code, "withdrawn")
        self.assertEqual(flag("A1", 7).code, "withdrawn")
        self.assertEqual(flag("A1", 7, since=5).code, "withdrawn")
        self.assertEqual(summary().body["day"], 6, "refused requests do not raise the day")
        self.assertEqual(get_adv("A1").body["advisory"]["withdrawn_day"], 6)
        # replay of the first withdrawal is still its first answer
        r2 = call("POST", "/advisories/A1/withdrawal", {"day": 6}, token=FEED, key="wd1")
        self.assertEqual((r2.status, r2.raw), (r.status, r.raw))
        # same key, other body
        r3 = call("POST", "/advisories/A1/withdrawal", {"day": 7}, token=FEED, key="wd1")
        self.assertEqual((r3.status, r3.code), (409, "idempotency_key_reuse"))

    def test_R2_withdrawn_advisory_exposes_nothing_from_then_on(self):
        self.assertEqual(len(all_exposures()), 2 + 2)           # A1, A2 on d1 and d3
        self.assertEqual(withdraw("A1", 6).status, 200)
        got = sorted((e["deployment_id"], e["advisory_id"]) for e in all_exposures())
        self.assertEqual(got, [("d1", "A2"), ("d3", "A2")])
        s = summary().body
        self.assertEqual((s["day"], s["open_exposures"]), (6, 2))

    def test_R2_withdrawn_stays_withdrawn_for_new_scans(self):
        self.assertEqual(withdraw("A1", 6).status, 200)
        self.assertEqual(scan("d2", 7, [("libz", "1.0.0")]).status, 200)
        got = sorted((e["deployment_id"], e["advisory_id"]) for e in all_exposures() if e["deployment_id"] == "d2")
        self.assertEqual(got, [("d2", "A2")])


class TestSince(unittest.TestCase):
    def setUp(self):
        world()          # highest 4, advisories published day 3

    def test_R4_validation(self):
        for bad in (-1, 6, 7, 100, "5", 5.5, True, False, None, [], {}, "x"):
            body = {"day": 5, "since": bad}
            r = call("POST", "/advisories/A1/exploited", body, token=FEED, key=fresh_key())
            self.assertEqual((r.status, r.code), (422, "validation_failed"), body)
        r = call("POST", "/advisories/A1/exploited", {"day": 5, "since": 4, "x": 1}, token=FEED, key=fresh_key())
        self.assertEqual(r.status, 422)
        self.assertEqual(summary().body["day"], 4)
        self.assertEqual(get_adv("A1").body["advisory"]["exploited_day"], None)

    def test_R4_since_bounds_and_result(self):
        r = flag("A1", 10, since=3, key="s1")                    # since == published_day, since < day
        self.assertEqual(r.status, 200)
        self.assertEqual(r.body["advisory"]["exploited_day"], 3)
        r = flag("A2", 10, since=10)                              # since == day
        self.assertEqual(r.body["advisory"]["exploited_day"], 10)
        self.assertEqual(summary().body["day"], 10)
        self.assertEqual(get_adv("A1").body["advisory"]["exploited_day"], 3)

    def test_R4_since_zero_is_valid_when_published_at_zero(self):
        self.assertEqual(advisory("Z", "libz", [R(None, None)], 5, 4).status, 201)
        r = flag("Z", 4, since=0)
        self.assertEqual((r.status, r.code), (409, "before_publication"))
        reset(base_reset())
        self.assertEqual(advisory("Z", "libz", [R(None, None)], 5, 0).status, 201)
        r = flag("Z", 0, since=0)
        self.assertEqual(r.status, 200)
        self.assertEqual(r.body["advisory"]["exploited_day"], 0)

    def test_R4_before_publication(self):
        r = flag("A1", 10, since=2)
        self.assertEqual((r.status, r.code), (409, "before_publication"))
        self.assertEqual(summary().body["day"], 4, "a refused flag does not raise the day")
        self.assertIsNone(get_adv("A1").body["advisory"]["exploited_day"])
        r = flag("A1", 10, since=0)
        self.assertEqual(r.code, "before_publication")
        # the advisory can still be flagged afterwards (nothing was recorded)
        self.assertEqual(flag("A1", 10, since=3).status, 200)

    def test_R4_422_before_409_and_stale_before_state(self):
        self.assertEqual(flag("A1", 5, since=3).status, 200)
        # already exploited, but invalid since -> 422
        r = call("POST", "/advisories/A1/exploited", {"day": 6, "since": 7}, token=FEED, key=fresh_key())
        self.assertEqual(r.status, 422)
        # stale -> stale_time (state checks come after)
        self.assertEqual(flag("A2", 4, since=1).code, "stale_time")
        # unknown advisory 404 before body
        r = call("POST", "/advisories/NOPE/exploited", {"day": 6, "since": 99}, token=FEED, key=fresh_key())
        self.assertEqual(r.status, 404)

    def test_R4_already_exploited_still_409_with_since(self):
        self.assertEqual(flag("A1", 5).status, 200)
        self.assertEqual(flag("A1", 5, since=4).code, "already_exploited")
        self.assertEqual(flag("A1", 6).code, "already_exploited")
        self.assertEqual(get_adv("A1").body["advisory"]["exploited_day"], 5)

    def test_R4_idempotent_with_since(self):
        r1 = call("POST", "/advisories/A1/exploited", {"day": 8, "since": 5}, token=FEED, key="fx")
        r2 = call("POST", "/advisories/A1/exploited", {"day": 8, "since": 5}, token=FEED, key="fx")
        self.assertEqual((r1.status, r2.status, r1.raw), (200, 200, r2.raw))
        r3 = call("POST", "/advisories/A1/exploited", {"day": 8, "since": 6}, token=FEED, key="fx")
        self.assertEqual(r3.code, "idempotency_key_reuse")
        r4 = call("POST", "/advisories/A1/exploited", {"day": 8}, token=FEED, key="fx")
        self.assertEqual(r4.code, "idempotency_key_reuse")

    def test_R4_flag_without_since_is_as_before(self):
        r = flag("A1", 9)
        self.assertEqual(r.body["advisory"]["exploited_day"], 9)


class TestAcceptanceValidation(unittest.TestCase):
    def setUp(self):
        world()

    def test_R9_auth_matrix_and_ownership(self):
        b = {"deployment_id": "d1", "advisory_id": "A1", "until": 9, "day": 5}
        self.assertEqual(call("POST", "/acceptances", b, key="a").status, 401)
        self.assertEqual(call("POST", "/acceptances", b, token="zzz", key="a").status, 401)
        for tok in (FEED, SCAN):
            r = call("POST", "/acceptances", b, token=tok, key="a")
            self.assertEqual((r.status, r.code), (403, "forbidden"), tok)
        self.assertEqual(call("POST", "/acceptances", {}, token=FEED, key="a").status, 403)   # auth before body
        r = call("POST", "/acceptances", b, token=T1, key="a1")
        self.assertEqual(r.status, 201)
        self.assertEqual(r.body, {"acceptance": {"deployment_id": "d1", "advisory_id": "A1", "from": 5, "until": 9}})
        r = call("POST", "/acceptances", {**b, "deployment_id": "d3"}, token=T1, key="a2")      # t2's deployment
        self.assertEqual((r.status, r.code), (404, "not_found"))
        r = call("POST", "/acceptances", {**b, "deployment_id": "d1"}, token=T2, key="a3")
        self.assertEqual((r.status, r.code), (404, "not_found"))
        r = call("POST", "/acceptances", {**b, "deployment_id": "d3"}, token=T2, key="a4")
        self.assertEqual(r.status, 201)
        r = call("POST", "/acceptances", {**b, "deployment_id": "d3", "advisory_id": "A2"}, token=OPS, key="a5")
        self.assertEqual(r.status, 201)
        for tok in (OPS, T1, T2):
            r = call("POST", "/acceptances", {**b, "deployment_id": "nope"}, token=tok, key=fresh_key())
            self.assertEqual((r.status, r.code), (404, "not_found"), tok)

    def test_R9_body_table(self):
        good = {"deployment_id": "d1", "advisory_id": "A1", "until": 9, "day": 5}
        bad = [{}, {**good, "extra": 1}, {**good, "from": 5}, {**good, "until": 4}, {**good, "until": -1},
               {**good, "day": -1}, {**good, "day": "5"}, {**good, "until": "9"}, {**good, "until": 9.5},
               {**good, "until": True}, {**good, "until": None}, {**good, "day": None}, {**good, "day": 5.0},
               {**good, "deployment_id": 7}, {**good, "deployment_id": None}, {**good, "advisory_id": 7},
               {**good, "advisory_id": None}]
        for k in good:
            b = dict(good)
            del b[k]
            bad.append(b)
        for b in bad:
            r = post("/acceptances", b, OPS)
            self.assertEqual((r.status, r.code), (422, "validation_failed"), b)
        for b in ("not json", "[1]", "null", "7"):
            r = call("POST", "/acceptances", raw_body=b, token=OPS, key=fresh_key())
            self.assertEqual(r.status, 422, b)
        self.assertEqual(summary().body["day"], 4)
        # 422 beats 404 and 409
        self.assertEqual(post("/acceptances", {**good, "deployment_id": "nope", "until": 1}, OPS).status, 422)
        self.assertEqual(post("/acceptances", {**good, "advisory_id": "NOPE", "until": 1}, OPS).status, 422)

    def test_R9_until_equal_day_ok(self):
        r = accept("d1", "A1", 5, 5)
        self.assertEqual(r.status, 201)
        self.assertEqual(r.body["acceptance"], {"deployment_id": "d1", "advisory_id": "A1", "from": 5, "until": 5})
        self.assertEqual(accept("d1", "A1", 10 ** 6, 5).status, 201)

    def test_R9_not_exposed(self):
        for dep, aid in (("d2", "A1"),          # d2 runs nothing
                         ("d1", "A9"),          # advisory exists, d1 does not run its package
                         ("d1", "UNKNOWN"),     # unknown advisory
                         ("d3", "UNKNOWN")):
            r = accept(dep, aid, 20, 6)
            self.assertEqual((r.status, r.code), (409, "not_exposed"), (dep, aid))
        self.assertEqual(summary().body["day"], 4, "a refused acceptance does not raise the day")
        # 404 before 409
        self.assertEqual(accept("nope", "UNKNOWN", 20, 6).status, 404)
        self.assertEqual(call("POST", "/acceptances", {"deployment_id": "d3", "advisory_id": "UNKNOWN", "until": 20, "day": 6},
                              token=T1, key="x").status, 404)
        # a closed exposure is not open
        self.assertEqual(scan("d1", 6, [("libz", "1.2.0")]).status, 200)
        self.assertEqual(accept("d1", "A1", 20, 6).code, "not_exposed")
        # a withdrawn advisory exposes nothing
        self.assertEqual(withdraw("A2", 7).status, 200)
        self.assertEqual(accept("d3", "A2", 20, 7).code, "not_exposed")
        self.assertEqual(accept("d3", "A1", 20, 7).status, 201)

    def test_R9_idempotency(self):
        b = {"deployment_id": "d1", "advisory_id": "A1", "until": 9, "day": 5}
        for h in (None, "", "x" * 201):
            r = call("POST", "/acceptances", b, token=OPS, key=h)
            self.assertEqual((r.status, r.code), (422, "validation_failed"), repr(h))
        r1 = call("POST", "/acceptances", b, token=OPS, key="ac1")
        r2 = call("POST", "/acceptances", b, token=OPS, key="ac1")
        self.assertEqual((r1.status, r2.status, r1.raw), (201, 201, r2.raw))
        r3 = call("POST", "/acceptances", {**b, "until": 10}, token=OPS, key="ac1")
        self.assertEqual((r3.status, r3.code), (409, "idempotency_key_reuse"))
        r4 = call("POST", "/freezes", {"deployment_id": "d1", "from": 5, "until": 9, "day": 5}, token=OPS, key="ac1")
        self.assertEqual(r4.code, "idempotency_key_reuse")
        # keys are scoped to the caller
        r5 = call("POST", "/acceptances", {**b, "until": 10}, token=T1, key="ac1")
        self.assertEqual(r5.status, 201)
        # a refusal is repeated too
        r7 = call("POST", "/acceptances", {**b, "deployment_id": "d2"}, token=OPS, key="ac7")
        r8 = call("POST", "/acceptances", {**b, "deployment_id": "d2"}, token=OPS, key="ac7")
        self.assertEqual((r7.status, r7.code, r7.raw), (409, "not_exposed", r8.raw))
        self.assertEqual(release("moveon", "1.0.0", 30).status, 201)
        r6 = call("POST", "/acceptances", b, token=OPS, key="ac1")
        self.assertEqual((r6.status, r6.raw), (r1.status, r1.raw))      # replay before stale_time
        # a repeated acceptance with the same body under a new key is accepted again (another acceptance)
        self.assertEqual(accept("d1", "A1", 40, 30).status, 201)

    def test_R9_stale_time_and_day_rise(self):
        self.assertEqual(accept("d1", "A1", 40, 3).code, "stale_time")
        self.assertEqual(accept("d1", "A1", 40, 4).status, 201)
        self.assertEqual(accept("d1", "A1", 40, 20).status, 201)
        self.assertEqual(summary().body["day"], 20)
        self.assertEqual(accept("d1", "A1", 40, 19).code, "stale_time")
        # stale beats not_exposed / 404
        self.assertEqual(accept("d2", "A1", 40, 19).code, "stale_time")
        self.assertEqual(accept("d1", "A1", 5, 19).status, 422)      # until < day is validation, before stale

    def test_R9_acceptance_does_not_change_scans_or_deployments(self):
        before = deployment("d1").body
        self.assertEqual(accept("d1", "A1", 40, 5).status, 201)
        self.assertEqual(deployment("d1").body, before)


class TestKnownValidation(unittest.TestCase):
    def setUp(self):
        world()
        assert release("tick", "1.0.0", 10).status == 201            # highest accepted day = 10

    def test_R8_range_and_types(self):
        for path in ("/exposures", "/summary"):
            for asof, known, st in ((3, 3, 200), (3, 4, 200), (3, 10, 200), (0, 0, 200), (0, 10, 200), (10, 10, 200),
                                    (3, 11, 422), (3, 2, 422), (3, 100, 422), (3, -1, 422), (3, "abc", 422),
                                    (3, "1.5", 422), (3, "", 422), (3, "1e1", 422), (3, "true", 422), (3, "null", 422),
                                    (3, "0x4", 422), (3, "99999999999999999999", 422), (10, 9, 422), (10, 11, 422)):
                r = call("GET", f"{path}?as_of={asof}&known={known}", token=OPS)
                self.assertEqual(r.status, st, (path, asof, known, r))
                if st == 422:
                    self.assertEqual(r.code, "validation_failed", (path, asof, known))

    def test_R8_known_without_as_of_is_422(self):
        for path in ("/exposures", "/summary"):
            for known in (0, 5, 10, 11, "x"):
                r = call("GET", f"{path}?known={known}", token=OPS)
                self.assertEqual((r.status, r.code), (422, "validation_failed"), (path, known))

    def test_R8_repeated_known_is_422(self):
        for path in ("/exposures", "/summary"):
            r = call("GET", f"{path}?as_of=3&known=4&known=5", token=OPS)
            self.assertEqual(r.status, 422, path)
            r = call("GET", f"{path}?as_of=3&known=4&known=4", token=OPS)
            self.assertEqual(r.status, 422, path)

    def test_R8_upper_bound_follows_highest_day_and_late_scan_does_not_move_it(self):
        self.assertEqual(call("GET", "/summary?as_of=3&known=11", token=OPS).status, 422)
        self.assertEqual(release("tick", "2.0.0", 11).status, 201)
        self.assertEqual(call("GET", "/summary?as_of=3&known=11", token=OPS).status, 200)
        self.assertEqual(call("GET", "/summary?as_of=3&known=12", token=OPS).status, 422)
        self.assertEqual(scan("d2", 5, [("libz", "1.0.0")]).status, 200)         # late scan, highest stays 11
        self.assertEqual(call("GET", "/summary?as_of=3&known=12", token=OPS).status, 422)
        self.assertEqual(call("GET", "/summary?as_of=3&known=11", token=OPS).status, 200)
        self.assertEqual(summary().body["day"], 11)

    def test_R8_auth_before_known_and_team_on_summary(self):
        self.assertEqual(call("GET", "/summary?as_of=3&known=99").status, 401)
        self.assertEqual(call("GET", "/exposures?as_of=3&known=99", token="zzz").status, 401)
        self.assertEqual(call("GET", "/summary?as_of=3&known=99", token=T1).status, 403)
        self.assertEqual(call("GET", "/summary?as_of=3&known=99", token=FEED).status, 403)
        self.assertEqual(call("GET", "/exposures?as_of=3&known=99", token=FEED).status, 403)

    def test_R8_422_order_after_limit_and_as_of(self):
        # every one of these is 422 regardless; the point is that valid parts do not mask the bad one
        for qs in ("?known=3", "?as_of=3&known=11", "?as_of=11&known=3", "?as_of=3&known=x", "?limit=0&as_of=3&known=3",
                   "?limit=5&as_of=3&known=2", "?after=bad&as_of=3&known=3", "?as_of=x&known=3"):
            self.assertEqual(call("GET", "/exposures" + qs, token=OPS).status, 422, qs)

    def test_R8_team_sees_only_own_with_known(self):
        a = view_exposures(4, 10, token=T1)
        b = view_exposures(4, 10, token=T2)
        c = view_exposures(4, 10, token=OPS)
        self.assertEqual([e["deployment_id"] for e in a], ["d1", "d1"])
        self.assertEqual([e["deployment_id"] for e in b], ["d3", "d3"])
        self.assertEqual(len(c), 4)

    def test_R8_known_composes_with_other_parameters(self):
        r = exposures(OPS, "?as_of=4&known=10&deployment_id=d1&limit=1")
        self.assertEqual(r.status, 200)
        self.assertEqual(len(r.body["exposures"]), 1)
        self.assertTrue(r.body["has_more"])
        r = exposures(OPS, "?as_of=4&known=10&ecosystem=wren")
        self.assertEqual(r.body["exposures"], [])
        r = exposures(OPS, "?as_of=4&known=10&after=d1/A1&limit=500")
        self.assertEqual([(e["deployment_id"], e["advisory_id"]) for e in r.body["exposures"]],
                         [("d1", "A2"), ("d3", "A1"), ("d3", "A2")])

    def test_R8_known_read_never_moves_state(self):
        before = summary().body
        for _ in range(3):
            call("GET", "/summary?as_of=3&known=10", token=OPS)
        self.assertEqual(summary().body, before)


class TestLateScanValidation(unittest.TestCase):
    def setUp(self):
        reset(base_reset())
        assert release("libz", "1.0.0", 0).status == 201
        assert release("tick", "1.0.0", 40).status == 201        # highest = 40

    def test_R7_boundary_is_highest_minus_14(self):
        r = scan("d1", 25, [("libz", "1.0.0")])
        self.assertEqual((r.status, r.code), (409, "stale_time"))
        self.assertEqual(summary().body["day"], 40)
        r = scan("d1", 26, [("libz", "1.0.0")])
        self.assertEqual(r.status, 200)
        self.assertEqual(r.body["deployment"]["last_scan_day"], 26)
        self.assertEqual(summary().body["day"], 40, "a late scan does not lower or move the highest day")

    def test_R7_other_requests_keep_the_strict_rule(self):
        for f in (lambda: release("late", "1.0.0", 39), lambda: yank("libz", "1.0.0", 39),
                  lambda: advisory("A1", "libz", [R(None, None)], 5, 39), lambda: change("d1", 39, criticality=2),
                  lambda: freeze("d1", 50, 51, 39), lambda: plan(39, 1)):
            r = f()
            self.assertEqual((r.status, r.code), (409, "stale_time"))
        self.assertEqual(release("late", "1.0.0", 40).status, 201)

    def test_R7_boundary_follows_the_highest_day_and_refusals_do_not_move_it(self):
        self.assertEqual(release("tick", "2.0.0", 50).status, 201)
        self.assertEqual(scan("d1", 35, [("libz", "1.0.0")]).code, "stale_time")
        self.assertEqual(scan("d1", 36, [("libz", "1.0.0")]).status, 200)
        self.assertEqual(scan("d1", 99, [("libz", "9.9.9")]).code, "unknown_release")
        self.assertEqual(scan("d1", 36, [("libz", "1.0.0")] * 2).status, 422)
        self.assertEqual(scan("d1", 35, [("libz", "1.0.0")]).code, "stale_time")      # still 50-14

    def test_R7_scan_day_zero_when_highest_is_small(self):
        reset(base_reset())
        assert release("libz", "1.0.0", 0).status == 201
        assert release("tick", "1.0.0", 14).status == 201
        self.assertEqual(scan("d1", 0, [("libz", "1.0.0")]).status, 200)
        assert release("tick", "2.0.0", 15).status == 201
        self.assertEqual(scan("d1", 0, [("libz", "1.0.0")]).code, "stale_time")
        self.assertEqual(scan("d1", 1, [("libz", "1.0.0")]).status, 200)

    def test_R7_replay_is_recognised_before_stale_time(self):
        r1 = call("POST", "/deployments/d1/scans", {"day": 30, "packages": [{"package": "libz", "version": "1.0.0"}]},
                  token=SCAN, key="ls1")
        self.assertEqual(r1.status, 200)
        self.assertEqual(release("tick", "3.0.0", 60).status, 201)
        r2 = call("POST", "/deployments/d1/scans", {"day": 30, "packages": [{"package": "libz", "version": "1.0.0"}]},
                  token=SCAN, key="ls1")
        self.assertEqual((r2.status, r2.raw), (r1.status, r1.raw))
        r3 = call("POST", "/deployments/d1/scans", {"day": 31, "packages": [{"package": "libz", "version": "1.0.0"}]},
                  token=SCAN, key="ls1")
        self.assertEqual(r3.code, "idempotency_key_reuse")

    def test_R7_last_scan_day_is_the_highest_scan_day(self):
        self.assertEqual(scan("d1", 40, [("libz", "1.0.0")]).body["deployment"]["last_scan_day"], 40)
        r = scan("d1", 30, [])
        self.assertEqual(r.status, 200)
        self.assertEqual(r.body["deployment"]["last_scan_day"], 40, r)
        self.assertEqual(deployment("d1").body["deployment"]["last_scan_day"], 40)
        self.assertEqual(deployment("d1").body["deployment"]["packages"],
                         [{"ecosystem": "plain", "package": "libz", "version": "1.0.0"}],
                         "what the deployment runs is what its last scan (by day) reported")


if __name__ == "__main__":
    unittest.main()
