"""R5, R6, R7, R8, R10 + K1-K4: hand-written scenarios with hand-computed expectations (no model involved).
Spec-first, black-box: stage-4.md "Exposures over time", "Late scans", "Reading what was known", "Accepted risk".
"""
import unittest

from lib import *

R = lambda a, b: {"introduced": a, "fixed": b}


def base():
    reset(base_reset())
    for v in ("1.0.0", "1.1.0", "1.2.0", "1.3.0"):
        assert release("libz", v, 0).status == 201
    assert release("tick", "0.0.1", 0).status == 201


def tick(day):
    """raise the highest accepted day (a release request of that day)."""
    n = tick.n = getattr(tick, "n", 0) + 1
    r = release("tick", f"1.{n}.0", day)
    assert r.status == 201, r


def ex(asof=None, known=None, dep=None, token=OPS):
    """dict (dep, advisory) -> record"""
    return {(e["deployment_id"], e["advisory_id"]): e for e in view_exposures(asof, known, token=token)
            if dep is None or e["deployment_id"] == dep}


def only(asof=None, known=None, dep="d1"):
    d = ex(asof, known, dep)
    assert len(d) <= 1, d
    return next(iter(d.values()), None)


def ok(r, st=200):
    assert r.status == st, r
    return r


class TestFixByIsReadTime(unittest.TestCase):
    def setUp(self):
        base()
        ok(advisory("A1", "libz", [R("1.0.0", "1.2.0")], 85, 3), 201)
        ok(scan("d1", 4, [("libz", "1.0.0")]))

    def test_R6_severity_amendment_moves_fix_by_from_the_amendment_day(self):
        e = only()
        self.assertEqual((e["opened_day"], e["fix_by"], e["overdue"]), (4, 34, False))
        ok(amend("A1", 10, severity=95))
        e = only()
        self.assertEqual((e["opened_day"], e["fix_by"]), (4, 11), "live read uses the new severity: opened 4 + 7")
        self.assertFalse(e["overdue"])
        tick(12)
        e = only()
        self.assertEqual((e["fix_by"], e["overdue"]), (11, True))
        s = summary().body
        self.assertEqual((s["day"], s["overdue"], s["risk"]), (12, 1, 3 * 95 * 5))
        # as_of: severity on the day read
        self.assertEqual(only(9)["fix_by"], 34)
        self.assertEqual(only(10)["fix_by"], 11)
        self.assertEqual(only(11)["fix_by"], 11)
        self.assertFalse(only(11)["overdue"])
        self.assertTrue(only(12)["overdue"])
        self.assertEqual(summary("?as_of=9").body["risk"], 3 * 85)
        self.assertEqual(summary("?as_of=10").body["risk"], 3 * 95)
        self.assertEqual(summary("?as_of=11").body["risk"], 3 * 95)
        self.assertEqual(summary("?as_of=12").body["risk"], 3 * 95 * 5)

    def test_R6_severity_lowered_moves_fix_by_later(self):
        ok(amend("A1", 6, severity=10))
        self.assertEqual(only()["fix_by"], 4 + 180)
        self.assertEqual(only(5)["fix_by"], 34)
        ok(amend("A1", 7, severity=40))
        self.assertEqual(only()["fix_by"], 4 + 90)
        ok(amend("A1", 8, severity=70))
        self.assertEqual(only()["fix_by"], 4 + 30)
        ok(amend("A1", 9, severity=90))
        self.assertEqual(only()["fix_by"], 4 + 7)
        ok(amend("A1", 9, severity=89))
        self.assertEqual(only()["fix_by"], 4 + 30)
        ok(amend("A1", 9, severity=39))
        self.assertEqual(only()["fix_by"], 4 + 180)
        ok(amend("A1", 9, severity=69))
        self.assertEqual(only()["fix_by"], 4 + 90)

    def test_R6_known_uses_the_amendments_known_at_the_time(self):
        ok(amend("A1", 10, severity=95))
        tick(12)
        self.assertEqual(only(9, 12)["fix_by"], 34)
        self.assertEqual(only(10, 12)["fix_by"], 11)
        # known=10 sees the amendment (day 10 <= known) ; known=9 cannot exist for as_of=10, use as_of=9
        self.assertEqual(only(9, 9)["fix_by"], 34)
        self.assertEqual(only(10, 10)["fix_by"], 11)
        # a later amendment is not in an earlier known view
        ok(amend("A1", 13, severity=10))
        self.assertEqual(only(13, 13)["fix_by"], 4 + 180)
        self.assertEqual(only(12, 12)["fix_by"], 11)
        self.assertEqual(only(12, 13)["fix_by"], 11, "amendment day 13 is after as_of 12")
        self.assertEqual(only(12)["fix_by"], 11)
        self.assertEqual(only()["fix_by"], 184)

    def test_R6_amendment_with_ranges_only_keeps_severity_and_vice_versa(self):
        ok(amend("A1", 6, ranges=[R("1.0.0", "1.3.0")]))
        self.assertEqual(only()["fix_by"], 34)
        ok(amend("A1", 7, severity=95))
        e = only()
        self.assertEqual(e["fix_by"], 11)
        self.assertEqual(get_adv("A1").body["advisory"]["ranges"], [R("1.0.0", "1.3.0")])
        self.assertEqual(get_adv("A1").body["advisory"]["amended_day"], 7)

    def test_R6_weight_uses_criticality_of_the_day_read(self):
        ok(change("d1", 8, criticality=5))
        self.assertEqual(summary("?as_of=7").body["risk"], 3 * 85)
        self.assertEqual(summary("?as_of=8").body["risk"], 5 * 85)
        self.assertEqual(summary().body["risk"], 5 * 85)


class TestAdvisoryMomentsAndWithdrawal(unittest.TestCase):
    def setUp(self):
        base()

    def test_R5_narrow_then_widen_is_a_new_exposure(self):
        ok(advisory("A1", "libz", [R("1.0.0", "1.2.0")], 85, 3), 201)
        ok(scan("d1", 4, [("libz", "1.1.0")]))
        self.assertEqual(only()["opened_day"], 4)
        ok(amend("A1", 12, ranges=[R("1.0.0", "1.1.0")]))          # 1.1.0 now outside
        self.assertIsNone(only())
        self.assertEqual(summary().body["open_exposures"], 0)
        ok(amend("A1", 15, ranges=[R("1.0.0", "1.3.0")]))
        e = only()
        self.assertEqual((e["opened_day"], e["fix_by"]), (15, 45))
        self.assertEqual(only(11)["opened_day"], 4)
        self.assertIsNone(only(12))
        self.assertIsNone(only(14))
        self.assertEqual(only(15)["opened_day"], 15)
        self.assertEqual(only(11)["fix_by"], 34)

    def test_R5_amendment_that_widens_opens_on_the_amendment_day(self):
        ok(advisory("A1", "libz", [R("1.0.0", "1.1.0")], 85, 3), 201)
        ok(scan("d1", 4, [("libz", "1.2.0")]))
        self.assertIsNone(only())
        ok(amend("A1", 9, ranges=[R("1.0.0", None)]))
        self.assertEqual(only()["opened_day"], 9)
        self.assertIsNone(only(8))

    def test_R2_withdrawal_closes_and_scans_do_not_reopen(self):
        ok(advisory("A1", "libz", [R("1.0.0", "1.2.0")], 85, 3), 201)
        ok(scan("d1", 4, [("libz", "1.0.0")]))
        ok(withdraw("A1", 14))
        self.assertIsNone(only())
        self.assertIsNotNone(only(13))
        self.assertIsNone(only(14))
        ok(scan("d1", 15, [("libz", "1.1.0")]))
        self.assertIsNone(only())
        self.assertEqual(summary("?as_of=13").body["open_exposures"], 1)
        self.assertEqual(summary("?as_of=14").body["open_exposures"], 0)

    def test_R5_a_late_scan_before_publication_opens_at_publication(self):
        ok(release("tick", "9.9.9", 5))
        ok(advisory("A1", "libz", [R("1.0.0", "1.2.0")], 85, 5), 201)
        ok(scan("d1", 2, [("libz", "1.0.0")]))                       # late: highest is 5
        e = only()
        self.assertEqual(e["opened_day"], 5, "covers nothing before publication: opens at the publication moment")
        self.assertIsNone(only(4))
        self.assertEqual(only(5)["opened_day"], 5)

    def test_R5_the_advisory_is_not_covering_before_its_publication_even_for_amendments_dated_later(self):
        ok(advisory("A1", "libz", [R("1.0.0", "1.1.0")], 85, 6), 201)
        ok(scan("d1", 6, [("libz", "1.2.0")]))
        ok(amend("A1", 8, ranges=[R("1.0.0", None)]))
        self.assertEqual(only()["opened_day"], 8)
        self.assertEqual(only(7), None)

    def test_R3_amendment_and_withdrawal_visible_on_advisory_record_after_restart_of_reads(self):
        ok(advisory("A1", "libz", [R("1.0.0", "1.2.0")], 85, 3), 201)
        ok(amend("A1", 5, severity=1))
        ok(amend("A1", 7, severity=2))
        a = get_adv("A1").body["advisory"]
        self.assertEqual((a["severity"], a["amended_day"], a["withdrawn_day"]), (2, 7, None))
        ok(withdraw("A1", 9))
        a = get_adv("A1").body["advisory"]
        self.assertEqual((a["severity"], a["amended_day"], a["withdrawn_day"]), (2, 7, 9))


class TestMomentOrderInsideADay(unittest.TestCase):
    def setUp(self):
        base()
        ok(advisory("A1", "libz", [R("1.0.0", "1.2.0")], 85, 3), 201)

    def test_R5_close_then_reopen_on_one_day_is_a_new_exposure(self):
        ok(scan("d1", 5, [("libz", "1.0.0")]))
        self.assertEqual(only()["opened_day"], 5)
        ok(scan("d1", 8, [("libz", "1.2.0")]))
        self.assertIsNone(only())
        ok(scan("d1", 8, [("libz", "1.0.0")]))
        e = only()
        self.assertEqual((e["opened_day"], e["fix_by"]), (8, 38))
        self.assertEqual(only(7)["opened_day"], 5)
        self.assertEqual(only(8)["opened_day"], 8)

    def test_R5_open_then_close_on_one_day_leaves_nothing(self):
        ok(scan("d1", 5, [("libz", "1.2.0")]))
        ok(scan("d1", 8, [("libz", "1.0.0")]))
        ok(scan("d1", 8, [("libz", "1.2.0")]))
        self.assertIsNone(only())
        self.assertIsNone(only(8))
        ok(scan("d1", 8, [("libz", "1.0.0")]))
        self.assertEqual(only()["opened_day"], 8)

    def test_R7_same_day_scans_the_later_accepted_wins(self):
        ok(scan("d1", 5, [("libz", "1.0.0")]))
        tick(20)
        ok(scan("d1", 12, [("libz", "1.2.0")]))     # late scans, accepted in this order
        ok(scan("d1", 12, [("libz", "1.1.0")]))
        d = deployment("d1").body["deployment"]
        self.assertEqual(d["packages"], [{"ecosystem": "plain", "package": "libz", "version": "1.1.0"}])
        self.assertEqual(d["last_scan_day"], 12)
        e = only()
        self.assertEqual((e["version"], e["opened_day"]), ("1.1.0", 12),
                         "day 12: the first scan closes the exposure, the later-accepted one opens a new one")
        # a day-12 scan accepted after the day-12 pair, but at day 12 again, wins
        ok(scan("d1", 12, [("libz", "1.2.0")]))
        self.assertIsNone(only())
        self.assertEqual(only(11)["opened_day"], 5)
        self.assertIsNone(only(12))

    def test_R7_late_scan_with_the_day_of_an_earlier_accepted_scan_wins_on_acceptance_order(self):
        ok(scan("d1", 12, [("libz", "1.2.0")]))
        tick(20)
        self.assertIsNone(only())
        ok(scan("d1", 12, [("libz", "1.0.0")]))      # late (20-14=6 <= 12), accepted after the other day-12 scan
        e = only()
        self.assertEqual((e["opened_day"], e["version"]), (12, "1.0.0"))
        d = deployment("d1").body["deployment"]
        self.assertEqual(d["last_scan_day"], 12)
        self.assertEqual(d["packages"][0]["version"], "1.0.0")


class TestLateScans(unittest.TestCase):
    def setUp(self):
        base()
        ok(advisory("A1", "libz", [R("1.0.0", "1.2.0")], 85, 3), 201)
        ok(scan("d1", 5, [("libz", "1.0.0")]))
        ok(scan("d1", 10, [("libz", "1.2.0")]))
        ok(scan("d1", 15, [("libz", "1.0.0")]))
        tick(20)

    def test_R5_before_the_late_scan(self):
        self.assertEqual(only()["opened_day"], 15)
        self.assertEqual(only(9)["opened_day"], 5)
        self.assertIsNone(only(10))
        self.assertIsNone(only(14))
        self.assertEqual(only(15)["opened_day"], 15)

    def test_R5_a_late_scan_changes_what_earlier_days_show_and_moves_opened_day(self):
        ok(scan("d1", 12, [("libz", "1.0.0")]))               # late: highest 20, 12 >= 6
        self.assertEqual(only()["opened_day"], 12)
        self.assertEqual(only()["fix_by"], 42)
        self.assertEqual(only(9)["opened_day"], 5)
        self.assertIsNone(only(10))
        self.assertIsNone(only(11))
        self.assertEqual(only(12)["opened_day"], 12)
        self.assertEqual(only(14)["opened_day"], 12)
        self.assertEqual(only(16)["opened_day"], 12)
        d = deployment("d1").body["deployment"]
        self.assertEqual(d["last_scan_day"], 15)
        self.assertEqual(d["packages"][0]["version"], "1.0.0")

    def test_R7_a_late_scan_changes_what_runs_only_until_the_later_scan(self):
        ok(scan("d1", 12, [("libz", "1.1.0")]))
        d = deployment("d1").body["deployment"]
        self.assertEqual(d["packages"][0]["version"], "1.0.0", "the day-15 scan is later")
        self.assertEqual(d["last_scan_day"], 15)
        self.assertEqual(only()["version"], "1.0.0")
        self.assertEqual(only(12)["version"], "1.1.0")
        self.assertEqual(only(14)["version"], "1.1.0")
        self.assertEqual(only(15)["version"], "1.0.0")
        d12 = deployment("d1", qs="?as_of=12").body["deployment"]
        self.assertEqual((d12["packages"][0]["version"], d12["last_scan_day"]), ("1.1.0", 12))
        d9 = deployment("d1", qs="?as_of=9").body["deployment"]
        self.assertEqual((d9["packages"][0]["version"], d9["last_scan_day"]), ("1.0.0", 5))
        d10 = deployment("d1", qs="?as_of=10").body["deployment"]
        self.assertEqual((d10["packages"][0]["version"], d10["last_scan_day"]), ("1.2.0", 10))

    def test_R7_late_scan_older_than_the_latest_does_not_change_current_packages(self):
        before = deployment("d1").body
        ok(scan("d1", 7, [("libz", "1.3.0")]))
        self.assertEqual(deployment("d1").body["deployment"]["packages"], before["deployment"]["packages"])
        self.assertEqual(deployment("d1").body["deployment"]["last_scan_day"], 15)

    def test_R7_late_scan_for_a_deployment_with_a_gap_fills_the_past(self):
        ok(scan("d2", 18, [("libz", "1.0.0")]))
        e = ex(dep="d2")[("d2", "A1")]
        self.assertEqual(e["opened_day"], 18)
        ok(scan("d2", 8, [("libz", "1.1.0")]))                  # the first scan of d2 is late
        e = ex(dep="d2")[("d2", "A1")]
        self.assertEqual(e["opened_day"], 8)
        self.assertEqual(e["version"], "1.0.0")
        self.assertEqual(ex(9, dep="d2")[("d2", "A1")]["version"], "1.1.0")
        self.assertEqual(ex(7, dep="d2"), {})

    def test_R7_late_scan_does_not_affect_other_deployments_or_the_summary_day(self):
        ok(scan("d2", 8, [("libz", "1.1.0")]))
        self.assertEqual(summary().body["day"], 20)
        self.assertEqual(only(dep="d1")["opened_day"], 15)

    def test_R7_a_late_scan_may_close_an_exposure_retroactively(self):
        ok(scan("d1", 7, [("libz", "1.2.0")]))                  # closes the 5..9 exposure at day 7
        self.assertEqual(only(6)["opened_day"], 5)
        self.assertIsNone(only(7))
        self.assertIsNone(only(9))
        self.assertEqual(only()["opened_day"], 15)


class TestKnown(unittest.TestCase):
    """K1-K4 and the 'known' semantics with a hand-built history."""

    def setUp(self):
        base()
        ok(advisory("A1", "libz", [R("1.0.0", "1.2.0")], 85, 3), 201)
        ok(scan("d1", 5, [("libz", "1.0.0")]))
        ok(scan("d1", 10, [("libz", "1.2.0")]))
        ok(scan("d1", 15, [("libz", "1.0.0")]))
        tick(20)

    def test_K4_known_ignores_requests_accepted_after_the_first_later_day_request(self):
        tick(22)                                              # first request with day > 20 ... for known=20
        ok(scan("d1", 12, [("libz", "1.0.0")]))               # late scan accepted after day-22 request
        self.assertEqual(only(14)["opened_day"], 12, "plain as_of read includes everything accepted")
        self.assertIsNone(only(11))
        self.assertIsNone(only(14, 20), "known=20: the late scan was accepted after a day-22 request")
        self.assertIsNone(only(14, 21))
        self.assertEqual(only(14, 22)["opened_day"], 12)
        self.assertEqual(only(16, 20)["opened_day"], 15)
        self.assertEqual(only(16, 21)["opened_day"], 15)
        self.assertEqual(only(16, 22)["opened_day"], 12)
        self.assertEqual(only(16)["opened_day"], 12)
        self.assertEqual(only(10, 20), None)

    def test_K4_known_before_and_after_a_late_scan_with_nothing_after(self):
        # no request with day > 20 yet: known=20 includes the late scan accepted now
        ok(scan("d1", 12, [("libz", "1.0.0")]))
        self.assertEqual(only(14, 20)["opened_day"], 12)
        self.assertEqual(only(14)["opened_day"], 12)

    def test_K1_live_answer_captured_before_the_first_later_day_request(self):
        live_e = view_exposures()
        live_s = summary().body
        tick(21)
        self.assertEqual(view_exposures(20, 20), live_e)
        self.assertEqual(summary("?as_of=20&known=20").body, live_s)
        self.assertEqual(view_exposures(20), live_e)

    def test_K2_known_views_are_frozen_once_the_day_has_passed(self):
        tick(21)
        snap = {(a, k): (view_exposures(a, k), summary(f"?as_of={a}&known={k}").body)
                for k in (10, 15, 20) for a in (3, 5, 9, 10, 12, 14) if a <= k}
        # a lot of later requests, including everything that could reach back
        ok(scan("d1", 8, [("libz", "1.1.0")]))                 # late (21-14=7 <= 8)
        ok(scan("d2", 9, [("libz", "1.0.0")]))
        ok(amend("A1", 22, ranges=[R("1.0.0", "1.1.0")], severity=95))
        ok(flag("A1", 23, since=4))
        ok(accept("d1", "A1", 99, 24), 201)
        ok(change("d1", 25, criticality=1))
        ok(withdraw("A1", 26))
        for (a, k), (e, s) in snap.items():
            self.assertEqual(view_exposures(a, k), e, (a, k))
            self.assertEqual(summary(f"?as_of={a}&known={k}").body, s, (a, k))

    def test_K3_known_equal_to_highest_is_no_known(self):
        ok(scan("d1", 12, [("libz", "1.1.0")]))
        ok(flag("A1", 21, since=7))
        for a in range(0, 22):
            self.assertEqual(view_exposures(a, 21), view_exposures(a), a)
            self.assertEqual(summary(f"?as_of={a}&known=21").body, summary(f"?as_of={a}").body, a)
        self.assertEqual(view_exposures(21), view_exposures())
        self.assertEqual(summary("?as_of=21").body, summary().body)

    def test_known_of_a_late_flag_since_is_not_known_before_the_flag_was_made(self):
        ok(flag("A1", 30, since=24))
        a = get_adv("A1").body["advisory"]
        self.assertEqual(a["exploited_day"], 24)
        self.assertFalse(only(23)["exploited"])
        self.assertTrue(only(24)["exploited"], "exploited_day 24 <= as_of 24, as the record stands now")
        self.assertTrue(only(25)["exploited"])
        self.assertFalse(only(24, 29)["exploited"], "the flag (day 30) was accepted after the cutoff of known=29")
        self.assertTrue(only(24, 30)["exploited"])
        self.assertEqual(summary("?as_of=24&known=29").body["exploited_open"], 0)
        self.assertEqual(summary("?as_of=24&known=30").body["exploited_open"], 1)


class TestExploitedSinceWeights(unittest.TestCase):
    def setUp(self):
        base()
        ok(advisory("A1", "libz", [R("1.0.0", "1.2.0")], 85, 3), 201)
        ok(scan("d1", 4, [("libz", "1.0.0")]))
        tick(30)

    def test_R4_since_moves_the_weight_multiplier_to_the_since_day(self):
        ok(flag("A1", 31, since=24))
        w = lambda d: summary(f"?as_of={d}").body["risk"]
        base_w = 3 * 85
        self.assertEqual(w(23), base_w)                       # fix_by 34, not overdue, not exploited
        self.assertEqual(w(24), base_w * 10)
        self.assertEqual(w(30), base_w * 10)
        self.assertEqual(w(31), base_w * 10)
        self.assertEqual(summary().body["exploited_open"], 1)
        self.assertEqual(summary("?as_of=23").body["exploited_open"], 0)
        self.assertEqual(only(24)["exploited"], True)
        self.assertEqual(only(23)["exploited"], False)

    def test_R4_without_since_exploited_day_is_the_flag_day(self):
        ok(flag("A1", 31))
        self.assertEqual(only(30)["exploited"], False)
        self.assertEqual(only(31)["exploited"], True)
        self.assertEqual(get_adv("A1").body["advisory"]["exploited_day"], 31)

    def test_R4_overdue_and_exploited_multiply(self):
        tick(40)
        ok(flag("A1", 41, since=33))
        self.assertEqual(summary("?as_of=32").body["risk"], 3 * 85)
        self.assertEqual(summary("?as_of=33").body["risk"], 3 * 85 * 10)
        self.assertEqual(summary("?as_of=34").body["risk"], 3 * 85 * 10)
        self.assertEqual(summary("?as_of=35").body["risk"], 3 * 85 * 10 * 5)   # 35 > fix_by 34


class TestAcceptedRisk(unittest.TestCase):
    def setUp(self):
        base()
        ok(advisory("A1", "libz", [R("1.0.0", "1.2.0")], 85, 3), 201)
        ok(advisory("A2", "libz", [R("1.0.0", "1.2.0")], 50, 3), 201)
        ok(scan("d1", 4, [("libz", "1.0.0")]))
        tick(12)

    def test_R10_accepted_record_overdue_weight_and_summary(self):
        ok(accept("d1", "A1", 40, 12), 201)
        e = ex()[("d1", "A1")]
        self.assertEqual((e["accepted_until"], e["overdue"]), (40, False))
        self.assertIsNone(ex()[("d1", "A2")]["accepted_until"])
        s = summary().body
        self.assertEqual((s["open_exposures"], s["overdue"], s["risk"]), (2, 0, 3 * 50))
        # every exposure record carries accepted_until
        for d in (None, 4, 11):
            for rec in ex(d).values():
                self.assertIn("accepted_until", rec)

    def test_R10_outside_the_interval_the_exposure_is_not_accepted(self):
        ok(accept("d1", "A1", 40, 12), 201)
        tick(45)
        self.assertIsNone(ex(11)[("d1", "A1")]["accepted_until"])                     # before `from`
        self.assertEqual(summary("?as_of=11").body["risk"], 3 * 85 + 3 * 50)
        self.assertEqual(ex(12)[("d1", "A1")]["accepted_until"], 40)                  # first day
        self.assertEqual(ex(40)[("d1", "A1")]["accepted_until"], 40)                  # last day
        e40 = ex(40)[("d1", "A1")]
        self.assertEqual((e40["overdue"], summary("?as_of=40").body["overdue"]), (False, 0))   # A2's fix_by is 94
        e41 = ex(41)[("d1", "A1")]
        self.assertIsNone(e41["accepted_until"])
        self.assertTrue(e41["overdue"])                                               # 41 > 34
        self.assertEqual(summary("?as_of=41").body["risk"], 3 * 85 * 5 + 3 * 50)
        self.assertIsNone(ex()[("d1", "A1")]["accepted_until"])
        self.assertTrue(ex()[("d1", "A1")]["overdue"])

    def test_R10_accepted_exposure_is_still_open_and_still_exploited(self):
        ok(flag("A1", 13, since=5))
        ok(accept("d1", "A1", 40, 13), 201)
        s = summary().body
        self.assertEqual((s["open_exposures"], s["exploited_open"], s["overdue"], s["risk"]), (2, 1, 0, 3 * 50))
        e = ex()[("d1", "A1")]
        self.assertTrue(e["exploited"])
        self.assertFalse(e["overdue"])

    def test_R10_highest_until_among_covering_acceptances(self):
        ok(accept("d1", "A1", 20, 12), 201)
        ok(accept("d1", "A1", 40, 15), 201)
        ok(accept("d1", "A1", 17, 16), 201)
        tick(45)
        self.assertEqual(ex(13)[("d1", "A1")]["accepted_until"], 20)
        self.assertEqual(ex(14)[("d1", "A1")]["accepted_until"], 20)
        self.assertEqual(ex(15)[("d1", "A1")]["accepted_until"], 40)
        self.assertEqual(ex(17)[("d1", "A1")]["accepted_until"], 40)
        self.assertEqual(ex(21)[("d1", "A1")]["accepted_until"], 40)
        self.assertEqual(ex(40)[("d1", "A1")]["accepted_until"], 40)
        self.assertIsNone(ex(41)[("d1", "A1")]["accepted_until"])

    def test_R10_acceptance_applies_to_a_later_exposure_of_the_same_pair(self):
        ok(accept("d1", "A1", 40, 12), 201)
        ok(scan("d1", 14, [("libz", "1.2.0")]))               # closes
        self.assertNotIn(("d1", "A1"), ex())
        ok(scan("d1", 16, [("libz", "1.0.0")]))               # new exposure of the same pair
        e = ex()[("d1", "A1")]
        self.assertEqual((e["opened_day"], e["accepted_until"], e["overdue"]), (16, 40, False))

    def test_R10_acceptance_does_not_move_fix_by_or_opened_day(self):
        before = ex()[("d1", "A1")]
        ok(accept("d1", "A1", 40, 12), 201)
        e = ex()[("d1", "A1")]
        self.assertEqual((e["opened_day"], e["fix_by"]), (before["opened_day"], before["fix_by"]))

    def test_R10_acceptance_is_per_deployment_and_advisory(self):
        ok(scan("d2", 12, [("libz", "1.0.0")]))
        ok(accept("d1", "A1", 40, 12), 201)
        d = ex()
        self.assertEqual(d[("d1", "A1")]["accepted_until"], 40)
        self.assertIsNone(d[("d2", "A1")]["accepted_until"])
        self.assertIsNone(d[("d1", "A2")]["accepted_until"])

    def test_R10_known_reads_use_the_acceptances_as_known(self):
        tick(13)
        ok(accept("d1", "A1", 40, 14), 201)
        tick(20)
        self.assertIsNone(ex(14, 13)[("d1", "A1")]["accepted_until"])        # acceptance (day 14) is after known=13
        self.assertEqual(ex(14, 14)[("d1", "A1")]["accepted_until"], 40)
        self.assertEqual(ex(14)[("d1", "A1")]["accepted_until"], 40)
        self.assertIsNone(ex(13)[("d1", "A1")]["accepted_until"])            # from=14 > 13
        self.assertEqual(summary("?as_of=14&known=13").body["risk"], 3 * 85 + 3 * 50)
        self.assertEqual(summary("?as_of=14&known=14").body["risk"], 3 * 50)

    def test_R10_acceptance_dated_after_the_read_day_does_not_matter_for_that_day(self):
        ok(accept("d1", "A1", 40, 20), 201)
        self.assertIsNone(ex(19)[("d1", "A1")]["accepted_until"])
        self.assertEqual(ex(20)[("d1", "A1")]["accepted_until"], 40)

    def test_R10_withdrawal_removes_the_exposure_and_its_acceptance_does_not_matter(self):
        ok(accept("d1", "A1", 40, 12), 201)
        ok(withdraw("A1", 13))
        self.assertNotIn(("d1", "A1"), ex())
        self.assertIn(("d1", "A1"), ex(12))


if __name__ == "__main__":
    unittest.main()
