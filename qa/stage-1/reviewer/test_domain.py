"""Spec-first checks: scans, exposures, summary/risk, changes, plans (rules 1-5)."""
import itertools
import unittest

from lib import *

ANY = [{"introduced": None, "fixed": None}]


class Base(unittest.TestCase):
    def setUp(self):
        reset()


def exp_key(e):
    return (e["deployment_id"], e["advisory_id"])


class TestScans(Base):
    def test_S8_scan_replaces_and_orders_packages(self):
        for p in ("pb", "pa", "pc"):
            release(p, "1.0.0", 0)
            release(p, "1.1.0", 0)
        r = scan("d1", 2, [("pc", "1.1.0"), ("pa", "1.0.0"), ("pb", "1.1.0")])
        self.assertEqual(r.status, 200)
        d = r.body["deployment"]
        self.assertEqual(d["packages"], [{"package": "pa", "version": "1.0.0"}, {"package": "pb", "version": "1.1.0"},
                                         {"package": "pc", "version": "1.1.0"}])
        self.assertEqual(d["last_scan_day"], 2)
        self.assertEqual(deployment("d1").body["deployment"], d)
        self.assertEqual(deployment("d1", T1).body["deployment"], d)
        r = scan("d1", 3, [("pb", "1.0.0")])
        self.assertEqual(r.body["deployment"]["packages"], [{"package": "pb", "version": "1.0.0"}])
        r = scan("d1", 4, [])
        self.assertEqual((r.status, r.body["deployment"]["packages"], r.body["deployment"]["last_scan_day"]), (200, [], 4))

    def test_S8_scan_validation(self):
        release("libz", "1.0.0", 0)
        release("libz", "1.1.0", 0)
        r = scan("d1", 1, [("libz", "1.0.0"), ("libz", "1.1.0")])
        self.assertEqual((r.status, r.code), (422, "validation_failed"))
        r = scan("d1", 1, [("libz", "1.0.0"), ("libz", "1.0.0")])
        self.assertEqual((r.status, r.code), (422, "validation_failed"))
        for body in ({"day": 1}, {"packages": []}, {"day": 1, "packages": "x"},
                     {"day": 1, "packages": [{"package": "libz"}]},
                     {"day": 1, "packages": [{"version": "1.0.0"}]},
                     {"day": 1, "packages": [{"package": "BAD", "version": "1.0.0"}]},
                     {"day": 1, "packages": [None]}):
            r = post("/deployments/d1/scans", body, SCAN)
            self.assertEqual((r.status, r.code), (422, "validation_failed"), body)
        self.assertEqual(deployment("d1").body["deployment"]["last_scan_day"], None)

    def test_S8_unknown_release_is_atomic(self):
        release("libz", "1.0.0", 0)
        scan("d1", 1, [("libz", "1.0.0")])
        r = scan("d1", 2, [("libz", "1.0.0"), ("libq", "1.0.0")])
        self.assertEqual((r.status, r.code), (409, "unknown_release"))
        r = scan("d1", 2, [("libz", "1.0.1")])  # package exists, version does not
        self.assertEqual((r.status, r.code), (409, "unknown_release"))
        d = deployment("d1").body["deployment"]
        self.assertEqual((d["packages"], d["last_scan_day"]), ([{"package": "libz", "version": "1.0.0"}], 1))

    def test_S8_scan_unknown_deployment_and_roles(self):
        r = scan("zzz", 1, [])
        self.assertEqual((r.status, r.code), (404, "not_found"))
        r = scan("d1", 1, [], token=OPS)
        self.assertEqual(r.status, 403)

    def test_S8_changes(self):
        r = change("d1", 3, criticality=5)
        self.assertEqual(r.status, 200)
        self.assertEqual(r.body["deployment"]["criticality"], 5)
        self.assertEqual(r.body["deployment"]["windows"], [0, 3])
        r = change("d1", 4, windows=[1, 4])
        self.assertEqual(r.body["deployment"]["windows"], [1, 4])
        self.assertEqual(r.body["deployment"]["criticality"], 5)
        r = change("d1", 5, criticality=2, windows=[6])
        self.assertEqual((r.body["deployment"]["criticality"], r.body["deployment"]["windows"]), (2, [6]))
        self.assertEqual(deployment("d1", T1).body["deployment"]["windows"], [6])
        for body in ({"day": 6}, {"day": 6, "criticality": 0}, {"day": 6, "criticality": 6},
                     {"day": 6, "criticality": "3"}, {"day": 6, "criticality": 2.5},
                     {"day": 6, "windows": []}, {"day": 6, "windows": [1, 1]}, {"day": 6, "windows": [7]},
                     {"day": 6, "windows": "x"}, {"day": 6, "criticality": 2, "x": 1}, {"criticality": 2}):
            r = post("/deployments/d1/changes", body, OPS)
            self.assertEqual((r.status, r.code), (422, "validation_failed"), body)
        r = change("zzz", 6, criticality=2)
        self.assertEqual((r.status, r.code), (404, "not_found"))
        d = deployment("d1").body["deployment"]
        self.assertEqual((d["criticality"], d["windows"]), (2, [6]))

    def test_S8_windows_stored_as_given_or_sorted(self):
        r = change("d1", 1, windows=[4, 1, 2])
        self.assertEqual(sorted(r.body["deployment"]["windows"]), [1, 2, 4])


class TestExposures(Base):
    def test_S9_open_via_advisory_publication_and_scan(self):
        for v in ("1.0.0", "1.1.0", "1.2.0"):
            release("libz", v, 0)
        scan("d1", 4, [("libz", "1.0.0")])
        r = advisory("A1", "libz", [{"introduced": "1.0.0", "fixed": "1.2.0"}], 75, 5)
        self.assertEqual(r.status, 201)
        ex = exposures().body
        self.assertEqual(ex, {"exposures": [{"deployment_id": "d1", "advisory_id": "A1", "package": "libz",
                                             "version": "1.0.0", "opened_day": 5, "fix_by": 35, "exploited": False,
                                             "overdue": False}], "has_more": False})
        # closes on the scan day
        scan("d1", 6, [("libz", "1.2.0")])
        self.assertEqual(exposures().body["exposures"], [])
        # re-opens through a scan: new exposure, new opened_day
        scan("d1", 8, [("libz", "1.1.0")])
        e = exposures().body["exposures"]
        self.assertEqual((len(e), e[0]["opened_day"], e[0]["fix_by"], e[0]["version"]), (1, 8, 38, "1.1.0"))
        # removed package closes it
        scan("d1", 9, [])
        self.assertEqual(exposures().body["exposures"], [])

    def test_S9_continuous_exposure_keeps_opened_day_and_tracks_version(self):
        for v in ("1.0.0", "1.1.0", "1.2.0"):
            release("libz", v, 0)
        scan("d1", 1, [("libz", "1.0.0")])
        advisory("A1", "libz", [{"introduced": None, "fixed": "1.2.0"}], 95, 2)  # fix_by 9
        scan("d1", 5, [("libz", "1.1.0")])  # still in range
        e = exposures().body["exposures"]
        self.assertEqual([(x["opened_day"], x["fix_by"], x["version"]) for x in e], [(2, 9, "1.1.0")])
        scan("d1", 6, [("libz", "1.1.0")])  # rescan, unchanged
        e = exposures().body["exposures"]
        self.assertEqual([(x["opened_day"], x["fix_by"]) for x in e], [(2, 9)])

    def test_S9_scan_opens_at_scan_day_for_existing_advisory(self):
        release("libz", "1.0.0", 0)
        advisory("A1", "libz", ANY, 10, 1)  # nothing runs it yet
        self.assertEqual(exposures().body["exposures"], [])
        scan("d2", 9, [("libz", "1.0.0")])
        e = exposures().body["exposures"]
        self.assertEqual([(x["deployment_id"], x["opened_day"], x["fix_by"]) for x in e], [("d2", 9, 189)])

    def test_S1_advisory_for_package_without_release_then_later_release_and_scan(self):
        r = advisory("A1", "libz", ANY, 100, 0)
        self.assertEqual(r.status, 201)
        release("libz", "1.0.0", 1)
        self.assertEqual(exposures().body["exposures"], [])  # nothing runs it: no exposure
        scan("d1", 2, [("libz", "1.0.0")])
        self.assertEqual([x["opened_day"] for x in exposures().body["exposures"]], [2])

    def test_S9_fix_by_tiers(self):
        release("libz", "1.0.0", 0)
        scan("d1", 1, [("libz", "1.0.0")])
        tiers = {100: 7, 90: 7, 89: 30, 70: 30, 69: 90, 40: 90, 39: 180, 0: 180}
        for sev in tiers:
            advisory(f"S{sev:03d}", "libz", ANY, sev, 10)
        got = {int(e["advisory_id"][1:]): e["fix_by"] - e["opened_day"] for e in exposures().body["exposures"]}
        self.assertEqual(got, tiers)
        self.assertTrue(all(e["opened_day"] == 10 for e in exposures().body["exposures"]))

    def test_S9_overdue_and_exploited_flags(self):
        release("libz", "1.0.0", 0)
        scan("d1", 1, [("libz", "1.0.0")])
        advisory("A1", "libz", ANY, 95, 10)  # fix_by 17
        e = exposures().body["exposures"][0]
        self.assertEqual((e["fix_by"], e["overdue"], e["exploited"]), (17, False, False))
        release("libz", "1.0.1", 17)
        self.assertFalse(exposures().body["exposures"][0]["overdue"])  # 17 > 17 is false
        release("libz", "1.0.2", 18)
        self.assertTrue(exposures().body["exposures"][0]["overdue"])
        exploited("A1", 18)
        e = exposures().body["exposures"][0]
        self.assertEqual((e["exploited"], e["overdue"], e["fix_by"]), (True, True, 17))
        # team sees the same
        self.assertEqual(exposures(T1).body["exposures"][0], e)

    def test_S9_ordering_pagination_and_visibility(self):
        release("libz", "1.0.0", 0)
        for d in ("d1", "d2", "d3"):
            scan(d, 1, [("libz", "1.0.0")])
        for aid in ("A2", "A10", "A1", "B1"):
            advisory(aid, "libz", ANY, 50, 2)
        want = [(d, a) for d in ("d1", "d2", "d3") for a in ("A1", "A10", "A2", "B1")]  # string order
        got = [exp_key(e) for e in exposures().body["exposures"]]
        self.assertEqual(got, want)
        self.assertEqual([exp_key(e) for e in exposures(T1).body["exposures"]], [w for w in want if w[0] != "d3"])
        self.assertEqual([exp_key(e) for e in exposures(T2).body["exposures"]], [w for w in want if w[0] == "d3"])
        r = exposures(OPS, "?deployment_id=d2").body
        self.assertEqual([exp_key(e) for e in r["exposures"]], [w for w in want if w[0] == "d2"])
        r = exposures(T1, "?deployment_id=d1").body
        self.assertEqual(len(r["exposures"]), 4)
        # pagination walk
        seen, after = [], None
        for _ in range(20):
            qs = "?limit=5" + (f"&after={after}" if after else "")
            b = exposures(OPS, qs).body
            seen += [exp_key(e) for e in b["exposures"]]
            if not b["has_more"]:
                break
            after = "/".join(exp_key(b["exposures"][-1]))
        self.assertEqual(seen, want)
        b = exposures(OPS, "?limit=12").body
        self.assertEqual((len(b["exposures"]), b["has_more"]), (12, False))
        b = exposures(OPS, "?limit=11").body
        self.assertEqual((len(b["exposures"]), b["has_more"]), (11, True))
        b = exposures(OPS, "?limit=1&after=d1/A10").body
        self.assertEqual([exp_key(e) for e in b["exposures"]], [("d1", "A2")])
        # `after` need not exist
        b = exposures(OPS, "?after=d1/A15&limit=1").body
        self.assertEqual([exp_key(e) for e in b["exposures"]], [("d1", "A2")])
        b = exposures(OPS, "?after=d3/B1").body
        self.assertEqual(b, {"exposures": [], "has_more": False})
        b = exposures(OPS, "?deployment_id=d1&after=d1/A2&limit=500").body
        self.assertEqual([exp_key(e) for e in b["exposures"]], [("d1", "B1")])

    def test_S9_query_validation(self):
        for qs in ("?limit=0", "?limit=501", "?limit=-1", "?limit=abc", "?limit=", "?limit=1.5", "?after=d1",
                   "?after=d1/", "?after=/A1", "?after=d1/A1/x", "?after=d%201/A1", "?after=", "?after=d1//A1"):
            r = exposures(OPS, qs)
            self.assertEqual((r.status, r.code), (422, "validation_failed"), qs)
        self.assertEqual(exposures(OPS, "?limit=500").status, 200)
        self.assertEqual(exposures(OPS, "?limit=1").status, 200)
        # default limit is 100
        release("libz", "1.0.0", 0)
        for i in range(3):
            pass

    def test_S9_default_limit_100(self):
        release("libz", "1.0.0", 0)
        for d in ("d1", "d2", "d3"):
            scan(d, 1, [("libz", "1.0.0")])
        for i in range(40):
            advisory(f"A{i:03d}", "libz", ANY, 50, 2)
        b = exposures().body
        self.assertEqual((len(b["exposures"]), b["has_more"]), (100, True))
        b = exposures(OPS, "?limit=500").body
        self.assertEqual((len(b["exposures"]), b["has_more"]), (120, False))

    def test_S9_exposure_version_from_scan_not_release(self):
        release("libz", "1.0.0", 0)
        release("libz", "1.0.1", 0)
        advisory("A1", "libz", [{"introduced": "1.0.0", "fixed": None}], 50, 1)
        scan("d1", 2, [("libz", "1.0.1")])
        self.assertEqual(exposures().body["exposures"][0]["version"], "1.0.1")

    def test_S9_multiple_ranges(self):
        for v in ("1.0.0", "1.2.0", "1.3.0", "1.4.0", "1.5.0"):
            release("libz", v, 0)
        advisory("A1", "libz", [{"introduced": "1.0.0", "fixed": "1.2.0"}, {"introduced": "1.3.0", "fixed": "1.4.0"}], 50, 1)
        for v, want in (("1.0.0", True), ("1.2.0", False), ("1.3.0", True), ("1.4.0", False), ("1.5.0", False)):
            scan("d1", 2, [("libz", v)])
            self.assertEqual(bool(exposures().body["exposures"]), want, v)


class TestSummary(Base):
    def test_S11_fresh(self):
        self.assertEqual(summary().body, {"day": 0, "open_exposures": 0, "overdue": 0, "exploited_open": 0, "risk": 0})

    def test_S11_weights_and_day(self):
        release("libz", "1.0.0", 0)
        scan("d1", 1, [("libz", "1.0.0")])   # criticality 3
        scan("d3", 1, [("libz", "1.0.0")])   # criticality 5
        advisory("A1", "libz", ANY, 75, 10)  # fix_by 40
        s = summary().body
        self.assertEqual(s, {"day": 10, "open_exposures": 2, "overdue": 0, "exploited_open": 0, "risk": (3 + 5) * 75})
        exploited("A1", 12)
        s = summary().body
        self.assertEqual(s, {"day": 12, "open_exposures": 2, "overdue": 0, "exploited_open": 2, "risk": 8 * 75 * 10})
        release("libz", "1.0.1", 40)
        s = summary().body
        self.assertEqual((s["day"], s["overdue"], s["risk"]), (40, 0, 8 * 75 * 10))
        release("libz", "1.0.2", 41)
        s = summary().body
        self.assertEqual((s["day"], s["overdue"], s["exploited_open"], s["risk"]), (41, 2, 2, 8 * 75 * 10 * 5))

    def test_S11_exploited_day_equal_to_today_counts(self):
        release("libz", "1.0.0", 0)
        scan("d1", 1, [("libz", "1.0.0")])
        advisory("A1", "libz", ANY, 10, 3)
        self.assertEqual(summary().body["risk"], 3 * 10)
        exploited("A1", 3)
        self.assertEqual(summary().body["risk"], 3 * 10 * 10)

    def test_S11_change_uses_new_criticality_but_keeps_fix_by(self):
        release("libz", "1.0.0", 0)
        scan("d1", 1, [("libz", "1.0.0")])
        advisory("A1", "libz", ANY, 75, 10)  # fix_by 40, crit 3
        self.assertEqual(summary().body["risk"], 3 * 75)
        change("d1", 20, criticality=5)
        self.assertEqual(summary().body["risk"], 5 * 75)
        e = exposures().body["exposures"][0]
        self.assertEqual((e["opened_day"], e["fix_by"]), (10, 40))
        change("d1", 45, windows=[2])
        s = summary().body
        self.assertEqual((s["day"], s["overdue"], s["risk"]), (45, 1, 5 * 75 * 5))

    def test_S11_closing_removes_weight(self):
        for v in ("1.0.0", "1.1.0"):
            release("libz", v, 0)
        scan("d1", 1, [("libz", "1.0.0")])
        advisory("A1", "libz", [{"introduced": None, "fixed": "1.1.0"}], 60, 2)
        self.assertEqual(summary().body["open_exposures"], 1)
        scan("d1", 3, [("libz", "1.1.0")])
        self.assertEqual(summary().body, {"day": 3, "open_exposures": 0, "overdue": 0, "exploited_open": 0, "risk": 0})

    def test_S11_risk_exact_arithmetic_large(self):
        release("libz", "1.0.0", 0)
        scan("d3", 1, [("libz", "1.0.0")])
        for i in range(30):
            advisory(f"A{i:02d}", "libz", ANY, 100, 2)
            exploited(f"A{i:02d}", 2)
        self.assertEqual(summary().body["risk"], 30 * 5 * 100 * 10)
        release("libz", "1.0.1", 9)  # 2+7 = 9 -> not overdue; 10 -> overdue
        release("libz", "1.0.2", 10)
        self.assertEqual(summary().body["risk"], 30 * 5 * 100 * 10 * 5)

    def test_S11_summary_team_forbidden(self):
        self.assertEqual(call("GET", "/summary", token=T1).status, 403)


# ----------------------------------------------------------------------------------------
class TestPlans(Base):
    def seed(self):
        for v in ("1.0.0", "1.1.0", "1.2.0"):
            release("libz", v, 0)
        for v in ("2.0.0", "2.1.0"):
            release("libq", v, 0)
        scan("d1", 1, [("libz", "1.0.0"), ("libq", "2.0.0")])
        scan("d2", 1, [("libz", "1.0.0")])
        scan("d3", 1, [("libz", "1.0.0")])
        advisory("A1", "libz", [{"introduced": None, "fixed": "1.2.0"}], 80, 2)
        advisory("A2", "libq", [{"introduced": "2.0.0", "fixed": "2.1.0"}], 50, 2)

    def model_state(self):
        deps = {}
        for d in ("d1", "d2", "d3"):
            deps[d] = deployment(d).body["deployment"]
        ex = exposures(OPS, "?limit=500").body["exposures"]
        advs = {}
        for e in ex:
            advs[e["advisory_id"]] = call("GET", f"/advisories/{e['advisory_id']}", token=OPS).body["advisory"]
        return deps, ex, advs

    def check_plan_rules(self, day, slots, deps, ex, advs, releases, pl):
        ups = pl["upgrades"]
        self.assertLessEqual(len(ups), slots)
        seen = set()
        for u in ups:
            dep = deps[u["deployment_id"]]
            self.assertIn(day % 7, dep["windows"], u)                       # rule 3: window
            running = {p["package"]: p["version"] for p in dep["packages"]}
            self.assertIn(u["package"], running, u)                          # rule 3: runs package
            self.assertIn(u["version"], releases[u["package"]], u)           # rule 3: released
            self.assertGreater(vkey(u["version"]), vkey(running[u["package"]]), u)  # rule 3: newer
            k = (u["deployment_id"], u["package"])
            self.assertNotIn(k, seen, "two upgrades for one deployment+package")
            seen.add(k)
        if len(ups) < slots:  # rule 4
            for e in ex:
                dep = deps[e["deployment_id"]]
                if day % 7 not in dep["windows"] or (e["deployment_id"], e["package"]) in seen:
                    continue
                for v in releases[e["package"]]:
                    if vkey(v) > vkey(e["version"]) and not in_ranges(v, advs[e["advisory_id"]]["ranges"]):
                        self.fail(f"plan has {len(ups)}<{slots} upgrades yet {e['deployment_id']}/{e['package']}->{v} "
                                  f"would close {e['advisory_id']}")

    def test_S10_plan_basic_rules(self):
        self.seed()
        deps, ex, advs = self.model_state()
        releases = {"libz": ["1.0.0", "1.1.0", "1.2.0"], "libq": ["2.0.0", "2.1.0"]}
        r = plan(7, 10)  # 7 % 7 == 0: d1 and d3 only
        self.assertEqual(r.status, 201)
        pl = r.body["plan"]
        self.assertEqual((pl["day"], pl["slots"]), (7, 10))
        self.check_plan_rules(7, 10, deps, ex, advs, releases, pl)
        got = {(u["deployment_id"], u["package"]): u["version"] for u in pl["upgrades"]}
        # every closing upgrade must be made when slots are plentiful (rule 4); only the closing versions exist
        self.assertEqual(got[("d1", "libz")], "1.2.0")
        self.assertEqual(got[("d1", "libq")], "2.1.0")
        self.assertEqual(got[("d3", "libz")], "1.2.0")
        self.assertNotIn(("d2", "libz"), got)
        # a plan changes nothing a deployment runs, nor opens/closes exposures
        deps2, ex2, _ = self.model_state()
        self.assertEqual((deps2, ex2), (deps, ex))

    def test_S10_slots_cap_and_fill(self):
        self.seed()
        deps, ex, advs = self.model_state()
        releases = {"libz": ["1.0.0", "1.1.0", "1.2.0"], "libq": ["2.0.0", "2.1.0"]}
        r = plan(7, 2)
        pl = r.body["plan"]
        self.assertEqual(len(pl["upgrades"]), 2)  # 3 closing upgrades exist -> must fill both slots
        self.check_plan_rules(7, 2, deps, ex, advs, releases, pl)
        r = plan(14, 1)
        self.assertEqual(len(r.body["plan"]["upgrades"]), 1)
        r = plan(21, 0)
        self.assertEqual((r.status, r.body["plan"]["upgrades"]), (201, []))

    def test_S10_window_per_day_and_changes(self):
        self.seed()
        deps, ex, advs = self.model_state()
        releases = {"libz": ["1.0.0", "1.1.0", "1.2.0"], "libq": ["2.0.0", "2.1.0"]}
        r = plan(8, 10)  # 8 % 7 == 1: d2 and d3
        pl = r.body["plan"]
        self.check_plan_rules(8, 10, deps, ex, advs, releases, pl)
        self.assertEqual(sorted(u["deployment_id"] for u in pl["upgrades"]), ["d2", "d3"])
        change("d1", 8, windows=[2])
        r = plan(9, 10)  # 9 % 7 == 2: d1 (new window) and d3, but d3/d2 may already have been upgraded (not scanned)
        deps, ex, advs = self.model_state()
        self.check_plan_rules(9, 10, deps, ex, advs, releases, r.body["plan"])
        self.assertIn("d1", {u["deployment_id"] for u in r.body["plan"]["upgrades"]})

    def test_S10_no_useful_upgrade_possible(self):
        # fixed version never released: nothing can close the exposure; plan may be empty and must obey rules
        release("libz", "1.0.0", 0)
        release("libz", "1.1.0", 0)
        scan("d3", 1, [("libz", "1.0.0")])
        advisory("A1", "libz", [{"introduced": None, "fixed": "9.0.0"}], 50, 2)
        deps, ex, advs = self.model_state()
        r = plan(7, 5)
        self.assertEqual(r.status, 201)
        self.check_plan_rules(7, 5, deps, ex, advs, {"libz": ["1.0.0", "1.1.0"]}, r.body["plan"])

    def test_S10_multi_range_closer_must_be_outside_all_ranges(self):
        for v in ("1.0.0", "1.1.0", "1.2.0", "1.3.0", "1.4.0"):
            release("libz", v, 0)
        scan("d3", 1, [("libz", "1.0.0")])
        advisory("A1", "libz", [{"introduced": "1.0.0", "fixed": "1.2.0"}, {"introduced": "1.3.0", "fixed": "1.4.0"}], 50, 2)
        r = plan(7, 5)
        ups = r.body["plan"]["upgrades"]
        self.assertEqual(len(ups), 1)
        self.assertIn(ups[0]["version"], ("1.2.0", "1.4.0"))  # 1.1.0 and 1.3.0 stay inside a range

    def test_S10_one_upgrade_closes_two_exposures_on_same_package(self):
        for v in ("1.0.0", "1.1.0", "1.2.0"):
            release("libz", v, 0)
        scan("d3", 1, [("libz", "1.0.0")])
        advisory("A1", "libz", [{"introduced": None, "fixed": "1.1.0"}], 50, 2)
        advisory("A2", "libz", [{"introduced": None, "fixed": "1.2.0"}], 50, 2)
        r = plan(7, 5)
        ups = r.body["plan"]["upgrades"]
        # rules 3/4 permit 1.1.0 or 1.2.0 (the S14 policy picks the oldest closer of the first-ranked advisory: 1.1.0)
        self.assertEqual(len(ups), 1)
        self.assertEqual((ups[0]["deployment_id"], ups[0]["package"]), ("d3", "libz"))
        self.assertIn(ups[0]["version"], ("1.1.0", "1.2.0"))

    def test_S10_already_planned_stale_and_validation(self):
        self.seed()
        self.assertEqual(plan(7, 3).status, 201)
        r = plan(7, 3)
        self.assertEqual((r.status, r.code), (409, "already_planned"))
        r = plan(7, 99)
        self.assertEqual((r.status, r.code), (409, "already_planned"))
        r = plan(6, 3)
        self.assertEqual((r.status, r.code), (409, "stale_time"))
        for body in ({"day": 8}, {"slots": 3}, {"day": 8, "slots": -1}, {"day": 8, "slots": 1001},
                     {"day": 8, "slots": "3"}, {"day": 8, "slots": 2.5}, {"day": -1, "slots": 3}):
            r = post("/plans", body, OPS)
            self.assertEqual((r.status, r.code), (422, "validation_failed"), body)
        self.assertEqual(plan(8, 1000).status, 201)
        self.assertEqual(summary().body["day"], 8)

    def test_S10_plan_response_day_slots_echo_and_day_raises_highest(self):
        r = plan(33, 4)
        self.assertEqual(r.body, {"plan": {"day": 33, "slots": 4, "upgrades": []}})
        self.assertEqual(summary().body["day"], 33)

    def test_S10_carry_out_plan_via_scan_closes_exposures(self):
        self.seed()
        r = plan(7, 10)
        for u in r.body["plan"]["upgrades"]:
            pass
        scan("d1", 7, [("libz", "1.2.0"), ("libq", "2.1.0")])
        scan("d3", 7, [("libz", "1.2.0")])
        e = exposures().body["exposures"]
        self.assertEqual([exp_key(x) for x in e], [("d2", "A1")])
        # next plan on d2's day (8+7=14 -> 14%7==0 no; 15%7==1 yes)
        r = plan(15, 5)
        self.assertEqual(r.body["plan"]["upgrades"], [{"deployment_id": "d2", "package": "libz", "version": "1.2.0"}])

    def test_S10_ineligible_package_not_run(self):
        # an upgrade for a package the deployment does not run is never allowed
        self.seed()
        r = plan(7, 1000)
        for u in r.body["plan"]["upgrades"]:
            self.assertNotEqual((u["deployment_id"], u["package"]), ("d3", "libq"))

    def test_S10_randomized_rules_hold(self):
        import random
        rnd = random.Random(1234)
        for trial in range(6):
            reset()
            pkgs = ["pa", "pb", "pc", "pd"]
            releases = {p: sorted({f"{rnd.randint(0,3)}.{rnd.randint(0,9)}.{rnd.randint(0,9)}" for _ in range(6)}, key=vkey)
                        for p in pkgs}
            for p in pkgs:
                for v in releases[p]:
                    release(p, v, 0)
            for d in ("d1", "d2", "d3"):
                run = [(p, rnd.choice(releases[p])) for p in pkgs if rnd.random() < 0.8]
                scan(d, 1, run)
            for i in range(8):
                p = rnd.choice(pkgs)
                a, b = sorted([rnd.choice(releases[p]), rnd.choice(releases[p])], key=vkey)
                rg = [{"introduced": a if rnd.random() < 0.7 and a != b else None, "fixed": b if a != b else None}]
                if rg[0]["introduced"] and rg[0]["fixed"] and vkey(rg[0]["introduced"]) >= vkey(rg[0]["fixed"]):
                    rg = ANY
                advisory(f"R{i}", p, rg, rnd.randint(0, 100), 2)
            deps, ex, advs = self.model_state()
            slots = rnd.randint(0, 6)
            day = 7 * rnd.randint(1, 3) + rnd.randint(0, 6)
            r = plan(day, slots)
            self.assertEqual(r.status, 201, r)
            self.check_plan_rules(day, slots, deps, ex, advs, releases, r.body["plan"])


if __name__ == "__main__":
    unittest.main()
