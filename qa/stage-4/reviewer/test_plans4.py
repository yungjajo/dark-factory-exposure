"""R11, R13 + no-stale-memory: plan rules 3/4 and the starting policy with acceptances, amendments (new ranges and severity),
withdrawals, late scans, since flags, failed upgrades (stage-4.md "Accepted risk", "Upgrades that fail", "A starting policy").
Oracle: model3 (exhaustive rule 3/4 + policy) fed with the live view of Model4 on the plan's day.  Spec-first, black-box.
Env: PSEEDS (default 12) random histories, PSLOTS."""
import os
import unittest

from hist4 import *
from model3 import d6_plan, rule4_violation, policy, plan_slots


def plan_map(r):
    out = {}
    for u in r.body["plan"]["upgrades"]:
        k = (u["ecosystem"], u["package"])
        assert k not in out.setdefault(u["deployment_id"], {}), ("duplicate upgrade", u)
        out[u["deployment_id"]][k] = u["version"]
    return out


class Planner:
    """Service + Model4 in lockstep for plan tests; every plan is checked against the oracle."""

    def __init__(self, deps, tc):
        reset(base_reset(deployments=deps))
        self.m = Model4(deps)
        self.tc = tc
        self.aid = 0

    def rel(self, pkg, ver, requires=None, eco="plain", day=0):
        r = release(pkg, ver, day, eco=eco if eco != "plain" else None, requires=requires)
        assert r.status == 201, r
        self.m.release(eco, pkg, ver, day, requires or [])

    def adv(self, pkg, ranges, sev=50, day=1, eco="plain", aid=None):
        self.aid += 1
        aid = aid or f"A{self.aid}"
        r = advisory(aid, pkg, ranges, sev, day, eco=eco if eco != "plain" else None)
        assert r.status == 201, r
        self.m.advisory(aid, eco, pkg, ranges, sev, day)
        return aid

    def scan(self, dep, pkgs, day=2):
        pk = [t if len(t) == 3 else ("plain",) + tuple(t) for t in pkgs]
        r = scan(dep, day, pk)
        assert r.status == 200, r
        self.m.scan(dep, day, pk)

    def amend(self, aid, day, ranges=None, sev=None):
        kw = {}
        if ranges is not None:
            kw["ranges"] = ranges
        if sev is not None:
            kw["severity"] = sev
        r = amend(aid, day, **kw)
        assert r.status == 200, r
        self.m.amend(aid, day, ranges=ranges, sev=sev)

    def withdraw(self, aid, day):
        assert withdraw(aid, day).status == 200
        self.m.withdraw(aid, day)

    def accept(self, dep, aid, until, day):
        r = accept(dep, aid, until, day)
        assert r.status == 201, r
        self.m.accept(dep, aid, until, day)

    def flag(self, aid, day, since=None):
        assert flag(aid, day, since=since).status == 200
        self.m.flag(aid, day, since)

    def freeze(self, dep, a, b, day):
        assert freeze(dep, a, b, day).status == 201
        self.m.freeze(dep, a, b, day)

    def yank(self, pkg, ver, day, eco="plain"):
        assert yank(pkg, ver, day, eco=eco if eco != "plain" else None).status == 200
        self.m.yank(eco, pkg, ver, day)

    def change(self, dep, day, **kw):
        assert change(dep, day, **kw).status == 200
        self.m.change(dep, day, crit=kw.get("criticality"), windows=kw.get("windows"))

    def plan(self, day, slots, policy_exact=True, label=""):
        r = plan(day, slots)
        tc = self.tc
        tc.assertEqual(r.status, 201, (label, r))
        self.m.plan_made(day)
        w = self.m.view(as_of=day).plan_world(day)
        p = r.body["plan"]
        tc.assertEqual((p["day"], p["slots"]), (day, slots))
        pm = plan_map(r)
        for dep, E in pm.items():
            for (e, pk), v in E.items():
                rl = w.find_release(e, pk, v)
                tc.assertIsNotNone(rl, (label, "not released", dep, e, pk, v))
                tc.assertEqual(rl[0], v, (label, "version as released"))
        tc.assertTrue(d6_plan(w, pm, day, slots), (label, "rule 3 violated", p))
        viol = rule4_violation(w, pm, day, slots)
        tc.assertIsNone(viol, (label, "rule 4: a closing set could still be added (accepted exposures do not count)", viol, p))
        want, used_set = policy(w, day, slots)
        if not used_set and policy_exact:
            tc.assertEqual(pm, want, (label, "starting policy differs (no set step needed)", p))
        return pm, used_set


ALLW = [0, 1, 2, 3, 4, 5, 6]
D1 = [{"deployment_id": "d1", "team_id": "t1", "criticality": 3, "windows": ALLW}]
D2 = D1 + [{"deployment_id": "d2", "team_id": "t1", "criticality": 2, "windows": ALLW}]


def two_packages(tc, slots_dep=D1):
    pl = Planner(slots_dep, tc)
    for v in ("1.0.0", "1.1.0", "1.2.0"):
        pl.rel("libz", v)
        pl.rel("other", v)
    a1 = pl.adv("libz", [R("1.0.0", "1.1.0")], sev=95)
    a2 = pl.adv("other", [R("1.0.0", "1.1.0")], sev=50)
    pl.scan("d1", [("libz", "1.0.0"), ("other", "1.0.0")])
    return pl, a1, a2


class TestAcceptedRiskInPlans(unittest.TestCase):
    def test_R13_accepted_exposure_is_left_off_the_list_when_slots_are_scarce(self):
        pl, a1, a2 = two_packages(self)
        pm, _ = pl.plan(7, 1, label="no acceptance")
        self.assertEqual(set(pm["d1"]), {("plain", "libz")}, "higher weight first")
        pl2, a1, a2 = two_packages(self)
        pl2.accept("d1", a1, 40, 2)
        pm, _ = pl2.plan(7, 1, label="A1 accepted")
        self.assertEqual(set(pm["d1"]), {("plain", "other")}, "the accepted exposure is not on the list")
        self.assertEqual(pm["d1"][("plain", "other")], "1.1.0")

    def test_R13_rule4_does_not_count_an_accepted_exposure(self):
        pl, a1, a2 = two_packages(self)
        pl.accept("d1", a1, 40, 2)
        pm, _ = pl.plan(7, 5, label="spare slots")
        self.assertEqual(set(pm["d1"]), {("plain", "other")}, "with spare slots the accepted exposure may stay open")

    def test_R13_acceptance_valid_on_the_plan_day_only(self):
        pl, a1, a2 = two_packages(self)
        pl.accept("d1", a1, 10, 2)
        pm, _ = pl.plan(10, 1, label="until == plan day: accepted")
        self.assertEqual(set(pm["d1"]), {("plain", "other")})
        pl2, a1, a2 = two_packages(self)
        pl2.accept("d1", a1, 10, 2)
        pm, _ = pl2.plan(11, 1, label="until < plan day: not accepted")
        self.assertEqual(set(pm["d1"]), {("plain", "libz")})

    def test_R13_acceptance_not_yet_started_on_the_plan_day_does_not_apply(self):
        # an acceptance dated day 12 is not in force for a plan of day 12 only because from <= 12 ; plans are asked for day >= highest
        pl, a1, a2 = two_packages(self)
        pl.accept("d1", a1, 40, 5)
        pm, _ = pl.plan(5, 1, label="from == plan day")
        self.assertEqual(set(pm["d1"]), {("plain", "other")})

    def test_R13_acceptance_of_another_deployment_does_not_leave_off(self):
        pl = Planner(D2, self)
        for v in ("1.0.0", "1.1.0"):
            pl.rel("libz", v)
        a1 = pl.adv("libz", [R("1.0.0", "1.1.0")], sev=95)
        pl.scan("d1", [("libz", "1.0.0")])
        pl.scan("d2", [("libz", "1.0.0")])
        pl.accept("d1", a1, 40, 3)
        pm, _ = pl.plan(7, 1)
        self.assertEqual(set(pm), {"d2"})

    def test_R13_acceptance_applies_to_a_later_exposure_of_the_pair(self):
        pl, a1, a2 = two_packages(self)
        pl.accept("d1", a1, 40, 2)
        pl.scan("d1", [("libz", "1.1.0"), ("other", "1.0.0")], day=3)       # closes A1 exposure
        pl.scan("d1", [("libz", "1.0.0"), ("other", "1.0.0")], day=4)       # reopens it
        pm, _ = pl.plan(7, 1)
        self.assertEqual(set(pm["d1"]), {("plain", "other")})

    def test_R13_all_accepted_means_empty_plan(self):
        pl, a1, a2 = two_packages(self)
        pl.accept("d1", a1, 40, 2)
        pl.accept("d1", a2, 40, 2)
        r = plan(7, 12)
        self.assertEqual(r.body["plan"]["upgrades"], [])

    def test_R13_accepted_pair_but_other_advisory_on_same_package_keeps_the_upgrade(self):
        pl = Planner(D1, self)
        for v in ("1.0.0", "1.1.0", "1.2.0"):
            pl.rel("libz", v)
        a1 = pl.adv("libz", [R("1.0.0", "1.1.0")], sev=95)
        a2 = pl.adv("libz", [R("1.0.0", "1.2.0")], sev=20)
        pl.scan("d1", [("libz", "1.0.0")])
        pl.accept("d1", a1, 40, 2)
        pm, _ = pl.plan(7, 3)
        self.assertEqual(pm, {"d1": {("plain", "libz"): "1.2.0"}}, "A2 still needs libz >= 1.2.0 (the oldest version outside A2)")


class TestAmendmentsInPlans(unittest.TestCase):
    def test_R13_amended_ranges_decide_which_version_closes(self):
        pl = Planner(D1, self)
        for v in ("1.0.0", "1.1.0", "1.2.0", "1.3.0"):
            pl.rel("libz", v)
        a1 = pl.adv("libz", [R("1.0.0", "1.1.0")], sev=95)
        pl.scan("d1", [("libz", "1.0.0")])
        pl.amend(a1, 3, ranges=[R("1.0.0", "1.3.0")])
        pm, _ = pl.plan(7, 1)
        self.assertEqual(pm, {"d1": {("plain", "libz"): "1.3.0"}})

    def test_R13_amended_ranges_that_no_longer_cover_make_the_plan_empty(self):
        pl = Planner(D1, self)
        for v in ("1.0.0", "1.1.0"):
            pl.rel("libz", v)
        a1 = pl.adv("libz", [R("1.0.0", "1.1.0")], sev=95)
        pl.scan("d1", [("libz", "1.0.0")])
        pl.amend(a1, 3, ranges=[R("1.0.5", "1.1.0")])
        self.assertEqual(plan(7, 12).body["plan"]["upgrades"], [])

    def test_R13_withdrawn_advisory_is_not_planned(self):
        pl = Planner(D1, self)
        for v in ("1.0.0", "1.1.0"):
            pl.rel("libz", v)
        a1 = pl.adv("libz", [R("1.0.0", "1.1.0")], sev=95)
        pl.scan("d1", [("libz", "1.0.0")])
        pl.withdraw(a1, 3)
        self.assertEqual(plan(7, 12).body["plan"]["upgrades"], [])

    def test_R13_severity_amendment_changes_the_ranking(self):
        pl, a1, a2 = two_packages(self)
        pl.amend(a1, 3, sev=10)
        pl.amend(a2, 3, sev=99)
        pm, _ = pl.plan(7, 1)
        self.assertEqual(set(pm["d1"]), {("plain", "other")})

    def test_R13_since_flag_changes_the_ranking(self):
        pl = Planner(D1, self)
        for v in ("1.0.0", "1.1.0"):
            pl.rel("libz", v)
            pl.rel("other", v)
        a1 = pl.adv("libz", [R("1.0.0", "1.1.0")], sev=40)
        a2 = pl.adv("other", [R("1.0.0", "1.1.0")], sev=60)
        pl.scan("d1", [("libz", "1.0.0"), ("other", "1.0.0")])
        pl.flag(a1, 9, since=5)                                 # exploited since 5: weight x10 on day 9
        pm, _ = pl.plan(9, 1)
        self.assertEqual(set(pm["d1"]), {("plain", "libz")})

    def test_R13_overdue_after_amendment_changes_the_ranking(self):
        pl = Planner(D1, self)
        for v in ("1.0.0", "1.1.0"):
            pl.rel("libz", v)
            pl.rel("other", v)
        a1 = pl.adv("libz", [R("1.0.0", "1.1.0")], sev=60, day=1)       # fix_by 2+90
        a2 = pl.adv("other", [R("1.0.0", "1.1.0")], sev=65, day=1)
        pl.scan("d1", [("libz", "1.0.0"), ("other", "1.0.0")])
        pm, _ = pl.plan(5, 1)
        self.assertEqual(set(pm["d1"]), {("plain", "other")})
        pl2 = Planner(D1, self)
        for v in ("1.0.0", "1.1.0"):
            pl2.rel("libz", v)
            pl2.rel("other", v)
        a1 = pl2.adv("libz", [R("1.0.0", "1.1.0")], sev=60, day=1)
        a2 = pl2.adv("other", [R("1.0.0", "1.1.0")], sev=65, day=1)
        pl2.scan("d1", [("libz", "1.0.0"), ("other", "1.0.0")])
        pl2.amend(a1, 3, sev=95)                                         # fix_by 2+7 = 9
        pm, _ = pl2.plan(10, 1)                                          # libz overdue: weight 3*95*5 vs 3*65
        self.assertEqual(set(pm["d1"]), {("plain", "libz")})


class TestFailedUpgrades(unittest.TestCase):
    def test_R11_a_plan_changes_nothing_and_the_next_plan_may_propose_the_same_upgrade(self):
        pl, a1, a2 = two_packages(self)
        before = deployment("d1").body
        pm1, _ = pl.plan(7, 12, label="day 7")
        self.assertEqual(deployment("d1").body, before)
        es = view_exposures()
        pm2, _ = pl.plan(8, 12, label="day 8: no scan since")
        self.assertEqual(pm1, pm2)
        self.assertEqual(view_exposures(), es, "exposures unchanged")

    def test_R11_a_scan_reporting_what_it_ran_before_is_accepted_and_changes_nothing_else(self):
        pl, a1, a2 = two_packages(self)
        pm1, _ = pl.plan(7, 12)
        es = view_exposures()
        r = scan("d1", 7, [("libz", "1.0.0"), ("other", "1.0.0")])
        self.assertEqual(r.status, 200)
        pl.m.scan("d1", 7, [("plain", "libz", "1.0.0"), ("plain", "other", "1.0.0")])
        self.assertEqual(r.body["deployment"]["last_scan_day"], 7)
        self.assertEqual(view_exposures(), es, "an identical scan keeps every exposure open with the same opened_day")
        pm2, _ = pl.plan(8, 12)
        self.assertEqual(pm1, pm2)

    def test_R11_partial_upgrade_leaves_the_rest_to_the_next_plan(self):
        pl, a1, a2 = two_packages(self)
        pm1, _ = pl.plan(7, 12)
        self.assertEqual(len(pm1["d1"]), 2)
        pl.scan("d1", [("libz", "1.1.0"), ("other", "1.0.0")], day=7)      # only libz upgraded
        pm2, _ = pl.plan(8, 12)
        self.assertEqual(set(pm2["d1"]), {("plain", "other")})


# ------------------------------------------------------------------------------------------------ random histories
class PlanHistory(History):
    STEPS = [o for o in History.STEPS if o[0] != "op_plan"]


class TestRandomPlans(unittest.TestCase):
    def test_R13_random_histories_with_plans_between_every_few_requests(self):
        n = int(os.environ.get("PSEEDS", "12"))
        exact = used = 0
        for seed in range(1, n + 1):
            with self.subTest(seed=seed):
                h = PlanHistory(seed, ndeps=3, late_prob=0.4)
                pl = Planner.__new__(Planner)
                pl.tc, pl.m = self, h.m
                for i in range(60):
                    h.step()
                    if i % 6 == 5:
                        day = h.m.highest + 1
                        slots = h.rnd.choice([0, 1, 2, 3, 5, 12])
                        pm, u = pl.plan(day, slots, label=(seed, i, day, slots))
                        used += u
                        exact += (not u)
                h.compare_all(40)
        print(f"\n[random plan histories: {exact} plans matched the policy exactly, {used} needed a set step (rules only)]")


if __name__ == "__main__":
    unittest.main()
