"""R8 (slots), R9/R10 effects on plans (yank, freeze), R13 (starting policy) and the rule 3/4 invariants
(stage-2.md "Plans", "Yanked releases", "Freezes", "A starting policy").

`Model` is an independent re-statement of the spec; `check_plan` enforces rules 1-5 as amended; `policy`
implements the starting policy (optional per spec: a mismatch there is a quality finding, a rule violation is a defect).
"""
import random
import unittest

from lib import *
from test_versions import ORDER, SAME


class Model:
    def __init__(self, deps):
        self.deps = {d["deployment_id"]: d for d in deps}
        self.rel = {}      # (eco, pkg) -> [text]
        self.yanked = set()  # (eco, pkg, text-as-released)
        self.advs = {}     # id -> dict
        self.run = {}      # dep -> {(eco,pkg): text}
        self.freezes = {}  # dep -> [(from, until)]
        self.crit = {d["deployment_id"]: d["criticality"] for d in deps}

    def released(self, eco, pkg):
        return self.rel.get((eco, pkg), [])

    def find_release(self, eco, pkg, v):
        for t in self.released(eco, pkg):
            if cmp(eco, t, v) == 0:
                return t
        return None

    def frozen(self, dep, day):
        return any(a <= day <= b for a, b in self.freezes.get(dep, []))

    def exposures(self):
        out = {}
        for dep, run in self.run.items():
            for (eco, pkg), v in run.items():
                for aid, a in self.advs.items():
                    if (a["ecosystem"], a["package"]) == (eco, pkg) and in_ranges(eco, v, a["ranges"]):
                        out[(dep, aid)] = (eco, pkg, v)
        return out

    def closers(self, eco, pkg, running, adv):
        return [t for t in self.released(eco, pkg)
                if (eco, pkg, t) not in self.yanked and cmp(eco, t, running) > 0 and not in_ranges(eco, t, adv["ranges"])]


def slot_keys(upgrades):
    keys = set()
    for i, u in enumerate(upgrades):
        e = u["ecosystem"]
        if e == "plain":
            keys.add(("plain", i))
        else:
            keys.add((e, u["package"], repr(parse(e, u["version"]))))
    return keys


def check_plan(tc, m, day, slots, upgrades, ex_api):
    """Rules 3 and 4 (as amended) for a plan, against the model."""
    seen = set()
    for u in upgrades:
        d, e, p, v = u["deployment_id"], u["ecosystem"], u["package"], u["version"]
        tc.assertIn(day % 7, m.deps[d]["windows"], ("window", u))
        tc.assertFalse(m.frozen(d, day), ("frozen", u))
        tc.assertIn((e, p), m.run[d], ("not running", u))
        tc.assertNotIn((d, e, p), seen, ("dup", u))
        seen.add((d, e, p))
        rel = m.find_release(e, p, v)
        tc.assertIsNotNone(rel, ("not released", u))
        tc.assertEqual(rel, v, ("names the release as released", u))
        tc.assertNotIn((e, p, rel), m.yanked, ("yanked", u))
        tc.assertGreater(cmp(e, v, m.run[d][(e, p)]), 0, ("not newer", u))
    used = len(slot_keys(upgrades))
    tc.assertLessEqual(used, slots, ("slots", upgrades))
    if used < slots:
        # rule 4: no further allowed upgrade closes an open exposure
        for (d, aid), (e, p, v) in m.exposures().items():
            if day % 7 not in m.deps[d]["windows"] or m.frozen(d, day) or (d, e, p) in seen:
                continue
            cl = m.closers(e, p, v, m.advs[aid])
            tc.assertEqual(cl, [], ("rule 4: an upgrade that closes an exposure was left out", d, aid, cl, upgrades, slots))


def weight(m, ex_api, d, aid, day):
    a = m.advs[aid]
    fix_by = next(e["fix_by"] for e in ex_api if (e["deployment_id"], e["advisory_id"]) == (d, aid))
    return m.crit[d] * a["severity"] * (10 if a["exploited_day"] is not None and a["exploited_day"] <= day else 1) \
        * (5 if day > fix_by else 1)


def policy(m, day, slots, ex_api):
    cands = []
    for (d, aid), (e, p, v) in m.exposures().items():
        if day % 7 not in m.deps[d]["windows"] or m.frozen(d, day):
            continue
        if not m.closers(e, p, v, m.advs[aid]):
            continue
        cands.append((-weight(m, ex_api, d, aid, day), d, aid, e, p, v))
    cands.sort()
    plan_ = {}
    slotset = set()
    for _, d, aid, e, p, v in cands:
        if (d, e, p) in plan_:
            continue
        opts = []
        for t in m.closers(e, p, v, m.advs[aid]):
            if e != "plain" and (e, p, repr(parse(e, t))) in slotset:
                opts.append(t)
            elif len(slotset) < slots:
                opts.append(t)
        if not opts:
            continue
        t = min(opts, key=vcmp_key(e))
        plan_[(d, e, p)] = t
        slotset.add(("plain", d, p) if e == "plain" else (e, p, repr(parse(e, t))))
    return sorted((d, e, p, t) for (d, e, p), t in plan_.items())


def got_plan(r):
    return sorted((u["deployment_id"], u["ecosystem"], u["package"], u["version"]) for u in r.body["plan"]["upgrades"])


def setup(deps=None):
    deps = deps or all_windows_deps(4)
    reset(base_reset(deployments=deps))
    return Model(deps)


def rel(m, e, p, v, day=0):
    r = release(p, v, day, eco=e)
    assert r.status == 201, r
    m.rel.setdefault((e, p), []).append(v)


def adv(m, aid, e, p, ranges, sev, day=0, lik=100):
    r = advisory(aid, p, ranges, sev, day, lik=lik, eco=e)
    assert r.status == 201, r
    m.advs[aid] = {"ecosystem": e, "package": p, "ranges": ranges, "severity": sev, "exploited_day": None}


def run(m, d, day, ents):
    r = scan(d, day, ents)
    assert r.status == 200, r
    m.run[d] = {(e, p): v for e, p, v in ents}


class TestSlots(unittest.TestCase):
    def spec_world(self):
        deps = [{"deployment_id": f"d{i}", "team_id": "t1", "criticality": c, "windows": [0, 1, 2, 3, 4, 5, 6]}
                for i, c in ((1, 5), (2, 4), (3, 3), (4, 2))]
        m = setup(deps)
        for v in ("1.9", "2.0", "2.1"):
            rel(m, "heron", "libz", v)
        for v in ("1.0", "2.0"):
            rel(m, "crane", "libz", v)
        adv(m, "H1", "heron", "libz", [{"introduced": None, "fixed": "2.0"}], 50)
        adv(m, "H2", "heron", "libz", [{"introduced": "2.0", "fixed": "2.1"}], 50)
        adv(m, "C1", "crane", "libz", [{"introduced": None, "fixed": "2.0"}], 50)
        for d in ("d1", "d2", "d3"):
            run(m, d, 1, [("heron", "libz", "1.9")] + ([("crane", "libz", "1.0")] if d == "d1" else []))
        run(m, "d4", 1, [("heron", "libz", "2.0")])
        return m

    def test_R8_spec_example_three_slots(self):
        m = self.spec_world()
        r = plan(2, 3)
        self.assertEqual(r.status, 201, r)
        ups = r.body["plan"]["upgrades"]
        check_plan(self, m, 2, 3, ups, None)
        # the three slot keys the spec names: heron 2.0 (shared), heron 2.1, crane 2.0
        self.assertEqual(len(slot_keys(ups)), 3)
        want = [("d1", "crane", "libz", "2.0"), ("d1", "heron", "libz", "2.0"), ("d2", "heron", "libz", "2.0"),
                ("d3", "heron", "libz", "2.0"), ("d4", "heron", "libz", "2.1")]
        self.assertEqual(got_plan(r), want)  # starting-policy result; every upgrade closes an exposure and all fit 3 slots

    def test_R8_two_slots_never_exceeded(self):
        m = self.spec_world()
        ex = all_exposures()
        r = plan(2, 2)
        check_plan(self, m, 2, 2, r.body["plan"]["upgrades"], ex)
        self.assertEqual(len(slot_keys(r.body["plan"]["upgrades"])), 2)
        self.assertEqual(got_plan(r), policy(m, 2, 2, ex))

    def test_R8_one_slot_shares_across_deployments(self):
        m = self.spec_world()
        ex = all_exposures()
        r = plan(2, 1)
        ups = r.body["plan"]["upgrades"]
        check_plan(self, m, 2, 1, ups, ex)
        self.assertEqual(len(slot_keys(ups)), 1)
        self.assertEqual(got_plan(r), policy(m, 2, 1, ex))

    def test_R8_slots_zero(self):
        m = self.spec_world()
        r = plan(2, 0)
        self.assertEqual((r.status, r.body["plan"]["upgrades"]), (201, []))
        self.assertEqual(r.body["plan"]["slots"], 0)

    def test_R8_plain_upgrades_do_not_share(self):
        m = setup(all_windows_deps(4))
        for v in ("1.0.0", "2.0.0"):
            rel(m, "plain", "libz", v)
        adv(m, "A", "plain", "libz", [{"introduced": None, "fixed": "2.0.0"}], 50)
        for d in ("d1", "d2", "d3", "d4"):
            run(m, d, 1, [("plain", "libz", "1.0.0")])
        ex = all_exposures()
        for slots, day in ((2, 2), (4, 3), (9, 4)):
            r = plan(day, slots)
            ups = r.body["plan"]["upgrades"]
            check_plan(self, m, day, slots, ups, ex)
            self.assertEqual(len(ups), min(slots, 4), (slots, ups))
        # same-version equal text in different ecosystems are different slots
        m = setup(all_windows_deps(2))
        for e in ("wren", "crane"):
            rel(m, e, "libz", "1.0.0")
            rel(m, e, "libz", "2.0.0")
            adv(m, "A" + e, e, "libz", [{"introduced": None, "fixed": "2.0.0"}], 50)
        run(m, "d1", 1, [("wren", "libz", "1.0.0"), ("crane", "libz", "1.0.0")])
        run(m, "d2", 1, [("wren", "libz", "1.0.0")])
        ex = all_exposures()
        r = plan(2, 1)
        ups = r.body["plan"]["upgrades"]
        check_plan(self, m, 2, 1, ups, ex)
        self.assertEqual(len({u["ecosystem"] for u in ups}), 1)  # same text in two ecosystems is two slots
        self.assertEqual(got_plan(r), policy(m, 2, 1, ex))
        r = plan(3, 2)
        ups = r.body["plan"]["upgrades"]
        check_plan(self, m, 3, 2, ups, ex)
        self.assertEqual({u["ecosystem"] for u in ups}, {"wren", "crane"})
        self.assertEqual(len(ups), 3)  # wren shared by d1,d2 + crane on d1

    def test_R8_same_version_class_shares_slot_when_texts_differ(self):
        # heron "2.0" == "2.0.0": a release exists once per class so both deployments get the same release text
        m = setup(all_windows_deps(3))
        rel(m, "heron", "pk", "1.0")
        rel(m, "heron", "pk", "2.0.0")
        adv(m, "A", "heron", "pk", [{"introduced": None, "fixed": "2.0"}], 50)
        run(m, "d1", 1, [("heron", "pk", "1.0")])
        run(m, "d2", 1, [("heron", "pk", "0!1.0.0")])
        run(m, "d3", 1, [("heron", "pk", "1.0.0.0")])
        r = plan(2, 1)
        ups = r.body["plan"]["upgrades"]
        self.assertEqual(len(ups), 3, r)
        self.assertEqual({u["version"] for u in ups}, {"2.0.0"})
        check_plan(self, m, 2, 1, ups, all_exposures())

    def test_R8_not_newer_by_class_is_not_an_upgrade(self):
        m = setup(all_windows_deps(1))
        rel(m, "heron", "pk", "1.0.0")
        rel(m, "heron", "pk", "1.0.post1")
        adv(m, "A", "heron", "pk", [{"introduced": None, "fixed": "1.0.post1"}], 50)
        run(m, "d1", 1, [("heron", "pk", "1.0")])  # same version as release 1.0.0 -> newer one is post1
        r = plan(2, 3)
        self.assertEqual(got_plan(r), [("d1", "heron", "pk", "1.0.post1")])
        # now d1 runs the newest: nothing to do although a 'different text' exists
        m2 = setup(all_windows_deps(1))
        rel(m2, "crane", "pk", "1.2")
        adv(m2, "A", "crane", "pk", [{"introduced": None, "fixed": None}], 50)  # nothing closes it
        run(m2, "d1", 1, [("crane", "pk", "1.02-0")])
        r = plan(2, 3)
        self.assertEqual(r.body["plan"]["upgrades"], [])

    def test_R8_walk_continues_past_unclosable_exposure(self):
        m = setup(all_windows_deps(3))
        rel(m, "wren", "a", "1.0.0")  # nothing newer: cannot be closed
        adv(m, "AA", "wren", "a", [{"introduced": None, "fixed": None}], 100)
        for v in ("1.0.0", "1.1.0"):
            rel(m, "wren", "b", v)
        adv(m, "AB", "wren", "b", [{"introduced": None, "fixed": "1.1.0"}], 10)
        for d in ("d1", "d2", "d3"):
            run(m, d, 1, [("wren", "a", "1.0.0"), ("wren", "b", "1.0.0")])
        r = plan(2, 1)
        self.assertEqual({u["package"] for u in r.body["plan"]["upgrades"]}, {"b"})
        self.assertEqual(len(r.body["plan"]["upgrades"]), 3)

    def test_R13_oldest_closing_version_and_slot_budget(self):
        m = setup(all_windows_deps(2))
        for v in ("1.0.0", "1.1.0", "1.2.0", "1.3.0"):
            rel(m, "wren", "pk", v)
        adv(m, "A", "wren", "pk", [{"introduced": None, "fixed": "1.2.0"}], 50)
        run(m, "d1", 1, [("wren", "pk", "1.0.0")])
        r = plan(2, 1)
        self.assertEqual(got_plan(r), [("d1", "wren", "pk", "1.2.0")])  # oldest outside the range (1.1.0 is inside)
        # the version moves only to a release that keeps the plan within `slots` slots
        m = setup(all_windows_deps(2))
        for v in ("1.0.0", "1.1.0", "1.2.0", "1.3.0"):
            rel(m, "wren", "pk", v)
            rel(m, "wren", "q", v)
        adv(m, "A", "wren", "pk", [{"introduced": None, "fixed": "1.2.0"}], 90)
        adv(m, "B", "wren", "q", [{"introduced": None, "fixed": "1.2.0"}], 10)
        adv(m, "C", "wren", "pk", [{"introduced": "1.2.0", "fixed": "1.3.0"}], 10)
        run(m, "d1", 1, [("wren", "pk", "1.0.0"), ("wren", "q", "1.0.0")])
        run(m, "d2", 1, [("wren", "pk", "1.2.0")])
        ex = all_exposures()
        r = plan(2, 2)
        ups = r.body["plan"]["upgrades"]
        check_plan(self, m, 2, 2, ups, ex)
        self.assertEqual(got_plan(r), policy(m, 2, 2, ex))


class TestYankFreezeInPlans(unittest.TestCase):
    def test_R9_yanked_release_is_never_a_target(self):
        m = setup(all_windows_deps(1))
        for v in ("1.0", "2.0", "2.1", "3.0"):
            rel(m, "heron", "pk", v)
        adv(m, "A", "heron", "pk", [{"introduced": None, "fixed": "2.0"}], 50)
        run(m, "d1", 1, [("heron", "pk", "1.0")])
        self.assertEqual(yank("pk", "2.0.0", 2, eco="heron").status, 200)
        m.yanked.add(("heron", "pk", "2.0"))
        r = plan(3, 2)
        self.assertEqual(got_plan(r), [("d1", "heron", "pk", "2.1")])
        # a scan may still report a yanked release; the exposure follows from the ranges
        self.assertEqual(scan("d1", 3, [("heron", "pk", "2.0")]).status, 200)
        self.assertEqual(all_exposures(), [])

    def test_R9_yanking_every_closer_means_no_upgrade(self):
        m = setup(all_windows_deps(1))
        for v in ("1.0.0", "1.1.0", "1.2.0"):
            rel(m, "plain", "pk", v)
        adv(m, "A", "plain", "pk", [{"introduced": None, "fixed": "1.1.0"}], 50)
        run(m, "d1", 1, [("plain", "pk", "1.0.0")])
        for v in ("1.1.0", "1.2.0"):
            self.assertEqual(yank("pk", v, 2).status, 200)
        r = plan(3, 5)
        self.assertEqual(r.body["plan"]["upgrades"], [])
        m.yanked |= {("plain", "pk", "1.1.0"), ("plain", "pk", "1.2.0")}
        check_plan(self, m, 3, 5, r.body["plan"]["upgrades"], None)

    def test_R9_running_a_yanked_release_still_upgrades(self):
        m = setup(all_windows_deps(1))
        for v in ("1.0.0", "1.1.0"):
            rel(m, "wren", "pk", v)
        adv(m, "A", "wren", "pk", [{"introduced": None, "fixed": "1.1.0"}], 50)
        run(m, "d1", 1, [("wren", "pk", "1.0.0")])
        self.assertEqual(yank("pk", "1.0.0", 2, eco="wren").status, 200)
        self.assertEqual(got_plan(plan(3, 1)), [("d1", "wren", "pk", "1.1.0")])

    def test_R9_yank_is_per_ecosystem(self):
        m = setup(all_windows_deps(1))
        for e in ("wren", "crane"):
            for v in ("1.0.0", "2.0.0"):
                rel(m, e, "pk", v)
            adv(m, "A" + e, e, "pk", [{"introduced": None, "fixed": "2.0.0"}], 50)
        run(m, "d1", 1, [("wren", "pk", "1.0.0"), ("crane", "pk", "1.0.0")])
        self.assertEqual(yank("pk", "2.0.0", 2, eco="wren").status, 200)
        self.assertEqual(got_plan(plan(3, 5)), [("d1", "crane", "pk", "2.0.0")])

    def test_R10_frozen_days_inclusive_and_union(self):
        deps = [{"deployment_id": "d1", "team_id": "t1", "criticality": 3, "windows": [0, 1, 2, 3, 4, 5, 6]},
                {"deployment_id": "d2", "team_id": "t1", "criticality": 3, "windows": [0, 1, 2, 3, 4, 5, 6]}]
        m = setup(deps)
        for v in ("1.0.0", "1.1.0"):
            rel(m, "wren", "pk", v)
        adv(m, "A", "wren", "pk", [{"introduced": None, "fixed": "1.1.0"}], 50)
        # d1: frozen 5..7 and 9..9 (union with a gap at 8); d2: frozen 6..6 created later
        self.assertEqual(freeze("d1", 5, 7, 1).status, 201)
        self.assertEqual(freeze("d1", 9, 9, 1).status, 201)
        self.assertEqual(freeze("d2", 6, 6, 2).status, 201)
        run(m, "d1", 3, [("wren", "pk", "1.0.0")])
        run(m, "d2", 3, [("wren", "pk", "1.0.0")])
        m.freezes = {"d1": [(5, 7), (9, 9)], "d2": [(6, 6)]}
        expect = {4: {"d1", "d2"}, 5: {"d2"}, 6: set(), 7: {"d2"}, 8: {"d1", "d2"}, 9: {"d2"}, 10: {"d1", "d2"}}
        for day in sorted(expect):
            r = plan(day, 10)
            self.assertEqual(r.status, 201, (day, r))
            ds = {u["deployment_id"] for u in r.body["plan"]["upgrades"]}
            self.assertEqual(ds, expect[day], (day, r.body))
            check_plan(self, m, day, 10, r.body["plan"]["upgrades"], None)

    def test_R10_freeze_overrides_window_and_other_deployments_unaffected(self):
        deps = [{"deployment_id": "d1", "team_id": "t1", "criticality": 3, "windows": [0]},
                {"deployment_id": "d2", "team_id": "t1", "criticality": 3, "windows": [0]}]
        m = setup(deps)
        for v in ("1.0.0", "1.1.0"):
            rel(m, "plain", "pk", v)
        adv(m, "A", "plain", "pk", [{"introduced": None, "fixed": "1.1.0"}], 50)
        for d in ("d1", "d2"):
            run(m, d, 1, [("plain", "pk", "1.0.0")])
        self.assertEqual(freeze("d1", 7, 7, 2).status, 201)
        r = plan(7, 5)
        self.assertEqual(got_plan(r), [("d2", "plain", "pk", "1.1.0")])
        r = plan(14, 5)  # day after the freeze ended: d1 allowed again
        self.assertEqual({u["deployment_id"] for u in r.body["plan"]["upgrades"]}, {"d1", "d2"})

    def test_R10_frozen_deployment_does_not_consume_slots_and_future_freeze_ignored(self):
        deps = [{"deployment_id": "d1", "team_id": "t1", "criticality": 5, "windows": [0]},
                {"deployment_id": "d2", "team_id": "t1", "criticality": 1, "windows": [0]}]
        m = setup(deps)
        for v in ("1.0.0", "1.1.0", "1.2.0"):
            rel(m, "plain", "pk", v)
        rel(m, "plain", "qq", "1.0.0")
        rel(m, "plain", "qq", "1.1.0")
        adv(m, "A", "plain", "pk", [{"introduced": None, "fixed": "1.2.0"}], 99)
        adv(m, "B", "plain", "qq", [{"introduced": None, "fixed": "1.1.0"}], 10)
        run(m, "d1", 1, [("plain", "pk", "1.0.0")])
        run(m, "d2", 1, [("plain", "pk", "1.0.0"), ("plain", "qq", "1.0.0")])
        self.assertEqual(freeze("d1", 7, 7, 2).status, 201)
        self.assertEqual(freeze("d2", 70, 80, 2).status, 201)  # in the future: irrelevant on day 7
        m.freezes = {"d1": [(7, 7)], "d2": [(70, 80)]}
        r = plan(7, 1)
        # d1's heavier exposure is frozen; the single slot must go to d2
        self.assertEqual(len(r.body["plan"]["upgrades"]), 1)
        self.assertEqual(r.body["plan"]["upgrades"][0]["deployment_id"], "d2")
        check_plan(self, m, 7, 1, r.body["plan"]["upgrades"], None)

    def test_R10_stage1_rules_still_hold_window(self):
        m = setup([{"deployment_id": "d1", "team_id": "t1", "criticality": 3, "windows": [2]}])
        for v in ("1.0.0", "1.1.0"):
            rel(m, "heron", "pk", v)
        adv(m, "A", "heron", "pk", [{"introduced": None, "fixed": "1.1.0"}], 50)
        run(m, "d1", 1, [("heron", "pk", "1.0.0")])
        self.assertEqual(plan(3, 5).body["plan"]["upgrades"], [])
        self.assertEqual(len(plan(9, 5).body["plan"]["upgrades"]), 1)


class TestRandomizedPlans(unittest.TestCase):
    def gen_trial(self, rnd):
        ndep = rnd.randint(3, 8)
        deps = [{"deployment_id": f"d{i}", "team_id": "t1" if i % 2 else "t2", "criticality": rnd.randint(1, 5),
                 "windows": sorted(rnd.sample(range(7), rnd.randint(3, 7)))} for i in range(1, ndep + 1)]
        m = setup(deps)
        pkgs = [(e, p) for e in ECOS for p in ("aa", "bb")]
        for (e, p) in pkgs:
            vs = sorted(rnd.sample(ORDER[e], rnd.randint(2, 6)), key=vcmp_key(e))
            for v in vs:
                rel(m, e, p, v)
        n = 0
        for (e, p) in rnd.sample(pkgs, 6):
            for _ in range(rnd.randint(1, 2)):
                n += 1
                vs = ORDER[e]
                pool = [None] + vs
                lo = rnd.choice(pool)
                hi = rnd.choice(pool)
                if lo is not None and hi is not None and cmp(e, lo, hi) >= 0:
                    lo, hi = (hi, lo) if cmp(e, hi, lo) < 0 else (None, hi)
                adv(m, f"A{n:02d}", e, p, [{"introduced": lo, "fixed": hi}], rnd.choice([5, 45, 75, 95]))
        for d in m.deps:
            ents = []
            for (e, p) in rnd.sample(pkgs, rnd.randint(1, 4)):
                t = rnd.choice(m.released(e, p))
                alt = [x for g in SAME[e] for x in g if g and cmp(e, x, t) == 0 and x != t] if SAME[e] else []
                ents.append((e, p, rnd.choice([t] + alt)))
            run(m, d, 1, ents)
        for aid in list(m.advs)[:2]:
            if exploited(aid, 2).status == 200:
                m.advs[aid]["exploited_day"] = 2
        for (e, p) in rnd.sample(pkgs, 3):
            t = rnd.choice(m.released(e, p))
            if yank(p, t, 2, eco=e).status == 200:
                m.yanked.add((e, p, t))
        for d in rnd.sample(list(m.deps), 2):
            a = rnd.randint(8, 12)
            b = a + rnd.randint(0, 4)
            if freeze(d, a, b, 2).status == 201:
                m.freezes.setdefault(d, []).append((a, b))
        return m

    def test_R13_random_fleets_invariants_and_policy(self):
        rnd = random.Random(20260)
        policy_mismatch = []
        for trial in range(14):
            m = self.gen_trial(rnd)
            # rule 2: the service's exposures are exactly the model's
            api = all_exposures()
            self.assertEqual({(e["deployment_id"], e["advisory_id"]) for e in api}, set(m.exposures()), trial)
            for e in api:
                self.assertEqual((e["ecosystem"], e["package"], e["version"]), m.exposures()[(e["deployment_id"], e["advisory_id"])])
            day = 7
            for step in range(3):
                slots = rnd.choice([0, 1, 2, 3, 5, 12, 1000])
                r = plan(day, slots)
                self.assertEqual(r.status, 201, r)
                ups = r.body["plan"]["upgrades"]
                check_plan(self, m, day, slots, ups, api)
                exp = policy(m, day, slots, api)
                if got_plan(r) != exp:
                    policy_mismatch.append((trial, day, slots, got_plan(r), exp))
                # the teams carry the plan out; the scanner reports
                for u in ups:
                    d = u["deployment_id"]
                    m.run[d][(u["ecosystem"], u["package"])] = u["version"]
                for d in {u["deployment_id"] for u in ups}:
                    ents = [(e, p, v) for (e, p), v in m.run[d].items()]
                    self.assertEqual(scan(d, day, ents).status, 200)
                api = all_exposures()
                self.assertEqual({(e["deployment_id"], e["advisory_id"]) for e in api}, set(m.exposures()), (trial, day))
                day += 1
        self.assertEqual(policy_mismatch, [], "starting policy differs from an independent implementation (quality, not a rule violation)")


if __name__ == "__main__":
    unittest.main()
