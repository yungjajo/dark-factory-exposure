"""R3, R4 (via), R6, R7 (as_of): explicit graph scenarios with hand-written expectations, then randomized histories
checked against the independent model (model3.World) and the spec invariants

  I1: an answer captured live at the end of day D (before any request with day > D) is byte-identical to the answer
      with as_of=D later;
  I2: as_of=<highest accepted day> equals no as_of.

Spec-first, black-box.  BASE_URL selects the service.  SEEDS env var sets the number of random histories (default 8).
"""
import os
import random
import unittest

from lib import *
from model3 import World, fix_off

R = req
ALLW = [0, 1, 2, 3, 4, 5, 6]


def deps_n(n, crit=2):
    return [{"deployment_id": f"d{i}", "team_id": "t1" if i % 2 else "t2", "criticality": crit, "windows": ALLW} for i in range(1, n + 1)]


def setup(n=3, crit=2):
    reset(base_reset(deployments=deps_n(n, crit)))


def rel(pkg, ver, requires=None, eco=None, day=0):
    r = release(pkg, ver, day, eco=eco, requires=requires)
    assert r.status == 201, r


def adv(aid, pkg, ranges=None, eco=None, sev=50, day=0):
    r = advisory(aid, pkg, ranges or [R0()], sev, day, eco=eco)
    assert r.status == 201, r


def R0(a=None, b=None):
    return {"introduced": a, "fixed": b}


def sc(dep, day, pkgs):
    r = scan(dep, day, pkgs)
    assert r.status == 200, r


def vias(dep="d1"):
    out = {}
    for e in all_exposures(OPS, f"?deployment_id={dep}"):
        out[(e["advisory_id"], e["ecosystem"], e["package"])] = e["via"]
    return out


class TestViaScenarios(unittest.TestCase):
    def setUp(self):
        setup()

    def test_field_present_and_shape(self):
        rel("libz", "1.0.0")
        adv("A1", "libz")
        sc("d1", 1, [("libz", "1.0.0")])
        e = all_exposures()[0]
        self.assertEqual(e["via"], ["libz"])
        self.assertEqual(set(e), {"deployment_id", "advisory_id", "ecosystem", "package", "version", "via", "opened_day",
                                  "fix_by", "exploited", "overdue"})

    def test_top_level_itself(self):
        rel("libz", "1.0.0")
        rel("other", "1.0.0")
        adv("A1", "libz")
        sc("d1", 1, [("libz", "1.0.0"), ("other", "1.0.0")])
        self.assertEqual(vias(), {("A1", "plain", "libz"): ["libz"]})

    def test_two_clients_sorted_by_name(self):
        rel("libz", "1.0.0")
        rel("worker", "1.0.0", [R("libz", "1.0.0", "2.0.0")])
        rel("api", "1.0.0", [R("libz", "1.0.0", "2.0.0")])
        rel("zeta", "1.0.0", [R("libz")])
        adv("A1", "libz")
        sc("d1", 1, [("worker", "1.0.0"), ("libz", "1.0.0"), ("zeta", "1.0.0"), ("api", "1.0.0")])
        self.assertEqual(vias(), {("A1", "plain", "libz"): ["api", "worker", "zeta"]})

    def test_chain_and_diamond(self):
        rel("base", "1.0.0")
        rel("left", "1.0.0", [R("base")])
        rel("right", "1.0.0", [R("base")])
        rel("mid", "1.0.0", [R("left"), R("right")])
        rel("app", "1.0.0", [R("mid")])
        adv("A1", "base")
        adv("A2", "left")
        adv("A3", "mid")
        adv("A4", "app")
        sc("d1", 1, [("base", "1.0.0"), ("left", "1.0.0"), ("right", "1.0.0"), ("mid", "1.0.0"), ("app", "1.0.0")])
        self.assertEqual(vias(), {("A1", "plain", "base"): ["app"], ("A2", "plain", "left"): ["app"],
                                  ("A3", "plain", "mid"): ["app"], ("A4", "plain", "app"): ["app"]})

    def test_no_repeats_two_paths_one_top(self):
        rel("base", "1.0.0")
        rel("a", "1.0.0", [R("base")])
        rel("b", "1.0.0", [R("base"), R("a")])
        adv("A1", "base")
        sc("d1", 1, [("base", "1.0.0"), ("a", "1.0.0"), ("b", "1.0.0")])
        self.assertEqual(vias(), {("A1", "plain", "base"): ["b"]})

    def test_requirement_that_does_not_hold_still_counts(self):
        rel("libz", "1.0.0")
        rel("app", "1.0.0", [R("libz", "1.1.0", "2.0.0")])  # libz 1.0.0 is outside the range: does not hold
        adv("A1", "libz")
        sc("d1", 1, [("libz", "1.0.0"), ("app", "1.0.0")])
        self.assertEqual(vias(), {("A1", "plain", "libz"): ["app"]})

    def test_required_package_not_run_is_ignored(self):
        rel("libz", "1.0.0")
        rel("app", "1.0.0", [R("libz"), R("ghost")])
        adv("A1", "app")
        adv("A2", "libz")
        sc("d1", 1, [("app", "1.0.0")])
        self.assertEqual(vias(), {("A1", "plain", "app"): ["app"]})
        sc("d1", 2, [("app", "1.0.0"), ("libz", "1.0.0")])
        self.assertEqual(vias(), {("A1", "plain", "app"): ["app"], ("A2", "plain", "libz"): ["app"]})

    def test_cycle_without_outside_requirer_has_no_top_level(self):
        rel("a", "1.0.0", [R("b")])
        rel("b", "1.0.0", [R("a")])
        adv("A1", "a")
        adv("A2", "b")
        sc("d1", 1, [("a", "1.0.0"), ("b", "1.0.0")])
        self.assertEqual(vias(), {("A1", "plain", "a"): [], ("A2", "plain", "b"): []})

    def test_cycle_reached_from_a_top_level_package(self):
        rel("a", "1.0.0", [R("b")])
        rel("b", "1.0.0", [R("a")])
        rel("top", "1.0.0", [R("a")])
        adv("A1", "a")
        adv("A2", "b")
        sc("d1", 1, [("a", "1.0.0"), ("b", "1.0.0"), ("top", "1.0.0")])
        self.assertEqual(vias(), {("A1", "plain", "a"): ["top"], ("A2", "plain", "b"): ["top"]})

    def test_version_change_changes_requirements(self):
        rel("libz", "1.0.0")
        rel("app", "1.0.0", [R("libz")])
        rel("app", "2.0.0", [])
        adv("A1", "libz")
        sc("d1", 1, [("libz", "1.0.0"), ("app", "1.0.0")])
        self.assertEqual(vias(), {("A1", "plain", "libz"): ["app"]})
        sc("d1", 2, [("libz", "1.0.0"), ("app", "2.0.0")])  # app 2.0.0 requires nothing: libz is top-level again
        self.assertEqual(vias(), {("A1", "plain", "libz"): ["libz"]})
        sc("d1", 3, [("libz", "1.0.0"), ("app", "1.0.0")])
        self.assertEqual(vias(), {("A1", "plain", "libz"): ["app"]})

    def test_scan_replacing_everything(self):
        rel("libz", "1.0.0")
        rel("app", "1.0.0", [R("libz")])
        rel("app2", "1.0.0", [R("libz")])
        adv("A1", "libz")
        sc("d1", 1, [("libz", "1.0.0"), ("app", "1.0.0")])
        sc("d1", 2, [("libz", "1.0.0"), ("app2", "1.0.0")])
        self.assertEqual(vias(), {("A1", "plain", "libz"): ["app2"]})
        sc("d1", 3, [])
        self.assertEqual(all_exposures(), [])

    def test_requirements_follow_the_running_version_not_the_latest(self):
        rel("libz", "1.0.0")
        rel("app", "1.0.0", [R("libz")])
        rel("app", "1.1.0", [])
        adv("A1", "libz")
        sc("d1", 1, [("libz", "1.0.0"), ("app", "1.0.0")])
        self.assertEqual(vias(), {("A1", "plain", "libz"): ["app"]})

    def test_same_version_class_text_finds_the_release(self):
        rel("libz", "1.0", eco="heron")
        rel("app", "2.0", [R("libz", "1.0", "1.1")], eco="heron")
        adv("A1", "libz", eco="heron")
        sc("d1", 1, [("heron", "libz", "1.0.0"), ("heron", "app", "2.0.0")])  # other text, same version class
        es = all_exposures()
        self.assertEqual([(e["version"], e["via"]) for e in es], [("1.0.0", ["app"])])

    def test_edges_stay_inside_an_ecosystem(self):
        rel("libz", "1.0.0", eco="wren")
        rel("libz", "1.0.0", eco="crane")
        rel("app", "1.0.0", [R("libz")], eco="wren")
        adv("W", "libz", eco="wren")
        adv("C", "libz", eco="crane")
        sc("d1", 1, [("wren", "libz", "1.0.0"), ("crane", "libz", "1.0.0"), ("wren", "app", "1.0.0")])
        self.assertEqual(vias(), {("W", "wren", "libz"): ["app"], ("C", "crane", "libz"): ["libz"]})

    def test_deployments_are_independent(self):
        rel("libz", "1.0.0")
        rel("app", "1.0.0", [R("libz")])
        adv("A1", "libz")
        sc("d1", 1, [("libz", "1.0.0"), ("app", "1.0.0")])
        sc("d2", 1, [("libz", "1.0.0")])
        self.assertEqual(vias("d1"), {("A1", "plain", "libz"): ["app"]})
        self.assertEqual(vias("d2"), {("A1", "plain", "libz"): ["libz"]})

    def test_via_for_team_and_filters(self):
        rel("libz", "1.0.0")
        rel("app", "1.0.0", [R("libz")])
        adv("A1", "libz")
        sc("d1", 1, [("libz", "1.0.0"), ("app", "1.0.0")])
        r = exposures(T1, "?ecosystem=plain")
        self.assertEqual([e["via"] for e in r.body["exposures"]], [["app"]])

    def test_new_advisory_after_scan_has_via(self):
        rel("libz", "1.0.0")
        rel("app", "1.0.0", [R("libz")])
        sc("d1", 1, [("libz", "1.0.0"), ("app", "1.0.0")])
        adv("A1", "libz", day=2)
        self.assertEqual(vias(), {("A1", "plain", "libz"): ["app"]})

    def test_requires_publication_cannot_change_a_running_release_but_unreleased_dep_resolves_later(self):
        # app requires 'late', which has no release yet; late is run only after it is released
        rel("app", "1.0.0", [R("late", "1.0.0", None)])
        adv("A1", "app")
        sc("d1", 1, [("app", "1.0.0")])
        self.assertEqual(vias(), {("A1", "plain", "app"): ["app"]})
        rel("late", "1.0.0", day=2)
        adv("A2", "late", day=2)
        sc("d1", 3, [("app", "1.0.0"), ("late", "1.0.0")])
        self.assertEqual(vias(), {("A1", "plain", "app"): ["app"], ("A2", "plain", "late"): ["app"]})


# --------------------------------------------------------------------------------------------
# Randomized histories vs the model, with I1 / I2
# --------------------------------------------------------------------------------------------
POOLS = {
    "plain": (["p0", "p1", "p2", "p3"], ["1.0.0", "1.1.0", "1.2.0", "2.0.0"], {}),
    "wren": (["w0", "w1", "w2"], ["1.0.0", "1.1.0-rc.1", "1.1.0", "2.0.0"], {}),
    "heron": (["h0", "h1", "h2"], ["1.0", "1.1", "2.0"], {"1.0": "1.0.0", "1.1": "1.1.0.0", "2.0": "2.0.0"}),
}


def pick_range(rnd, eco):
    vs = POOLS[eco][1]
    from lib import cmp
    while True:
        a = rnd.choice([None] + vs)
        b = rnd.choice([None] + vs)
        if a is None or b is None or cmp(eco, a, b) < 0:
            return {"introduced": a, "fixed": b}


class RandomHistory:
    def __init__(self, seed, ndeps=4, ndays=14):
        self.rnd = random.Random(seed)
        self.deps = [{"deployment_id": f"d{i}", "team_id": "t1" if i % 2 else "t2", "criticality": self.rnd.randint(1, 5),
                      "windows": sorted(self.rnd.sample(range(7), self.rnd.randint(1, 7)))} for i in range(1, ndeps + 1)]
        reset(base_reset(deployments=self.deps))
        self.w = World(self.deps)
        self.ndays = ndays
        self.captured = {}   # day -> {"summary": raw, "exposures": raw, "dep:dX": raw}
        self.aid = 0
        self.active_days = []

    def released_pairs(self):
        return [k for k in self.w.rel]

    def ev_release(self, day):
        eco = self.rnd.choice(list(POOLS))
        pkgs, vs, _ = POOLS[eco]
        pkg, ver = self.rnd.choice(pkgs), self.rnd.choice(vs)
        from lib import cmp
        if any(cmp(eco, ver, t) == 0 for t, _ in self.w.rel.get((eco, pkg), [])):
            return
        rq = []
        others = [p for p in pkgs if p != pkg]
        for q in self.rnd.sample(others, self.rnd.randint(0, min(3, len(others)))):
            rq.append({"package": q, "range": pick_range(self.rnd, eco)})
        r = release(pkg, ver, day, eco=eco, requires=rq)
        assert r.status == 201, r
        assert r.body["release"]["requires"] == rq, r
        self.w.release(eco, pkg, ver, day, rq)

    def ev_advisory(self, day):
        eco = self.rnd.choice(list(POOLS))
        pkg = self.rnd.choice(POOLS[eco][0])
        self.aid += 1
        aid = f"A{self.aid:03d}"
        ranges = [pick_range(self.rnd, eco) for _ in range(self.rnd.randint(1, 2))]
        sev = self.rnd.choice([10, 39, 40, 69, 70, 89, 90, 100])
        r = advisory(aid, pkg, ranges, sev, day, eco=eco)
        assert r.status == 201, r
        self.w.advisory(aid, eco, pkg, ranges, sev, day)

    def ev_exploit(self, day):
        cands = [a for a, v in self.w.advs.items() if v["exploited_day"] is None]
        if not cands:
            return
        aid = self.rnd.choice(cands)
        r = exploited(aid, day)
        assert r.status == 200, r
        self.w.exploit(aid, day)

    def ev_scan(self, day):
        dep = self.rnd.choice(self.deps)["deployment_id"]
        keys = list(self.w.rel)
        self.rnd.shuffle(keys)
        ents = []
        for (eco, pkg) in keys[: self.rnd.randint(0, 6)]:
            t, _ = self.rnd.choice(self.w.rel[(eco, pkg)])
            alt = POOLS[eco][2].get(t)
            ents.append((eco, pkg, alt if alt and self.rnd.random() < 0.4 else t))
        r = scan(dep, day, ents)
        assert r.status == 200, r
        self.w.scan(dep, day, ents)

    def ev_change(self, day):
        dep = self.rnd.choice(self.deps)["deployment_id"]
        f = {}
        if self.rnd.random() < 0.7:
            f["criticality"] = self.rnd.randint(1, 5)
        if not f or self.rnd.random() < 0.5:
            f["windows"] = sorted(self.rnd.sample(range(7), self.rnd.randint(1, 7)))
        r = change(dep, day, **f)
        assert r.status == 200, r
        self.w.change(dep, day, f.get("criticality"), f.get("windows"))

    def live(self):
        out = {"summary": summary().raw, "exposures": exposures(OPS, "?limit=500").raw}
        for d in self.deps:
            out["dep:" + d["deployment_id"]] = deployment(d["deployment_id"]).raw
        return out

    def run(self):
        day = 0
        for day in range(self.ndays + 1):
            if self.rnd.random() < 0.2 and day not in (0,):
                continue  # a day with no request at all
            for _ in range(self.rnd.randint(0, 7)):
                self.rnd.choices([self.ev_release, self.ev_advisory, self.ev_exploit, self.ev_scan, self.ev_change],
                                 weights=[5, 3, 1, 5, 1])[0](day)
            r = plan(day, 0)   # marks the day as the highest accepted day; changes nothing
            assert r.status == 201, r
            self.w.touch(day)
            self.w.end_day(day)
            self.active_days.append(day)
            self.captured[day] = self.live()
        return self


def expect_exposures(w, d):
    return w.at(d).exposures(d)


class TestRandomHistories(unittest.TestCase):
    def test_histories(self):
        n = int(os.environ.get("SEEDS", "8"))
        for seed in range(1, n + 1):
            with self.subTest(seed=seed):
                self.one(seed)

    def one(self, seed):
        h = RandomHistory(seed).run()
        w = h.w
        highest = w.highest
        # --- live answers now (no as_of) vs model at highest, I2
        live_sum = summary()
        self.assertEqual(live_sum.body, w.summary(highest), ("live summary vs model", seed))
        live_ex = all_exposures()
        self.assertEqual(live_ex, w.exposures(highest), ("live exposures vs model", seed))
        self.assertEqual(summary(f"?as_of={highest}").raw, live_sum.raw, ("I2 summary", seed))
        self.assertEqual(exposures(OPS, f"?limit=500&as_of={highest}").raw, exposures(OPS, "?limit=500").raw, ("I2 exposures", seed))
        for d in h.deps:
            did = d["deployment_id"]
            self.assertEqual(deployment(did, qs=f"?as_of={highest}").raw, deployment(did).raw, ("I2 deployment", seed, did))
        # --- I1 and the model on every active day; model on every day (incl. days without requests)
        for D in range(0, highest + 1):
            m = w.at(D)
            es = all_exposures_asof(D)
            self.assertEqual(es, m.exposures(D), ("as_of exposures vs model", seed, D))
            s = summary(f"?as_of={D}")
            self.assertEqual((s.status, s.body), (200, m.summary(D)), ("as_of summary vs model", seed, D))
            for d in h.deps:
                did = d["deployment_id"]
                r = deployment(did, qs=f"?as_of={D}")
                exp = m.deployment(did)
                got = dict(r.body["deployment"])
                got["windows"] = sorted(got["windows"])
                self.assertEqual((r.status, got), (200, exp), ("as_of deployment vs model", seed, D, did))
            if D in h.captured:
                cap = h.captured[D]
                self.assertEqual(summary(f"?as_of={D}").raw, cap["summary"], ("I1 summary", seed, D))
                self.assertEqual(exposures(OPS, f"?limit=500&as_of={D}").raw, cap["exposures"], ("I1 exposures", seed, D))
                for d in h.deps:
                    self.assertEqual(deployment(d["deployment_id"], qs=f"?as_of={D}").raw, cap["dep:" + d["deployment_id"]],
                                     ("I1 deployment", seed, D, d["deployment_id"]))
        # --- other query parameters apply with as_of; team scoping
        D = max(0, highest // 2)
        m = w.at(D)
        full = m.exposures(D)
        for dep in ("d1", "d2"):
            self.assertEqual(all_exposures_asof(D, qs=f"?deployment_id={dep}"), [e for e in full if e["deployment_id"] == dep], ("dep filter", seed))
        for eco in ("plain", "wren", "heron", "crane"):
            self.assertEqual(all_exposures_asof(D, qs=f"?ecosystem={eco}"), [e for e in full if e["ecosystem"] == eco], ("eco filter", seed, eco))
        self.assertEqual(all_exposures_asof(D, token=T1), [e for e in full if int(e["deployment_id"][1:]) % 2 == 1], ("team view", seed))
        self.assertEqual(all_exposures_asof(D, token=T2), [e for e in full if int(e["deployment_id"][1:]) % 2 == 0], ("team 2 view", seed))
        # paging
        got, after = [], None
        while True:
            q = f"?limit=2&as_of={D}" + (f"&after={after}" if after else "")
            r = exposures(OPS, q)
            self.assertEqual(r.status, 200, r)
            self.assertLessEqual(len(r.body["exposures"]), 2)
            got += r.body["exposures"]
            if not r.body["has_more"]:
                break
            after = f"{got[-1]['deployment_id']}/{got[-1]['advisory_id']}"
        self.assertEqual(got, full, ("paging", seed))
        # stale/idempotency: reads with as_of never move the highest accepted day
        self.assertEqual(summary().body["day"], highest)


class TestAsOfScenarios(unittest.TestCase):
    """Hand-written expectations for R7."""

    def setUp(self):
        reset(base_reset(deployments=[{"deployment_id": "d1", "team_id": "t1", "criticality": 2, "windows": [0, 3]},
                                      {"deployment_id": "d2", "team_id": "t2", "criticality": 4, "windows": ALLW}]))
        rel("libz", "1.0.0", day=0)
        rel("libz", "1.1.0", day=0)
        rel("app", "1.0.0", [R("libz", "1.0.0", "2.0.0")], day=0)

    def test_open_close_reopen_and_weights(self):
        adv("A1", "libz", [R0(None, "1.1.0")], sev=95, day=2)   # fix_by = opened + 7
        sc("d1", 3, [("libz", "1.0.0"), ("app", "1.0.0")])      # opens day 3, fix_by 10
        self.assertEqual(exploited("A1", 5).status, 200)
        r = change("d1", 6, criticality=5)
        self.assertEqual(r.status, 200)
        sc("d1", 9, [("libz", "1.1.0")])                         # closes on day 9
        sc("d1", 12, [("libz", "1.0.0")])                        # new exposure on day 12 (fix_by 19)
        self.assertEqual(plan(14, 0).status, 201)
        # day 2: advisory published, nothing runs
        self.assertEqual(all_exposures_asof(2), [])
        self.assertEqual(summary("?as_of=2").body, {"day": 2, "open_exposures": 0, "overdue": 0, "exploited_open": 0, "risk": 0})
        # day 4: exposure opened day 3, not exploited, via [app]
        e = all_exposures_asof(4)
        self.assertEqual([(x["opened_day"], x["fix_by"], x["exploited"], x["overdue"], x["via"], x["version"]) for x in e],
                         [(3, 10, False, False, ["app"], "1.0.0")])
        self.assertEqual(summary("?as_of=4").body["risk"], 2 * 95)
        # day 5: exploited from day 5 on
        e = all_exposures_asof(5)
        self.assertTrue(e[0]["exploited"])
        self.assertEqual(summary("?as_of=5").body, {"day": 5, "open_exposures": 1, "overdue": 0, "exploited_open": 1, "risk": 2 * 95 * 10})
        # day 6: criticality 5 from day 6 on
        self.assertEqual(summary("?as_of=6").body["risk"], 5 * 95 * 10)
        # day 10: overdue only after fix_by (10): not overdue at 10, overdue at 11? exposure closed at 9
        self.assertEqual(all_exposures_asof(8)[0]["overdue"], False)
        self.assertEqual(summary("?as_of=8").body["risk"], 5 * 95 * 10)
        # day 9..11: closed
        for d in (9, 10, 11):
            self.assertEqual(all_exposures_asof(d), [], d)
            self.assertEqual(summary(f"?as_of={d}").body["risk"], 0, d)
        # day 12: reopened as a new exposure
        e = all_exposures_asof(12)
        self.assertEqual([(x["opened_day"], x["fix_by"], x["exploited"], x["overdue"]) for x in e], [(12, 19, True, False)])
        # the same view later: as_of 14 = live
        self.assertEqual(all_exposures_asof(14), all_exposures())

    def test_overdue_is_strictly_greater_than_fix_by_at_as_of(self):
        adv("A1", "libz", [R0(None, "1.1.0")], sev=95, day=0)
        sc("d1", 1, [("libz", "1.0.0")])      # fix_by 8
        self.assertEqual(plan(20, 0).status, 201)
        self.assertFalse(all_exposures_asof(8)[0]["overdue"])
        self.assertTrue(all_exposures_asof(9)[0]["overdue"])
        s8, s9 = summary("?as_of=8").body, summary("?as_of=9").body
        self.assertEqual((s8["overdue"], s8["risk"]), (0, 2 * 95))
        self.assertEqual((s9["overdue"], s9["risk"]), (1, 2 * 95 * 5))
        # the live view at 20 is overdue; as_of keeps its own day
        self.assertTrue(all_exposures()[0]["overdue"])

    def test_same_day_open_and_close_leaves_no_trace_at_end_of_day(self):
        adv("A1", "libz", [R0(None, "1.1.0")], sev=50, day=1)
        sc("d1", 2, [("libz", "1.0.0")])
        sc("d1", 2, [("libz", "1.1.0")])
        self.assertEqual(plan(3, 0).status, 201)
        self.assertEqual(all_exposures_asof(2), [])
        self.assertEqual(all_exposures_asof(1), [])

    def test_deployment_as_of(self):
        d0 = deployment("d1", qs="?as_of=0").body["deployment"]
        self.assertEqual((d0["criticality"], d0["windows"], d0["packages"], d0["last_scan_day"]), (2, [0, 3], [], None))
        sc("d1", 2, [("libz", "1.0.0")])
        self.assertEqual(change("d1", 4, criticality=5, windows=[1, 4]).status, 200)
        sc("d1", 6, [("app", "1.0.0"), ("libz", "1.1.0")])
        self.assertEqual(plan(8, 0).status, 201)
        for D, crit, win, pk, lsd in ((0, 2, [0, 3], [], None), (1, 2, [0, 3], [], None),
                                      (2, 2, [0, 3], [("libz", "1.0.0")], 2), (3, 2, [0, 3], [("libz", "1.0.0")], 2),
                                      (4, 5, [1, 4], [("libz", "1.0.0")], 2), (5, 5, [1, 4], [("libz", "1.0.0")], 2),
                                      (6, 5, [1, 4], [("app", "1.0.0"), ("libz", "1.1.0")], 6),
                                      (8, 5, [1, 4], [("app", "1.0.0"), ("libz", "1.1.0")], 6)):
            d = deployment("d1", qs=f"?as_of={D}").body["deployment"]
            self.assertEqual(d["criticality"], crit, D)
            self.assertEqual(sorted(d["windows"]), win, D)
            self.assertEqual([(p["package"], p["version"]) for p in d["packages"]], pk, D)
            self.assertEqual(d["last_scan_day"], lsd, D)
            self.assertEqual(d["deployment_id"], "d1")
            self.assertEqual(d["team_id"], "t1")

    def test_empty_scan_still_counts_as_the_latest_scan(self):
        sc("d1", 2, [("libz", "1.0.0")])
        sc("d1", 3, [])
        self.assertEqual(plan(4, 0).status, 201)
        d = deployment("d1", qs="?as_of=3").body["deployment"]
        self.assertEqual((d["packages"], d["last_scan_day"]), ([], 3))
        d = deployment("d1", qs="?as_of=2").body["deployment"]
        self.assertEqual((len(d["packages"]), d["last_scan_day"]), (1, 2))

    def test_exposure_version_and_via_as_they_were(self):
        rel("app", "2.0.0", [], day=0)
        adv("A1", "libz", [R0(None, "1.1.0")], sev=50, day=1)
        sc("d1", 2, [("libz", "1.0.0"), ("app", "1.0.0")])
        sc("d1", 4, [("libz", "1.0.0"), ("app", "2.0.0")])   # libz is top-level now
        self.assertEqual(plan(5, 0).status, 201)
        self.assertEqual([e["via"] for e in all_exposures_asof(3)], [["app"]])
        self.assertEqual([e["via"] for e in all_exposures_asof(4)], [["libz"]])
        self.assertEqual([e["via"] for e in all_exposures()], [["libz"]])

    def test_exploited_flag_uses_as_of(self):
        adv("A1", "libz", [R0(None, "1.1.0")], sev=50, day=1)
        sc("d1", 2, [("libz", "1.0.0")])
        self.assertEqual(exploited("A1", 4).status, 200)
        self.assertEqual(plan(6, 0).status, 201)
        self.assertFalse(all_exposures_asof(3)[0]["exploited"])
        self.assertTrue(all_exposures_asof(4)[0]["exploited"])
        self.assertEqual(summary("?as_of=3").body["exploited_open"], 0)
        self.assertEqual(summary("?as_of=4").body["exploited_open"], 1)

    def test_advisory_published_later_does_not_exist_earlier(self):
        sc("d1", 1, [("libz", "1.0.0")])
        adv("A1", "libz", [R0(None, "1.1.0")], sev=50, day=3)
        self.assertEqual(all_exposures_asof(2), [])
        e = all_exposures_asof(3)
        self.assertEqual([(x["opened_day"]) for x in e], [3])


if __name__ == "__main__":
    unittest.main()
