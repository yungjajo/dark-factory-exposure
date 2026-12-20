"""R5, R9: plan rules 3 (with requirements) and 4 (sets of upgrades of one deployment), the worked example of stage-3.md,
and the starting policy -- against an independent exhaustive oracle (model3: D6/D7 from the requirements note, which
restate the spec text).  Spec-first, black-box.  RAND env var sets the number of random worlds (default 40)."""
import os
import random
import unittest

from lib import *
from model3 import World, d6_plan, d6_deployment, rule4_violation, policy, plan_slots, candidates

R = req
ALLW = [0, 1, 2, 3, 4, 5, 6]


class Env:
    """Keeps the service and the model in sync."""

    def __init__(self, deps):
        reset(base_reset(deployments=deps))
        self.w = World(deps)
        self.aid = 0

    def rel(self, pkg, ver, requires=None, eco="plain", day=0):
        r = release(pkg, ver, day, eco=eco, requires=requires)
        assert r.status == 201, r
        self.w.release(eco, pkg, ver, day, requires or [])

    def adv(self, pkg, ranges, eco="plain", sev=50, day=1, aid=None):
        self.aid += 1
        aid = aid or f"A{self.aid:03d}"
        r = advisory(aid, pkg, ranges, sev, day, eco=eco)
        assert r.status == 201, r
        self.w.advisory(aid, eco, pkg, ranges, sev, day)
        return aid

    def scan(self, dep, pkgs, day=2):
        pkgs = [t if len(t) == 3 else ("plain",) + tuple(t) for t in pkgs]
        r = scan(dep, day, pkgs)
        assert r.status == 200, r
        self.w.scan(dep, day, pkgs)

    def yank(self, pkg, ver, eco="plain", day=3):
        r = yank(pkg, ver, day, eco=eco)
        assert r.status == 200, r
        self.w.yank(eco, pkg, ver)

    def freeze(self, dep, a, b, day=3):
        r = freeze(dep, a, b, day)
        assert r.status == 201, r
        self.w.freezes.setdefault(dep, []).append((a, b))

    def exploit(self, aid, day):
        assert exploited(aid, day).status == 200
        self.w.exploit(aid, day)


def plan_map(r):
    out = {}
    for u in r.body["plan"]["upgrades"]:
        k = (u["ecosystem"], u["package"])
        assert k not in out.setdefault(u["deployment_id"], {}), ("duplicate upgrade", u)
        out[u["deployment_id"]][k] = u["version"]
    return out


def check_rules(tc, w, day, slots, r, label=""):
    tc.assertEqual(r.status, 201, (label, r))
    p = r.body["plan"]
    tc.assertEqual((p["day"], p["slots"]), (day, slots))
    pm = plan_map(r)
    for dep, E in pm.items():
        for (e, pk), v in E.items():
            rl = w.find_release(e, pk, v)
            tc.assertIsNotNone(rl, (label, "not released", dep, e, pk, v))
            tc.assertEqual(rl[0], v, (label, "version must be written as released"))
    tc.assertTrue(d6_plan(w, pm, day, slots), (label, "rule 3 violated", r.body["plan"]))
    viol = rule4_violation(w, pm, day, slots)
    tc.assertIsNone(viol, (label, "rule 4: a closing set of upgrades could still be added", viol, r.body["plan"]))
    return pm


class TestWorkedExample(unittest.TestCase):
    def world(self, yanks=()):
        env = Env([{"deployment_id": "d1", "team_id": "t1", "criticality": 3, "windows": ALLW}])
        for v in ("1.0.0", "1.1.0", "2.0.0"):
            env.rel("libz", v)
        env.rel("api", "1.0.0", [R("libz", None, "1.1.0")])
        env.rel("api", "2.0.0", [R("libz", "1.1.0", None)])
        env.rel("worker", "1.0.0", [R("libz", None, "1.1.0")])
        env.rel("worker", "2.0.0", [R("libz", "1.1.0", "2.0.0")])
        env.adv("libz", [R0(None, "1.1.0")], sev=80)
        env.scan("d1", [("libz", "1.0.0"), ("api", "1.0.0"), ("worker", "1.0.0")])
        for y in yanks:
            env.yank(*y)
        return env

    def test_three_slots_closes_with_the_set(self):
        for slots in (3, 4, 10, 1000):
            env2 = self.world()
            r = plan(7, slots)
            self.assertEqual(r.status, 201, r)
            got = sorted((u["package"], u["version"]) for u in r.body["plan"]["upgrades"])
            self.assertEqual(got, [("api", "2.0.0"), ("libz", "1.1.0"), ("worker", "2.0.0")], (slots, r))
            check_rules(self, env2.w, 7, slots, r)

    def test_never_libz_2(self):
        self.world()
        r = plan(7, 9)
        self.assertNotIn(("libz", "2.0.0"), [(u["package"], u["version"]) for u in r.body["plan"]["upgrades"]])

    def test_two_or_fewer_slots_nothing_fits(self):
        for slots in (0, 1, 2):
            self.world()
            r = plan(7, slots)
            self.assertEqual((r.status, r.body["plan"]["upgrades"]), (201, []), (slots, r))

    def test_yanked_member_of_the_set_blocks_it(self):
        for y in (("worker", "2.0.0"), ("api", "2.0.0"), ("libz", "1.1.0")):
            env = self.world(yanks=[y])
            r = plan(7, 5)
            self.assertEqual(r.status, 201)
            check_rules(self, env.w, 7, 5, r, y)
            self.assertEqual(r.body["plan"]["upgrades"], [], (y, r))

    def test_window_and_freeze_apply_to_the_set(self):
        env = Env([{"deployment_id": "d1", "team_id": "t1", "criticality": 3, "windows": [2]}])
        for v in ("1.0.0", "1.1.0"):
            env.rel("libz", v)
        env.rel("api", "1.0.0", [R("libz", None, "1.1.0")])
        env.rel("api", "2.0.0", [R("libz", "1.1.0", None)])
        env.adv("libz", [R0(None, "1.1.0")])
        env.scan("d1", [("libz", "1.0.0"), ("api", "1.0.0")])
        env.freeze("d1", 9, 9)
        self.assertEqual(plan(8, 5).body["plan"]["upgrades"], [])    # day 8: window 1 -> not in windows
        self.assertEqual(plan(9, 5).body["plan"]["upgrades"], [])    # day 9: window 2 but frozen
        r = plan(16, 2)                                              # day 16: window 2, not frozen
        self.assertEqual(sorted((u["package"], u["version"]) for u in r.body["plan"]["upgrades"]),
                         [("api", "2.0.0"), ("libz", "1.1.0")])
        check_rules(self, env.w, 16, 2, r)


def R0(a=None, b=None):
    return {"introduced": a, "fixed": b}


class TestRule3Requirements(unittest.TestCase):
    def one_dep(self, windows=ALLW):
        return Env([{"deployment_id": "d1", "team_id": "t1", "criticality": 3, "windows": windows}])

    def test_a_requirement_of_an_upgraded_package_must_hold_present_package_needed(self):
        env = self.one_dep()
        env.rel("app", "1.0.0")
        env.rel("app", "2.0.0", [R("ghost")])
        env.adv("app", [R0(None, "2.0.0")])
        env.scan("d1", [("app", "1.0.0")])           # ghost is not run: app 2.0.0's requirement does not hold
        r = plan(7, 5)
        check_rules(self, env.w, 7, 5, r)
        self.assertEqual(r.body["plan"]["upgrades"], [])

    def test_requirement_holds_when_required_package_is_run_inside_range(self):
        env = self.one_dep()
        env.rel("ghost", "1.5.0")
        env.rel("app", "1.0.0")
        env.rel("app", "2.0.0", [R("ghost", "1.0.0", "2.0.0")])
        env.adv("app", [R0(None, "2.0.0")])
        env.scan("d1", [("app", "1.0.0"), ("ghost", "1.5.0")])
        r = plan(7, 5)
        check_rules(self, env.w, 7, 5, r)
        self.assertEqual([(u["package"], u["version"]) for u in r.body["plan"]["upgrades"]], [("app", "2.0.0")])

    def test_requirement_on_an_upgraded_package_must_still_hold(self):
        env = self.one_dep()
        env.rel("libz", "1.0.0")
        env.rel("libz", "2.0.0")
        env.rel("cli", "1.0.0", [R("libz", None, "2.0.0")])   # cli needs libz < 2
        env.adv("libz", [R0(None, "2.0.0")])
        env.scan("d1", [("libz", "1.0.0"), ("cli", "1.0.0")])
        r = plan(7, 5)
        check_rules(self, env.w, 7, 5, r)
        self.assertEqual(r.body["plan"]["upgrades"], [])

    def test_upgrading_both_together_is_judged_as_one_unit(self):
        env = self.one_dep()
        env.rel("libz", "1.0.0")
        env.rel("libz", "2.0.0")
        env.rel("cli", "1.0.0", [R("libz", None, "2.0.0")])
        env.rel("cli", "2.0.0", [R("libz", "2.0.0", None)])
        env.adv("libz", [R0(None, "2.0.0")])
        env.scan("d1", [("libz", "1.0.0"), ("cli", "1.0.0")])
        r = plan(7, 1)
        self.assertEqual(r.body["plan"]["upgrades"], [])      # needs two slots
        r = plan(8, 2)
        check_rules(self, env.w, 8, 2, r)
        self.assertEqual(sorted((u["package"], u["version"]) for u in r.body["plan"]["upgrades"]),
                         [("cli", "2.0.0"), ("libz", "2.0.0")])

    def test_requirements_between_packages_that_are_not_upgraded_are_not_checked(self):
        env = self.one_dep()
        env.rel("libz", "1.0.0")
        env.rel("libz", "1.1.0")
        env.rel("broken", "1.0.0", [R("other", "5.0.0", None)])   # already broken: other 1.0.0 is outside
        env.rel("other", "1.0.0")
        env.adv("libz", [R0(None, "1.1.0")])
        env.scan("d1", [("libz", "1.0.0"), ("broken", "1.0.0"), ("other", "1.0.0")])
        r = plan(7, 3)
        check_rules(self, env.w, 7, 3, r)
        self.assertEqual([(u["package"], u["version"]) for u in r.body["plan"]["upgrades"]], [("libz", "1.1.0")])

    def test_oldest_allowed_version_not_oldest_closing(self):
        env = self.one_dep()
        for v in ("1.0.0", "1.1.0", "1.2.0", "1.3.0"):
            env.rel("libz", v)
        env.rel("cli", "1.0.0", [R("libz", None, "1.2.0")])
        env.rel("cli", "2.0.0", [R("libz", "1.2.0", None)])
        env.adv("libz", [R0(None, "1.1.0")])       # 1.1.0 closes it, but cli 1.0.0 needs < 1.2.0: 1.1.0 is allowed
        env.scan("d1", [("libz", "1.0.0"), ("cli", "1.0.0")])
        r = plan(7, 3)
        check_rules(self, env.w, 7, 3, r)
        self.assertEqual([(u["package"], u["version"]) for u in r.body["plan"]["upgrades"]], [("libz", "1.1.0")])
        # now cli needs libz in [1.2.0, ..): moving libz to 1.1.0 would break it
        env = self.one_dep()
        for v in ("1.0.0", "1.1.0", "1.2.0", "1.3.0"):
            env.rel("libz", v)
        env.rel("cli", "1.0.0", [R("libz", None, "1.1.0")])
        env.adv("libz", [R0(None, "1.1.0")])
        env.scan("d1", [("libz", "1.0.0"), ("cli", "1.0.0")])
        r = plan(7, 3)
        check_rules(self, env.w, 7, 3, r)
        self.assertEqual(r.body["plan"]["upgrades"], [])    # cli 1.0.0 requires libz < 1.1.0; any closing libz breaks it

    def test_requirements_do_not_cross_ecosystems_in_plans(self):
        env = self.one_dep()
        env.rel("libz", "1.0.0", eco="wren")
        env.rel("libz", "2.0.0", eco="wren")
        env.rel("libz", "1.0.0", eco="crane")
        env.rel("app", "1.0.0", [R("libz", None, "2.0.0")], eco="crane")
        env.adv("libz", [R0(None, "2.0.0")], eco="wren")
        env.scan("d1", [("wren", "libz", "1.0.0"), ("crane", "libz", "1.0.0"), ("crane", "app", "1.0.0")])
        r = plan(7, 3)
        check_rules(self, env.w, 7, 3, r)
        self.assertEqual([(u["ecosystem"], u["package"], u["version"]) for u in r.body["plan"]["upgrades"]], [("wren", "libz", "2.0.0")])


# --------------------------------------------------------------------------------------------
# Randomized small worlds
# --------------------------------------------------------------------------------------------
POOLS = {
    "plain": (["a", "b", "c"], ["1.0.0", "1.1.0", "2.0.0", "2.1.0"]),
    "wren": (["w", "x", "y"], ["1.0.0", "1.1.0", "1.2.0-rc.1", "2.0.0"]),
    "heron": (["h", "i"], ["1.0", "1.5", "2.0"]),
}


DENSE = os.environ.get("DENSE") == "1"


def pick_range(rnd, eco):
    vs = POOLS[eco][1]
    if DENSE and rnd.random() < 0.7:     # half-open ranges make coordinated upgrades necessary
        v = rnd.choice(vs[1:-1] or vs)
        return rnd.choice([{"introduced": None, "fixed": v}, {"introduced": v, "fixed": None}])
    while True:
        a = rnd.choice([None] + vs)
        b = rnd.choice([None] + vs)
        if a is None or b is None or cmp(eco, a, b) < 0:
            return {"introduced": a, "fixed": b}


def random_world(seed):
    rnd = random.Random(seed)
    ndeps = rnd.randint(1, 3)
    deps = [{"deployment_id": f"d{i}", "team_id": "t1", "criticality": rnd.randint(1, 5),
             "windows": sorted(rnd.sample(range(7), rnd.randint(3, 7)))} for i in range(1, ndeps + 1)]
    env = Env(deps)
    ecos = rnd.sample(list(POOLS), rnd.randint(1, 2))
    for eco in ecos:
        pkgs, vs = POOLS[eco]
        for pkg in pkgs:
            for v in rnd.sample(vs, rnd.randint(2, len(vs))):
                rq = [{"package": q, "range": pick_range(rnd, eco)}
                      for q in rnd.sample([p for p in pkgs if p != pkg], rnd.randint(1 if DENSE else 0, min(3 if DENSE else 2, len(pkgs) - 1)))]
                env.rel(pkg, v, rq, eco=eco)
    for _ in range(rnd.randint(1, 4)):
        eco = rnd.choice(ecos)
        pkg = rnd.choice(POOLS[eco][0])
        env.adv(pkg, [pick_range(rnd, eco) for _ in range(rnd.randint(1, 2))], eco=eco,
                sev=rnd.choice([20, 50, 80, 95]))
    for d in deps:
        keys = [(e, p) for e in ecos for p in POOLS[e][0]]
        rnd.shuffle(keys)
        ents = []
        for (e, p) in keys[: rnd.randint(1, 4)]:
            t, _ = rnd.choice(env.w.rel[(e, p)])
            ents.append((e, p, t))
        env.scan(d["deployment_id"], ents)
    if rnd.random() < 0.3:
        (e, p), lst = rnd.choice(sorted(env.w.rel.items()))
        env.yank(p, rnd.choice(lst)[0], eco=e)
    if rnd.random() < 0.3:
        env.freeze(rnd.choice(deps)["deployment_id"], 7, 9)
    if rnd.random() < 0.4 and env.w.advs:
        env.exploit(rnd.choice(sorted(env.w.advs)), 4)
    return env, rnd


class TestRandomWorlds(unittest.TestCase):
    def test_rules_and_policy(self):
        n = int(os.environ.get("RAND", "40"))
        exact = used = 0
        for seed in range(1, n + 1):
            env, rnd = random_world(seed)
            days = rnd.sample(range(7, 21), 3)
            days.sort()
            for day in days:
                slots = rnd.choice([1, 2, 3, 5, 12])
                with self.subTest(seed=seed, day=day, slots=slots):
                    r = plan(day, slots)
                    pm = check_rules(self, env.w, day, slots, r, (seed, day, slots))
                    want, used_set = policy(env.w, day, slots)
                    if used_set:
                        used += 1
                    else:
                        exact += 1
                        self.assertEqual(pm, want, ("starting policy (no set step) differs", seed, day, slots))
        print(f"\n[random worlds: {exact} plans matched the policy exactly, {used} needed a set step (rules only)]")


if __name__ == "__main__":
    unittest.main()
