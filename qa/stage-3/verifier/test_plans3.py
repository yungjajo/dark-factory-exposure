"""R5/R9 (stage-3 "Plans", "A starting policy"): rule 3 third sentence, rule 4 (exhaustive oracle), policy.
Test ids PL*. Env: EXPOSURE_BASE."""
import functools
import random
import unittest
from common import *
import model3
import oracle

ALLDAYS = [0, 1, 2, 3, 4, 5, 6]


def deps_reset(n=1, crit=3, windows=ALLDAYS):
    std_reset(deployments=[{"deployment_id": "d%d" % (i + 1), "team_id": "t1" if i % 2 == 0 else "t2",
                            "criticality": crit, "windows": windows} for i in range(n)])


def plan(day, slots):
    s, j = post("/plans", OPS, {"day": day, "slots": slots})
    return s, j


def key_set(j):
    return sorted((u["deployment_id"], u["ecosystem"], u["package"], u["version"]) for u in j["plan"]["upgrades"])


def spec_example():
    """Stage-3 'Plans' worked example, verbatim."""
    deps_reset(1)
    for v in ["1.0.0", "1.1.0", "2.0.0"]:
        release("libz", v)
    release("api", "1.0.0", requires=[req("libz", None, "1.1.0")])
    release("worker", "1.0.0", requires=[req("libz", None, "1.1.0")])
    release("api", "2.0.0", requires=[req("libz", "1.1.0", None)])
    release("worker", "2.0.0", requires=[req("libz", "1.1.0", "2.0.0")])
    assert advisory("A1", "libz", [rng(None, "1.1.0")], sev=60)[0] == 201
    assert scan("d1", [("libz", "1.0.0"), ("api", "1.0.0"), ("worker", "1.0.0")], 1)[0] == 200


class SpecExample(unittest.TestCase):
    def test_PL1_three_slots_close_it_with_api_worker_libz_1_1_0(self):
        spec_example()
        s, j = plan(7, 3)
        self.assertEqual(s, 201, j)
        self.assertEqual(key_set(j), [("d1", "plain", "api", "2.0.0"), ("d1", "plain", "libz", "1.1.0"), ("d1", "plain", "worker", "2.0.0")])
        self.assertEqual(j["plan"]["slots"], 3)

    def test_PL2_more_slots_same_plan(self):
        spec_example()
        s, j = plan(7, 1000)
        self.assertEqual(key_set(j), [("d1", "plain", "api", "2.0.0"), ("d1", "plain", "libz", "1.1.0"), ("d1", "plain", "worker", "2.0.0")])

    def test_PL3_two_slots_no_set_fits_exposure_may_stay_open(self):
        spec_example()
        for slots in (2, 1, 0):
            spec_example()
            s, j = plan(7, slots)
            self.assertEqual(s, 201)
            self.assertEqual(key_set(j), [], "slots %d: any upgrade here breaks a requirement or closes nothing" % slots)

    def test_PL4_never_libz_2_0_0(self):
        spec_example()
        s, j = plan(7, 5)
        self.assertNotIn(("d1", "plain", "libz", "2.0.0"), key_set(j))

    def test_PL5_requirement_on_upgraded_package_blocks_unrelated_upgrades(self):
        """(b): upgrading libz alone to 1.1.0 would break api 1.0.0's requirement (libz below 1.1.0)."""
        deps_reset(1)
        for v in ["1.0.0", "1.1.0"]:
            release("libz", v)
        release("api", "1.0.0", requires=[req("libz", None, "1.1.0")])
        advisory("A1", "libz", [rng(None, "1.1.0")], sev=60)
        scan("d1", [("libz", "1.0.0"), ("api", "1.0.0")], 1)
        s, j = plan(7, 5)
        self.assertEqual(key_set(j), [])

    def test_PL6_requirement_of_upgraded_package_must_hold_after(self):
        """(a): the oldest closing libz needs a helper package the deployment does not run."""
        deps_reset(1)
        release("libz", "1.0.0")
        release("libz", "1.1.0", requires=[req("helper", "1.0.0", None)])
        release("libz", "1.2.0", requires=[req("other", None, None)])
        release("helper", "1.0.0")
        advisory("A1", "libz", [rng(None, "1.1.0")], sev=60)
        scan("d1", [("libz", "1.0.0")], 1)
        s, j = plan(7, 5)
        self.assertEqual(key_set(j), [], "1.1.0 needs helper (absent), 1.2.0 needs other (absent)")
        # now the deployment also runs helper below the range
        deps_reset(1)
        release("libz", "1.0.0")
        release("libz", "1.1.0", requires=[req("helper", "1.0.0", None)])
        release("helper", "0.9.0"); release("helper", "1.0.0")
        advisory("A1", "libz", [rng(None, "1.1.0")], sev=60)
        scan("d1", [("libz", "1.0.0"), ("helper", "0.9.0")], 1)
        s, j = plan(7, 5)
        self.assertEqual(key_set(j), [("d1", "plain", "helper", "1.0.0"), ("d1", "plain", "libz", "1.1.0")])
        # with one slot nothing fits: fewer slots than the set needs
        deps_reset(1)
        release("libz", "1.0.0")
        release("libz", "1.1.0", requires=[req("helper", "1.0.0", None)])
        release("helper", "0.9.0"); release("helper", "1.0.0")
        advisory("A1", "libz", [rng(None, "1.1.0")], sev=60)
        scan("d1", [("libz", "1.0.0"), ("helper", "0.9.0")], 1)
        s, j = plan(7, 1)
        self.assertEqual(key_set(j), [])

    def test_PL7_set_must_be_within_one_deployment_and_frozen_or_out_of_window_means_none(self):
        spec_example()
        # day 8 -> weekday 1: window includes all days here; use a freeze instead
        post("/freezes", OPS, {"deployment_id": "d1", "from": 7, "until": 7, "day": 2})
        s, j = plan(7, 5)
        self.assertEqual(key_set(j), [])
        s, j = plan(8, 5)
        self.assertEqual(len(key_set(j)), 3)

    def test_PL8_out_of_window(self):
        deps_reset(1, windows=[3])
        spec_example_on_existing()
        s, j = plan(7, 5)       # 7 % 7 = 0, not in {3}
        self.assertEqual(key_set(j), [])
        s, j = plan(10, 5)      # 10 % 7 = 3
        self.assertEqual(len(key_set(j)), 3)

    def test_PL9_shared_slot_for_non_plain_ecosystems_in_a_set(self):
        """Set of upgrades on two deployments: set search is per deployment; shared slots count once across deployments."""
        deps_reset(2)
        for v in ["1.0.0", "1.1.0", "2.0.0"]:
            release("libz", v, eco="wren")
        release("api", "1.0.0", eco="wren", requires=[req("libz", None, "1.1.0")])
        release("api", "2.0.0", eco="wren", requires=[req("libz", "1.1.0", None)])
        advisory("A1", "libz", [rng(None, "1.1.0")], sev=60, eco="wren")
        for d in ("d1", "d2"):
            scan(d, [("wren", "libz", "1.0.0"), ("wren", "api", "1.0.0")], 1)
        # D8 policy: each deployment needs {api 2.0.0, libz 1.1.0}; wren upgrades to one version share a slot across deployments -> 2 slots serve both
        s, j = plan(7, 2)
        got = key_set(j)
        self.assertEqual(got, [("d1", "wren", "api", "2.0.0"), ("d1", "wren", "libz", "1.1.0"),
                               ("d2", "wren", "api", "2.0.0"), ("d2", "wren", "libz", "1.1.0")])
        # plain would not share: separate check below
        deps_reset(2)
        for v in ["1.0.0", "1.1.0", "2.0.0"]:
            release("libz", v)
        release("api", "1.0.0", requires=[req("libz", None, "1.1.0")])
        release("api", "2.0.0", requires=[req("libz", "1.1.0", None)])
        advisory("A1", "libz", [rng(None, "1.1.0")], sev=60)
        for d in ("d1", "d2"):
            scan(d, [("libz", "1.0.0"), ("api", "1.0.0")], 1)
        s, j = plan(7, 3)
        self.assertEqual(len(key_set(j)), 2)       # plain: 4 slots for both deployments; 3 slots fit only one
        s, j = plan(8, 4)
        self.assertEqual(len(key_set(j)), 4)


def spec_example_on_existing():
    for v in ["1.0.0", "1.1.0", "2.0.0"]:
        release("libz", v)
    release("api", "1.0.0", requires=[req("libz", None, "1.1.0")])
    release("worker", "1.0.0", requires=[req("libz", None, "1.1.0")])
    release("api", "2.0.0", requires=[req("libz", "1.1.0", None)])
    release("worker", "2.0.0", requires=[req("libz", "1.1.0", "2.0.0")])
    advisory("A1", "libz", [rng(None, "1.1.0")], sev=60)
    scan("d1", [("libz", "1.0.0"), ("api", "1.0.0"), ("worker", "1.0.0")], 1)


# ---------------------------------------------------------------- randomized: exhaustive rule 3/4 oracle + policy
POOL = {
    "plain": ["1.0.0", "1.1.0", "1.2.0", "2.0.0", "3.0.0"],
    "wren": ["1.0.0-rc.1", "1.0.0", "1.1.0", "2.0.0", "2.1.0"],
    "heron": ["1.0", "1.1", "1.2rc1", "1.2", "2.0"],
    "crane": ["1.0", "1.1~rc1", "1.1", "1.2", "2:0.1"],
}


def srt(eco, vs):
    return sorted(vs, key=functools.cmp_to_key(lambda a, b: oracle.cmp(eco, a, b)))


def build(seed):
    rnd = random.Random(seed)
    w = model3.W()
    nd = rnd.randint(2, 3)
    deps = []
    for i in range(nd):
        wins = sorted(rnd.sample(range(7), rnd.choice([5, 6, 7])))
        deps.append({"deployment_id": "d%d" % (i + 1), "team_id": "t1" if i % 2 == 0 else "t2",
                     "criticality": rnd.randint(1, 5), "windows": wins})
        w.dep["d%d" % (i + 1)] = {"crit": deps[-1]["criticality"], "windows": wins}
        w.run["d%d" % (i + 1)] = {}
    std_reset(deployments=deps)
    ecos = ["plain"] + [rnd.choice(["wren", "heron", "crane", "plain"])]
    ecos = list(dict.fromkeys(ecos))
    names = ["a", "b", "c", "d"]
    pkgs = [(e, n) for e in ecos for n in names[: rnd.choice([3, 4])]]
    for (e, n) in pkgs:
        vs = srt(e, rnd.sample(POOL[e], rnd.randint(2, 4)))
        w.releases[(e, n)] = []
    for (e, n) in pkgs:
        for v in [t for t in srt(e, rnd.sample(POOL[e], rnd.randint(2, 4)))]:
            rq = []
            others = [m for (ee, m) in pkgs if ee == e and m != n]
            for q in rnd.sample(others, min(len(others), rnd.choice([0, 0, 1, 1, 2]))):
                pv = POOL[e]
                lo, hi = None, None
                if rnd.random() < .7:
                    pair = srt(e, rnd.sample(pv, 2))
                    lo = pair[0] if rnd.random() < .6 else None
                    hi = pair[1] if rnd.random() < .7 or lo is None else None
                rq.append(req(q, lo, hi))
            if any(t == v for t, _ in w.releases[(e, n)]):
                continue
            s, j = release(n, v, 0, eco=e, requires=rq)
            if s != 201:      # a same-version alias of an earlier pick
                assert s == 409, j
                continue
            w.releases[(e, n)].append((v, rq))
    for aid in range(rnd.randint(2, 5)):
        e, n = rnd.choice(pkgs)
        vs = [t for t, _ in w.releases[(e, n)]]
        if len(vs) < 2:
            continue
        a, b = srt(e, rnd.sample(vs, 2))
        ranges = [{"introduced": rnd.choice([None, a]), "fixed": b}]
        sev = rnd.choice([10, 45, 75, 95, 60])
        s, j = advisory("A%d" % aid, n, ranges, sev=sev, day=0, eco=e)
        assert s == 201, j
        w.adv["A%d" % aid] = {"eco": e, "pkg": n, "ranges": ranges, "sev": sev, "exploited_day": None}
    for d in w.run:
        chosen = rnd.sample(pkgs, rnd.randint(2, min(4, len(pkgs))))
        run = {}
        for (e, n) in chosen:
            ts = [t for t, _ in w.releases[(e, n)]]
            if ts:
                run[(e, n)] = srt(e, ts)[0] if rnd.random() < .6 else rnd.choice(ts)
        w.run[d] = run
        s, j = scan(d, [(e, n, v) for (e, n), v in run.items()], 1)
        assert s == 200, j
    for aid in rnd.sample(sorted(w.adv), min(1, len(w.adv))):
        s, j = post("/advisories/%s/exploited" % aid, FEED, {"day": 2})
        assert s == 200, j
        w.adv[aid]["exploited_day"] = 2
    # a yank and a freeze
    if pkgs and rnd.random() < .7:
        e, n = rnd.choice(pkgs)
        ts = [t for t, _ in w.releases[(e, n)]]
        if ts:
            v = rnd.choice(ts)
            s, j = post("/yanks", FEED, {"ecosystem": e, "package": n, "version": v, "day": 3})
            assert s == 200, j
            w.yanked.setdefault((e, n), []).append(v)
    day = 7
    if rnd.random() < .4:
        d = rnd.choice(sorted(w.dep))
        s, j = post("/freezes", OPS, {"deployment_id": d, "from": 7, "until": 9, "day": 4})
        assert s == 201, j
        w.freezes.setdefault(d, []).append((7, 9))
    fix_by = {(e["deployment_id"], e["advisory_id"]): e["fix_by"] for e in expos(OPS, "?limit=500")["exposures"]}
    # sanity: the model's open exposures are exactly the service's
    got = sorted((e["deployment_id"], e["advisory_id"]) for e in expos(OPS, "?limit=500")["exposures"])
    assert got == sorted((d, a) for (d, a, _, _, _) in w.open_exposures()), (seed, got)
    return w, fix_by, day, rnd


class Randomized(unittest.TestCase):
    N = int(__import__("os").environ.get("PLAN_SEEDS", "40"))

    def test_PL10_every_plan_is_valid_under_rules_1_to_5_exhaustive(self):
        nonempty = 0
        for seed in range(1, self.N + 1):
            for slots in (1, 2, 3, 5):
                w, fix_by, day, rnd = build(seed)
                s, j = plan(day, slots)
                self.assertEqual(s, 201, (seed, j))
                bad = model3.check_plan(w, j["plan"], day, slots)
                self.assertEqual(bad, [], "seed %d slots %d plan %s" % (seed, slots, j["plan"]["upgrades"]))
                nonempty += bool(j["plan"]["upgrades"])
        self.assertGreater(nonempty, self.N // 2, "scenarios should mostly produce upgrades")

    def test_PL11_policy_equals_oracle_where_the_minimal_set_is_unique(self):
        compared = skipped = sets_used = 0
        for seed in range(1, self.N + 1):
            for slots in (2, 4, 1000):
                w, fix_by, day, rnd = build(seed)
                pol, amb = model3.policy_plan(w, day, slots, fix_by)
                s, j = plan(day, slots)
                self.assertEqual(s, 201, (seed, j))
                got = {(u["deployment_id"], u["ecosystem"], u["package"]): u["version"] for u in j["plan"]["upgrades"]}
                if amb:
                    skipped += 1
                    # still: same number of upgrades is NOT required; validity is covered by PL10
                    continue
                self.assertEqual(set(got), set(pol), "seed %d slots %d\n got %s\n exp %s" % (seed, slots, got, pol))
                for k, v in got.items():
                    self.assertEqual(oracle.cmp(k[1], v, pol[k]), 0, (seed, slots, k, v, pol[k]))
                    self.assertEqual(w.release_of(k[1], k[2], v)[0], v, "version named as released")
                compared += 1
        self.assertGreater(compared, self.N, "policy comparisons: %d compared, %d ambiguous" % (compared, skipped))

    def test_PL12_one_plan_per_day_idempotent_and_stage1_errors_remain(self):
        w, fix_by, day, rnd = build(3)
        s1, j1 = plan(day, 4)
        s2, j2 = plan(day, 5)
        self.assertEqual((s2, err_code(j2)), (409, "already_planned"))
        k = uniq("p")
        a = call("POST", "/plans", OPS, {"day": day + 1, "slots": 3}, key=k)
        b = call("POST", "/plans", OPS, {"day": day + 1, "slots": 3}, key=k)
        self.assertEqual((a[0], a[1]), (b[0], b[1]))
        self.assertEqual(err_code(post("/plans", OPS, {"day": day, "slots": 1001})[1]), "validation_failed")
        self.assertEqual(err_code(post("/plans", OPS, {"day": day + 5, "slots": -1})[1]), "validation_failed")


if __name__ == "__main__":
    unittest.main()
