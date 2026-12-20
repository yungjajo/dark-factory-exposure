"""S2 Plans/slots, Yanks, Freezes, starting policy (R8-R10, R13)."""
import unittest
from common import *
import planmodel as pm


class SlotExample(unittest.TestCase):
    """The worked example of S2 'Plans': 3 slots."""

    def setUp(self):
        deps = [{"deployment_id": "d%d" % i, "team_id": "t1", "criticality": 3, "windows": [0, 1, 2, 3, 4, 5, 6]} for i in range(1, 7)]
        std_reset(deployments=deps)
        for v in ["1.9", "2.0", "2.1"]:
            self.assertEqual(release("libz", v, 0, eco="heron")[0], 201)
        for v in ["1.0", "2.0"]:
            self.assertEqual(release("libz", v, 0, eco="crane")[0], 201)
        for v in ["1.0.0", "2.0.0"]:
            self.assertEqual(release("libz", v, 0)[0], 201)
        self.assertEqual(advisory("A1", "libz", [rng(None, "2.0")], sev=80, eco="heron")[0], 201)
        self.assertEqual(advisory("A2", "libz", [rng("2.0", "2.1")], sev=80, eco="heron")[0], 201)
        self.assertEqual(advisory("A3", "libz", [rng(None, "2.0")], sev=80, eco="crane")[0], 201)
        self.assertEqual(advisory("A4", "libz", [rng(None, "2.0.0")], sev=80)[0], 201)
        for d in ["d1", "d2", "d3"]:
            self.assertEqual(scan(d, [("heron", "libz", "1.9")], 1)[0], 200)
        self.assertEqual(scan("d4", [("heron", "libz", "2.0")], 1)[0], 200)
        self.assertEqual(scan("d5", [("crane", "libz", "1.0")], 1)[0], 200)
        self.assertEqual(scan("d6", [("libz", "1.0.0")], 1)[0], 200)

    def test_P1_slots_counted_not_upgrades(self):
        # slots=4 allows: heron 2.0 (d1-3, 1 slot) + heron 2.1 (d4) + crane 2.0 (d5) + plain d6  = 4 slots
        s, j = post("/plans", OPS, {"day": 7, "slots": 4})
        self.assertEqual(s, 201, j)
        ups = j["plan"]["upgrades"]
        for u in ups:
            self.assertIn("ecosystem", u)
        by = {(u["deployment_id"]): u for u in ups}
        # rule 4: fewer than 4 slots only if no further allowed upgrade -> all of d4,d5,d6 and >=1 of d1-3 must be there
        self.assertIn("d4", by); self.assertIn("d5", by); self.assertIn("d6", by)
        self.assertTrue(any(d in by for d in ["d1", "d2", "d3"]))
        self.assertEqual(by["d4"]["version"], "2.1")
        self.assertEqual(by["d5"]["ecosystem"], "crane")
        self.assertEqual(by["d5"]["version"], "2.0")
        self.assertEqual(by["d6"]["version"], "2.0.0")
        for d in ["d1", "d2", "d3"]:
            if d in by:
                self.assertEqual(by[d]["ecosystem"], "heron")
                self.assertIn(by[d]["version"], ("2.0", "2.1"))

    def test_P2_slot_limit_respected(self):
        # slots=3: at most 3 slots. d1-3 share one slot only when to the same version.
        s, j = post("/plans", OPS, {"day": 7, "slots": 3})
        self.assertEqual(s, 201, j)
        ups = j["plan"]["upgrades"]
        keys = set()
        for i, u in enumerate(ups):
            if u["ecosystem"] == "plain":
                keys.add(("plain", i))
            else:
                keys.add((u["ecosystem"], u["package"], u["version"]))
        self.assertLessEqual(len(keys), 3)
        self.assertEqual(len(keys), 3)  # rule 4: further upgrades exist

    def test_P3_slots_one_and_zero(self):
        s, j = post("/plans", OPS, {"day": 7, "slots": 0})
        self.assertEqual((s, j["plan"]["upgrades"]), (201, []))
        s, j = post("/plans", OPS, {"day": 8, "slots": 1})
        ups = j["plan"]["upgrades"]
        keys = {(u["ecosystem"], u["package"], u["version"]) if u["ecosystem"] != "plain" else ("plain", u["deployment_id"]) for u in ups}
        self.assertEqual(len(keys), 1)
        self.assertGreaterEqual(len(ups), 1)

    def test_P4_plain_each_upgrade_own_slot(self):
        deps = [{"deployment_id": "p%d" % i, "team_id": "t1", "criticality": 3, "windows": [0, 1, 2, 3, 4, 5, 6]} for i in range(4)]
        std_reset(deployments=deps)
        release("x", "1.0.0"); release("x", "2.0.0")
        advisory("A", "x", [rng(None, "2.0.0")])
        for d in ["p0", "p1", "p2", "p3"]:
            scan(d, [("x", "1.0.0")], 1)
        s, j = post("/plans", OPS, {"day": 2, "slots": 3})
        self.assertEqual((s, len(j["plan"]["upgrades"])), (201, 3))
        s, j = post("/plans", OPS, {"day": 3, "slots": 10})
        self.assertEqual((s, len(j["plan"]["upgrades"])), (201, 4))

    def test_P5_wren_equivalent_spellings_share_slot(self):
        deps = [{"deployment_id": "w%d" % i, "team_id": "t1", "criticality": 3, "windows": [0, 1, 2, 3, 4, 5, 6]} for i in range(3)]
        std_reset(deployments=deps)
        release("x", "1.0.0", eco="wren"); release("x", "2.0.0+b1", eco="wren")
        advisory("A", "x", [rng(None, "2.0.0")], eco="wren")
        for d in ["w0", "w1", "w2"]:
            scan(d, [("wren", "x", "1.0.0")], 1)
        s, j = post("/plans", OPS, {"day": 2, "slots": 1})
        self.assertEqual(s, 201)
        ups = j["plan"]["upgrades"]
        self.assertGreaterEqual(len(ups), 1)
        for u in ups:
            self.assertEqual(u["version"], "2.0.0+b1")  # named as released
            self.assertEqual(u["ecosystem"], "wren")

    def test_P6_upgrade_names_release_as_released(self):
        std_reset()
        release("x", "2.0", eco="heron"); release("x", "1.0", eco="heron")
        advisory("A", "x", [rng(None, "2.0.0")], eco="heron")  # bound spelled differently
        scan("d3", [("heron", "x", "1.0.0")], 1)
        s, j = post("/plans", OPS, {"day": 2, "slots": 5})
        self.assertEqual(s, 201)
        self.assertEqual(j["plan"]["upgrades"], [{"deployment_id": "d3", "ecosystem": "heron", "package": "x", "version": "2.0"}])


class Yanks(unittest.TestCase):
    def setUp(self):
        std_reset()
        release("libz", "1.0", 0, eco="heron"); release("libz", "2.0", 0, eco="heron"); release("libz", "3.0", 0, eco="heron")
        advisory("A1", "libz", [rng(None, "2.0")], sev=80, eco="heron")
        scan("d3", [("heron", "libz", "1.0")], 1)

    def test_Y1_basic_and_named_as_released(self):
        s, j = post("/yanks", FEED, {"ecosystem": "heron", "package": "libz", "version": "2.0.0", "day": 9})
        self.assertEqual((s, j), (200, {"yank": {"ecosystem": "heron", "package": "libz", "version": "2.0", "day": 9}}))

    def test_Y2_errors(self):
        self.assertEqual(err_code(post("/yanks", FEED, {"ecosystem": "heron", "package": "libz", "version": "9.0", "day": 2})[1]), "unknown_release")
        self.assertEqual(err_code(post("/yanks", FEED, {"package": "libz", "version": "1.0", "day": 2})[1]), "validation_failed")  # plain: not a plain version
        self.assertEqual(err_code(post("/yanks", FEED, {"package": "libz", "version": "1.0.0", "day": 2})[1]), "unknown_release")  # plain libz missing
        self.assertEqual(err_code(post("/yanks", FEED, {"ecosystem": "crane", "package": "libz", "version": "1.0", "day": 2})[1]), "unknown_release")
        s, j = post("/yanks", FEED, {"ecosystem": "heron", "package": "libz", "version": "3.0", "day": 2})
        self.assertEqual(s, 200)
        for v in ["3.0", "3.0.0", "0!3"]:
            s, j = post("/yanks", FEED, {"ecosystem": "heron", "package": "libz", "version": v, "day": 2})
            self.assertEqual((s, err_code(j)), (409, "already_yanked"), v)
        for bad in [{"ecosystem": "x"}, {"version": 3}, {"version": "x" * 70}, {"extra": 1}, {"day": -1}, {"day": "2"}]:
            b = {"ecosystem": "heron", "package": "libz", "version": "1.0", "day": 5}
            b.update(bad)
            self.assertEqual(err_code(post("/yanks", FEED, b)[1]), "validation_failed", bad)
        b = {"ecosystem": "heron", "package": "libz", "day": 5}
        self.assertEqual(err_code(post("/yanks", FEED, b)[1]), "validation_failed")

    def test_Y3_auth_and_idempotency(self):
        b = {"ecosystem": "heron", "package": "libz", "version": "3.0", "day": 2}
        self.assertEqual(call("POST", "/yanks", None, b, key="k")[0], 401)
        self.assertEqual(call("POST", "/yanks", "nope", b, key="k")[0], 401)
        for t in [OPS, SCAN, T1]:
            self.assertEqual(call("POST", "/yanks", t, b, key=uniq())[0], 403, t)
        self.assertEqual(call("POST", "/yanks", FEED, b)[0], 422)  # missing key
        k = uniq()
        r1 = call("POST", "/yanks", FEED, b, key=k)
        r2 = call("POST", "/yanks", FEED, b, key=k)
        self.assertEqual((r1[0], r1[1]), (r2[0], r2[1]))
        self.assertEqual(r1[0], 200)
        r3 = call("POST", "/yanks", FEED, dict(b, version="1.0"), key=k)
        self.assertEqual((r3[0], err_code(r3[1])), (409, "idempotency_key_reuse"))
        # repeat of a refusal replays the refusal
        b2 = dict(b, version="2.0")
        k2 = uniq()
        self.assertEqual(call("POST", "/yanks", FEED, b2, key=k2)[0], 200)
        k3 = uniq()
        bb = dict(b2, day=2)
        a = call("POST", "/yanks", FEED, bb, key=k3); c = call("POST", "/yanks", FEED, bb, key=k3)
        self.assertEqual((a[0], err_code(a[1])), (409, "already_yanked"))
        self.assertEqual((a[0], a[1]), (c[0], c[1]))

    def test_Y4_stale_time_and_day(self):
        post("/yanks", FEED, {"ecosystem": "heron", "package": "libz", "version": "3.0", "day": 10})
        s, j = post("/yanks", FEED, {"ecosystem": "heron", "package": "libz", "version": "2.0", "day": 9})
        self.assertEqual((s, err_code(j)), (409, "stale_time"))
        # stale_time precedes the state check (unknown release)
        s, j = post("/yanks", FEED, {"ecosystem": "heron", "package": "libz", "version": "8.0", "day": 9})
        self.assertEqual((s, err_code(j)), (409, "stale_time"))
        # a 409 does not raise highest day: release at day 10 still works
        self.assertEqual(release("zz", "1.0.0", 10)[0], 201)
        # yank at same day OK
        self.assertEqual(post("/yanks", FEED, {"ecosystem": "heron", "package": "libz", "version": "2.0", "day": 10})[0], 200)
        # day raised only by 200/201: failed yank (unknown) at day 50 does not raise
        s, j = post("/yanks", FEED, {"ecosystem": "heron", "package": "libz", "version": "8.0", "day": 50})
        self.assertEqual((s, err_code(j)), (409, "unknown_release"))
        self.assertEqual(release("zz", "1.0.1", 11)[0], 201)

    def test_Y5_yanked_never_upgrade_target_but_still_scannable(self):
        s, j = post("/yanks", FEED, {"ecosystem": "heron", "package": "libz", "version": "2.0", "day": 2})
        self.assertEqual(s, 200)
        s, j = post("/plans", OPS, {"day": 3, "slots": 5})
        self.assertEqual(s, 201)
        self.assertEqual(j["plan"]["upgrades"], [{"deployment_id": "d3", "ecosystem": "heron", "package": "libz", "version": "3.0"}])
        # a scan may still report the yanked release
        self.assertEqual(scan("d3", [("heron", "libz", "2.0")], 4)[0], 200)
        # yank the last remaining target: no upgrade possible
        scan("d3", [("heron", "libz", "1.0")], 4)
        post("/yanks", FEED, {"ecosystem": "heron", "package": "libz", "version": "3.0", "day": 5})
        s, j = post("/plans", OPS, {"day": 6, "slots": 5})
        self.assertEqual((s, j["plan"]["upgrades"]), (201, []))

    def test_Y6_yank_affects_only_its_ecosystem(self):
        release("libz", "2.0", 1, eco="crane"); release("libz", "1.0", 1, eco="crane")
        s, j = post("/yanks", FEED, {"ecosystem": "crane", "package": "libz", "version": "1.02", "day": 1})
        self.assertEqual(err_code(j), "unknown_release")
        s, j = post("/yanks", FEED, {"ecosystem": "crane", "package": "libz", "version": "2.0", "day": 1})
        self.assertEqual(j["yank"]["version"], "2.0")
        self.assertEqual(post("/yanks", FEED, {"ecosystem": "heron", "package": "libz", "version": "2.0", "day": 1})[0], 200)


class Freezes(unittest.TestCase):
    def setUp(self):
        std_reset()
        release("libz", "1.0.0"); release("libz", "2.0.0")
        advisory("A1", "libz", [rng(None, "2.0.0")], sev=80)
        scan("d1", [("libz", "1.0.0")], 1)   # windows 0,3
        scan("d3", [("libz", "1.0.0")], 1)   # all days; t2

    def test_F1_create_and_shape(self):
        s, j = post("/freezes", OPS, {"deployment_id": "d1", "from": 12, "until": 15, "day": 10})
        self.assertEqual((s, j), (201, {"freeze": {"deployment_id": "d1", "from": 12, "until": 15, "day": 10}}))
        s, j = post("/freezes", T1, {"deployment_id": "d1", "from": 10, "until": 10, "day": 10})
        self.assertEqual(s, 201)

    def test_F2_validation(self):
        base = {"deployment_id": "d1", "from": 12, "until": 15, "day": 10}
        for bad in [{"from": 9}, {"until": 11}, {"from": -1}, {"day": -1}, {"from": "12"}, {"until": 1.5}, {"extra": 1},
                    {"deployment_id": 3}, {"deployment_id": None}, {"from": None}, {"until": True}]:
            b = dict(base); b.update(bad)
            s, j = post("/freezes", OPS, b)
            self.assertEqual((s, err_code(j)), (422, "validation_failed"), bad)
        for k in base:
            b = dict(base); del b[k]
            self.assertEqual(post("/freezes", OPS, b)[0], 422, k)
        self.assertEqual(post("/freezes", OPS, dict(base, **{"from": 10, "until": 10}))[0], 201)  # from==day, until==from

    def test_F3_404_and_auth(self):
        b = {"deployment_id": "nope", "from": 12, "until": 15, "day": 10}
        s, j = post("/freezes", OPS, b)
        self.assertEqual((s, err_code(j)), (404, "not_found"))
        s, j = post("/freezes", T1, dict(b, deployment_id="d3"))   # other team's
        self.assertEqual((s, err_code(j)), (404, "not_found"))
        s, j = post("/freezes", T2, dict(b, deployment_id="d1"))
        self.assertEqual(s, 404)
        b = dict(b, deployment_id="d1")
        self.assertEqual(call("POST", "/freezes", None, b, key="k")[0], 401)
        self.assertEqual(call("POST", "/freezes", "xx", b, key="k")[0], 401)
        for t in [FEED, SCAN]:
            self.assertEqual(call("POST", "/freezes", t, b, key=uniq())[0], 403, t)
        self.assertEqual(call("POST", "/freezes", OPS, b)[0], 422)  # missing key

    def test_F4_404_not_before_422(self):
        # body is checked before the state: invalid body for unknown deployment -> 422
        s, j = post("/freezes", OPS, {"deployment_id": "nope", "from": 1, "until": 0, "day": 10})
        self.assertEqual(s, 422)
        # unknown deployment with stale day -> stale_time (state checked after stale_time)
        post("/freezes", OPS, {"deployment_id": "d1", "from": 20, "until": 20, "day": 20})
        s, j = post("/freezes", OPS, {"deployment_id": "nope", "from": 12, "until": 15, "day": 10})
        self.assertEqual((s, err_code(j)), (409, "stale_time"))

    def test_F5_idempotent(self):
        b = {"deployment_id": "d1", "from": 12, "until": 15, "day": 10}
        k = uniq()
        a = call("POST", "/freezes", OPS, b, key=k); c = call("POST", "/freezes", OPS, b, key=k)
        self.assertEqual((a[0], a[1]), (c[0], c[1]))
        d = call("POST", "/freezes", OPS, dict(b, until=16), key=k)
        self.assertEqual((d[0], err_code(d[1])), (409, "idempotency_key_reuse"))
        # scoped to caller: team may reuse the same key string
        e = call("POST", "/freezes", T1, b, key=k)
        self.assertEqual(e[0], 201)
        # refusal replay
        k2 = uniq()
        bb = {"deployment_id": "d3", "from": 12, "until": 15, "day": 10}
        x = call("POST", "/freezes", T1, bb, key=k2); y = call("POST", "/freezes", T1, bb, key=k2)
        self.assertEqual((x[0], x[1]), (y[0], y[1])); self.assertEqual(x[0], 404)

    def test_F6_stale_time(self):
        post("/freezes", OPS, {"deployment_id": "d1", "from": 12, "until": 15, "day": 10})
        s, j = post("/freezes", OPS, {"deployment_id": "d1", "from": 12, "until": 15, "day": 9})
        self.assertEqual((s, err_code(j)), (409, "stale_time"))

    def test_F7_frozen_days_inclusive_no_upgrade(self):
        # d1 windows {0,3}: days 7(0), 10(3), 14(0), 17(3), 21(0)
        post("/freezes", OPS, {"deployment_id": "d1", "from": 10, "until": 14, "day": 5})
        post("/freezes", OPS, {"deployment_id": "d1", "from": 21, "until": 21, "day": 5})
        up = lambda day: [u["deployment_id"] for u in post("/plans", OPS, {"day": day, "slots": 10})[1]["plan"]["upgrades"]]
        self.assertEqual(sorted(up(7)), ["d1", "d3"])
        self.assertEqual(up(10), ["d3"])     # first frozen day (inclusive)
        self.assertEqual(up(14), ["d3"])     # last frozen day (inclusive)
        self.assertEqual(sorted(up(17)), ["d1", "d3"])  # after the freeze
        self.assertEqual(up(21), ["d3"])     # second freeze, single day
        # plan days not covered by freeze: wait, d3 upgraded once per plan only; deployments unchanged (plans change nothing)

    def test_F8_freeze_of_future_does_not_block_today_and_other_deps(self):
        post("/freezes", OPS, {"deployment_id": "d3", "from": 30, "until": 31, "day": 5})
        s, j = post("/plans", OPS, {"day": 7, "slots": 10})
        self.assertEqual(sorted(u["deployment_id"] for u in j["plan"]["upgrades"]), ["d1", "d3"])

    def test_F9_team_freezes_own_only_and_applies(self):
        self.assertEqual(post("/freezes", T2, {"deployment_id": "d3", "from": 7, "until": 7, "day": 6})[0], 201)
        s, j = post("/plans", OPS, {"day": 7, "slots": 10})
        self.assertEqual([u["deployment_id"] for u in j["plan"]["upgrades"]], ["d1"])

    def test_F10_overlapping_freezes_union(self):
        post("/freezes", OPS, {"deployment_id": "d3", "from": 7, "until": 8, "day": 6})
        post("/freezes", OPS, {"deployment_id": "d3", "from": 8, "until": 9, "day": 6})
        for day in (7, 8, 9):
            s, j = post("/plans", OPS, {"day": day, "slots": 10})
            self.assertNotIn("d3", [u["deployment_id"] for u in j["plan"]["upgrades"]], day)
        s, j = post("/plans", OPS, {"day": 10, "slots": 10})
        self.assertIn("d3", [u["deployment_id"] for u in j["plan"]["upgrades"]])


class Randomized(unittest.TestCase):
    SEEDS = list(range(1, 13))

    def run_seed(self, seed, policy):
        w, opened = pm.build_scenario(seed)
        # model/API agreement on exposures
        api = {(e["deployment_id"], e["advisory_id"]) for e in expos(OPS, "?limit=500")["exposures"]}
        mine = {(d, aid) for (d, aid, *_r) in w.open_exposures()}
        self.assertEqual(api, mine, "seed %d: exposure set differs from oracle" % seed)
        day = 6
        for slots in [0, 1, 2, 3, 5, 100]:
            day += 1
            s, j = post("/plans", OPS, {"day": day, "slots": slots})
            self.assertEqual(s, 201, (seed, j))
            plan = j["plan"]
            self.assertEqual((plan["day"], plan["slots"]), (day, slots))
            bad = pm.check_plan(w, plan, opened, day, slots)
            self.assertEqual(bad, [], "seed %d day %d slots %d" % (seed, day, slots))
            if policy:
                want = pm.policy_plan(w, day, slots, opened)
                got = {(u["deployment_id"], u["ecosystem"], u["package"]): u["version"] for u in plan["upgrades"]}
                self.assertEqual(got, want, "seed %d day %d slots %d policy mismatch" % (seed, day, slots))


def _mk(policy):
    def f(seed):
        return lambda self: self.run_seed(seed, policy)
    return f


for _s in Randomized.SEEDS:
    setattr(Randomized, "test_P10_plan_invariants_seed%d" % _s, _mk(False)(_s))


class Policy(Randomized):
    """Starting policy as amended by S2 (non-mandatory per spec; failures here mean 'plan differs from the policy', not a rule violation)."""
    pass


for _s in Randomized.SEEDS:
    setattr(Policy, "test_P11_starting_policy_seed%d" % _s, _mk(True)(_s))
for n in list(vars(Policy)):
    if n.startswith("test_P10"):
        delattr(Policy, n)

if __name__ == "__main__":
    unittest.main()
