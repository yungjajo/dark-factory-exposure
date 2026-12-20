"""R5 rule 4 on larger coordinated sets (stage-3.md "Plans", rule 4): no set of upgrades of one deployment that rule 3
allows together may close an open exposure when the plan takes fewer than `slots` slots.  The only permitted exception
is the time valve (requirements note D9, ~700 ms).  Each instance has exactly one family of closing sets:
libz -> 1.1.0 plus every client moved to one of its 2.x versions (each client has three distinguishable versions).

The expected plan: closes the exposure (libz 1.1.0 and every client upgraded) within the time budget.
Spec-first, black-box.  N_CLIENTS env var overrides the default list of sizes."""
import os
import time
import unittest

from lib import *

R = req


VARIANTS = int(os.environ.get("VARIANTS", "3"))


def build(n):
    reset(base_reset(deployments=[{"deployment_id": "d1", "team_id": "t1", "criticality": 3, "windows": [0, 1, 2, 3, 4, 5, 6]}]))
    for v in ("1.0.0", "1.1.0"):
        assert release("libz", v, 0).status == 201
    ents = [("libz", "1.0.0")]
    for i in range(n):
        c = f"client{i:02d}"
        assert release(c, "1.0.0", 0, requires=[R("libz", None, "1.1.0")]).status == 201
        for j, hi in enumerate((None, "3.0.0", "4.0.0", "5.0.0")[:VARIANTS]):
            assert release(c, f"2.{j}.0", 0, requires=[R("libz", "1.1.0", hi)]).status == 201
        ents.append((c, "1.0.0"))
    assert advisory("A1", "libz", [{"introduced": None, "fixed": "1.1.0"}], 80, 1).status == 201
    assert scan("d1", 2, ents).status == 200


class TestCoordinatedSet(unittest.TestCase):
    def test_sets_of_many_upgrades_are_found(self):
        sizes = [int(x) for x in os.environ.get("N_CLIENTS", "3,6,10,14,20").split(",")]
        day = 7
        for n in sizes:
            with self.subTest(clients=n):
                build(n)
                t = time.time()
                r = plan(day, 1000)
                dt = time.time() - t
                self.assertEqual(r.status, 201, r)
                self.assertLess(dt, 1.0, (n, dt))
                ups = {u["package"]: u["version"] for u in r.body["plan"]["upgrades"]}
                self.assertEqual(ups.get("libz"), "1.1.0", (n, dt, "rule 4: a closing set of %d upgrades exists" % (n + 1), sorted(ups)))
                for i in range(n):
                    self.assertIn(ups.get(f"client{i:02d}", ""), ("2.0.0", "2.1.0", "2.2.0", "2.3.0"), (n, i))
            day += 7


if __name__ == "__main__":
    unittest.main()


class TestLayeredSet(unittest.TestCase):
    """libz <- clients <- apps: closing libz forces every client and then every app (one app per client) to move."""

    def build(self, n, variants):
        reset(base_reset(deployments=[{"deployment_id": "d1", "team_id": "t1", "criticality": 3, "windows": list(range(7))}]))
        for v in ("1.0.0", "1.1.0"):
            assert release("libz", v, 0).status == 201
        ents = [("libz", "1.0.0")]
        for i in range(n):
            c, a = f"client{i:02d}", f"app{i:02d}"
            assert release(c, "1.0.0", 0, requires=[R("libz", None, "1.1.0")]).status == 201
            for j in range(variants):
                assert release(c, f"2.{j}.0", 0, requires=[R("libz", "1.1.0", ["9.0.0", "8.0.0", "7.0.0"][j % 3])]).status == 201
            assert release(a, "1.0.0", 0, requires=[R(c, None, "2.0.0")]).status == 201
            for j in range(variants):
                assert release(a, f"2.{j}.0", 0, requires=[R(c, "2.0.0", ["9.0.0", "8.0.0", "7.0.0"][j % 3])]).status == 201
            ents += [(c, "1.0.0"), (a, "1.0.0")]
        assert advisory("A1", "libz", [{"introduced": None, "fixed": "1.1.0"}], 80, 1).status == 201
        assert scan("d1", 2, ents).status == 200

    def test_two_layers(self):
        day = 7
        for n, variants in ((4, 2), (8, 2), (8, 3), (12, 2)):
            with self.subTest(n=n, variants=variants):
                self.build(n, variants)
                t = time.time()
                r = plan(day, 1000)
                dt = time.time() - t
                self.assertEqual(r.status, 201, r)
                self.assertLess(dt, 1.0, (n, variants, dt))
                ups = {u["package"]: u["version"] for u in r.body["plan"]["upgrades"]}
                self.assertEqual(ups.get("libz"), "1.1.0", (n, variants, dt, sorted(ups)))
                self.assertEqual(len(ups), 1 + 2 * n, (n, variants, sorted(ups)))
            day += 7

    def test_dead_end_is_answered_fast_with_no_plan(self):
        self.build(10, 2)
        # a client that is stuck: its only newer versions need libz >= 5, which does not exist
        assert release("stuck", "1.0.0", 2, requires=[R("libz", None, "1.1.0")]).status == 201
        assert release("stuck", "2.0.0", 2, requires=[R("libz", "5.0.0", None)]).status == 201
        assert scan("d1", 3, [("libz", "1.0.0"), ("stuck", "1.0.0")] + [(f"client{i:02d}", "1.0.0") for i in range(10)]).status == 200
        t = time.time()
        r = plan(7, 1000)
        dt = time.time() - t
        self.assertEqual((r.status, r.body["plan"]["upgrades"]), (201, []))
        self.assertLess(dt, 1.0, dt)


class TestPlantedChains(unittest.TestCase):
    """Random layered dependency graphs with a planted closing set (every package of layers 1..depth must move together
    with libz).  Up to 30 packages, 2-4 versions of each, shared dependants (diamonds), slots 1000: the plan must close the
    exposure (libz 1.1.0) and satisfy rule 3 (checked with the model), each answer under 1 s."""

    def build(self, rnd, depth, width, variants):
        from model3 import World, d6_plan
        deps = [{"deployment_id": "d1", "team_id": "t1", "criticality": 3, "windows": list(range(7))}]
        reset(base_reset(deployments=deps))
        w = World(deps)

        def rel_(p, v, rq):
            assert release(p, v, 0, requires=rq).status == 201
            w.release("plain", p, v, 0, rq)
        for v in ("1.0.0", "1.1.0"):
            rel_("libz", v, [])
        layers = [["libz"]]
        run = [("plain", "libz", "1.0.0")]
        bounds = ["9.0.0", "8.0.0", "7.0.0", None]
        for d in range(1, depth + 1):
            cur = []
            for k in range(width):
                p = f"l{d}p{k}"
                below = rnd.sample(layers[-1], min(len(layers[-1]), rnd.randint(1, 2)))
                lo_old = "1.1.0" if d == 1 else "2.0.0"
                rel_(p, "1.0.0", [req(q, None, lo_old) for q in below])
                for j in range(variants):
                    rel_(p, f"2.{j}.0", [req(q, lo_old, bounds[(j + rnd.randint(0, 3)) % 4]) for q in below])
                cur.append(p)
                run.append(("plain", p, "1.0.0"))
            layers.append(cur)
        assert advisory("A1", "libz", [{"introduced": None, "fixed": "1.1.0"}], 80, 1).status == 201
        assert scan("d1", 2, run).status == 200
        w.advisory("A1", "plain", "libz", [{"introduced": None, "fixed": "1.1.0"}], 80, 1)
        w.scan("d1", 2, run)
        return w, len(run)

    def test_planted(self):
        import random
        from model3 import d6_plan
        n = int(os.environ.get("PLANTED", "12"))
        day = 7
        for seed in range(1, n + 1):
            rnd = random.Random(seed)
            depth, width, variants = rnd.choice([(2, 4, 3), (3, 3, 2), (3, 4, 3), (4, 3, 2), (2, 7, 3), (5, 2, 3), (3, 6, 2)])
            with self.subTest(seed=seed, depth=depth, width=width, variants=variants):
                w, total = self.build(rnd, depth, width, variants)
                t = time.time()
                r = plan(day, 1000)
                dt = time.time() - t
                day += 7
                self.assertEqual(r.status, 201, r)
                self.assertLess(dt, 1.0, dt)
                pm = {}
                for u in r.body["plan"]["upgrades"]:
                    pm.setdefault(u["deployment_id"], {})[(u["ecosystem"], u["package"])] = u["version"]
                self.assertTrue(d6_plan(w, pm, day - 7, 1000), ("rule 3", seed))
                ups = {u["package"]: u["version"] for u in r.body["plan"]["upgrades"]}
                self.assertEqual(ups.get("libz"), "1.1.0", (seed, total, "packages", round(dt, 2), "s: rule 4, a closing set exists"))
                self.assertEqual(len(ups), total, (seed, "every package of the planted set moves"))


class TestNoStaleSetMemory(unittest.TestCase):
    """A planner that remembers 'no closing set' between plans must forget it whenever slots, releases, yanks, scans or
    freezes could change the answer (rule 4 is judged per plan, stage-3.md "Plans")."""

    def world(self, with_worker2=True):
        reset(base_reset(deployments=[{"deployment_id": "d1", "team_id": "t1", "criticality": 3, "windows": list(range(7))},
                                      {"deployment_id": "d2", "team_id": "t1", "criticality": 3, "windows": list(range(7))}]))
        for v in ("1.0.0", "1.1.0", "2.0.0"):
            assert release("libz", v, 0).status == 201
        assert release("api", "1.0.0", 0, requires=[R("libz", None, "1.1.0")]).status == 201
        assert release("api", "2.0.0", 0, requires=[R("libz", "1.1.0", None)]).status == 201
        assert release("worker", "1.0.0", 0, requires=[R("libz", None, "1.1.0")]).status == 201
        if with_worker2:
            assert release("worker", "2.0.0", 0, requires=[R("libz", "1.1.0", "2.0.0")]).status == 201
        assert advisory("A1", "libz", [{"introduced": None, "fixed": "1.1.0"}], 80, 1).status == 201
        ents = [("libz", "1.0.0"), ("api", "1.0.0"), ("worker", "1.0.0")]
        assert scan("d1", 2, ents).status == 200

    def ups(self, day, slots):
        r = plan(day, slots)
        self.assertEqual(r.status, 201, r)
        return sorted((u["deployment_id"], u["package"], u["version"]) for u in r.body["plan"]["upgrades"])

    FULL = [("d1", "api", "2.0.0"), ("d1", "libz", "1.1.0"), ("d1", "worker", "2.0.0")]

    def test_too_few_slots_then_enough(self):
        self.world()
        self.assertEqual(self.ups(7, 2), [])
        self.assertEqual(self.ups(8, 0), [])
        self.assertEqual(self.ups(9, 1), [])
        self.assertEqual(self.ups(10, 3), self.FULL)
        self.assertEqual(self.ups(11, 2), [])
        self.assertEqual(self.ups(12, 1000), self.FULL)

    def test_a_release_creates_the_set(self):
        self.world(with_worker2=False)
        self.assertEqual(self.ups(7, 100), [])
        self.assertEqual(self.ups(8, 100), [])
        assert release("worker", "2.0.0", 8, requires=[R("libz", "1.1.0", "2.0.0")]).status == 201
        self.assertEqual(self.ups(9, 100), self.FULL)

    def test_a_yank_removes_the_set_and_a_scan_restores_nothing_else(self):
        self.world()
        self.assertEqual(self.ups(7, 100), self.FULL)
        assert yank("worker", "2.0.0", 7).status == 200
        self.assertEqual(self.ups(8, 100), [])
        assert release("worker", "2.1.0", 8, requires=[R("libz", "1.1.0", None)]).status == 201
        self.assertEqual(self.ups(9, 100), [("d1", "api", "2.0.0"), ("d1", "libz", "1.1.0"), ("d1", "worker", "2.1.0")])

    def test_a_scan_changes_what_a_set_needs(self):
        self.world()
        self.assertEqual(self.ups(7, 100), self.FULL)
        assert scan("d1", 7, [("libz", "1.0.0"), ("api", "2.0.0"), ("worker", "1.0.0")]).status == 200   # api already new:
        # api 2.0.0 requires libz >= 1.1.0, which does not hold (libz 1.0.0): the deployment is already inconsistent
        r = self.ups(8, 100)
        self.assertIn(("d1", "libz", "1.1.0"), r)
        assert scan("d1", 8, [("libz", "1.1.0"), ("api", "2.0.0"), ("worker", "2.0.0")]).status == 200
        self.assertEqual(self.ups(9, 100), [])    # nothing open

    def test_a_freeze_blocks_and_a_later_day_does_not(self):
        self.world()
        assert freeze("d1", 7, 8, 6 + 1).status == 201
        self.assertEqual(self.ups(7, 100), [])
        self.assertEqual(self.ups(8, 100), [])
        self.assertEqual(self.ups(9, 100), self.FULL)

    def test_a_second_deployment_scanned_later_is_still_searched(self):
        self.world()
        self.assertEqual(self.ups(7, 2), [])
        assert scan("d2", 7, [("libz", "1.0.0"), ("api", "1.0.0"), ("worker", "1.0.0")]).status == 200
        self.assertEqual(self.ups(8, 2), [])
        got = self.ups(9, 100)
        self.assertEqual(got, sorted(self.FULL + [("d2", "api", "2.0.0"), ("d2", "libz", "1.1.0"), ("d2", "worker", "2.0.0")]))


class TestSlotsThenMore(unittest.TestCase):
    def test_small_slots_first_then_plenty(self):
        build(10)       # libz + 10 clients (VARIANTS from env): a closing set needs 11 plain slots
        for day, slots, want in ((7, 5, False), (8, 10, False), (9, 11, True), (10, 3, False), (11, 1000, True)):
            r = plan(day, slots)
            ups = {u["package"]: u["version"] for u in r.body["plan"]["upgrades"]}
            self.assertEqual("libz" in ups, want, (day, slots, len(ups)))
            if want:
                self.assertEqual(len(ups), 11)
            else:
                self.assertEqual(ups, {})
