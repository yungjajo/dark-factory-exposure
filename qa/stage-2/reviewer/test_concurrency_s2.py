"""R9/R10/R14: concurrent yanks/freezes/releases across ecosystems keep the invariants (50 in flight)."""
import unittest
from concurrent.futures import ThreadPoolExecutor

from lib import *


class TestConcurrentS2(unittest.TestCase):
    def test_distinct_keys_same_yank_exactly_one_wins(self):
        reset()
        self.assertEqual(release("libz", "2.0", 0, eco="heron").status, 201)
        with ThreadPoolExecutor(max_workers=50) as ex:
            rs = list(ex.map(lambda i: yank("libz", ["2.0", "2.0.0", "0!2.0.0.0"][i % 3], 1, eco="heron"), range(50)))
        self.assertEqual(sum(r.status == 200 for r in rs), 1, [r.raw for r in rs][:3])
        self.assertTrue(all(r.status == 200 or r.code == "already_yanked" for r in rs))

    def test_same_key_yank_replays_one_response(self):
        reset()
        self.assertEqual(release("libz", "2.0", 0, eco="heron").status, 201)
        with ThreadPoolExecutor(max_workers=50) as ex:
            rs = list(ex.map(lambda i: call("POST", "/yanks", {"ecosystem": "heron", "package": "libz", "version": "2.0", "day": 1},
                                            token=FEED, key="one-key"), range(50)))
        self.assertEqual({(r.status, r.raw) for r in rs}, {(200, rs[0].raw)})

    def test_concurrent_releases_equivalent_texts_one_wins(self):
        reset()
        texts = ["1.0", "1.0.0", "0!1.0", "1.0.0.0", "1.00"[:3]]
        with ThreadPoolExecutor(max_workers=50) as ex:
            rs = list(ex.map(lambda i: release("pk", texts[i % 4], 0, eco="heron"), range(40)))
        self.assertEqual(sum(r.status == 201 for r in rs), 1)
        self.assertTrue(all(r.status == 201 or r.code == "already_released" for r in rs))

    def test_concurrent_freezes_and_plans_day_invariant(self):
        reset(base_reset(deployments=all_windows_deps(5)))
        self.assertEqual(release("pk", "1.0.0", 0).status, 201)
        self.assertEqual(release("pk", "1.1.0", 0).status, 201)
        self.assertEqual(advisory("A", "pk", [{"introduced": None, "fixed": "1.1.0"}], 50, 0).status, 201)
        for i in range(1, 6):
            self.assertEqual(scan(f"d{i}", 1, [("pk", "1.0.0")]).status, 200)

        def op(i):
            if i % 2:
                return ("f", freeze(f"d{i % 5 + 1}", 20 + i, 25 + i, 2 + i % 10))
            return ("p", plan(2 + i % 10, 3))
        with ThreadPoolExecutor(max_workers=50) as ex:
            rs = list(ex.map(op, range(60)))
        days = [r.body["freeze"]["day"] if k == "f" else r.body["plan"]["day"] for k, r in rs if r.status in (200, 201)]
        self.assertEqual(summary().body["day"], max(days))
        for k, r in rs:
            self.assertIn(r.status, (200, 201, 409), r)
            if r.status == 409:
                self.assertIn(r.code, ("stale_time", "already_planned"))


if __name__ == "__main__":
    unittest.main()
