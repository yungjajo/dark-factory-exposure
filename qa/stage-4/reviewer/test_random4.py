"""R5-R8, R10, K1-K4: random histories (late scans, amendments, withdrawals, since flags, acceptances, changes, plans)
applied to the service and to the independent Model4; every (as_of, known) read is compared with the model.
Env: SEEDS (default 8), NOPS (default 70), PAIRS (default 150).  Spec-first, black-box."""
import os
import unittest

from hist4 import *

SEEDS = int(os.environ.get("SEEDS", "8"))
NOPS = int(os.environ.get("NOPS", "70"))
PAIRS = int(os.environ.get("PAIRS", "150"))


class TestRandomHistories(unittest.TestCase):
    def one(self, seed, nops=NOPS, **kw):
        h = History(seed, **kw)
        frozen, live_caps = {}, []
        for i in range(nops):
            h.step()
            if i in (nops // 3, 2 * nops // 3):
                # K2 snapshot: every (as_of, known) with known < highest
                hh = h.m.highest
                pairs = [(a, k) for a in range(hh + 1) for k in range(a, hh) ]
                h.rnd.shuffle(pairs)
                pairs = pairs[:40]
                frozen.update(h.snapshot(pairs))
            if i % 9 == 4:
                # K1: capture the live answer and make the very next request a later-day one
                K = h.m.highest
                live_caps.append((K, view_exposures(), summary().body))
                h.op_tick()
        return h, frozen, live_caps

    def test_random_histories_against_the_model(self):
        for seed in range(1, SEEDS + 1):
            with self.subTest(seed=seed):
                h, frozen, live_caps = self.one(seed)
                h.compare_all(PAIRS)
                # K2: answers for known < highest at the time never change
                for (a, k), (e, s) in frozen.items():
                    self.assertEqual(view_exposures(a, k), e, ("K2", seed, a, k))
                    self.assertEqual(summary(q(as_of=a, known=k)).body, s, ("K2", seed, a, k))
                # K1
                for K, e, s in live_caps:
                    self.assertEqual(view_exposures(K, K), e, ("K1", seed, K))
                    self.assertEqual(summary(q(as_of=K, known=K)).body, s, ("K1", seed, K))
                # K3
                H = h.m.highest
                for a in range(H + 1):
                    self.assertEqual(view_exposures(a, H), view_exposures(a), ("K3", seed, a))
                self.assertEqual(view_exposures(H), view_exposures())
                self.assertEqual(summary(q(as_of=H)).body, summary().body)
                self.assertGreater(len(h.m.log), NOPS // 3)

    def test_random_histories_dense_late_scans(self):
        for seed in range(101, 101 + max(2, SEEDS // 2)):
            with self.subTest(seed=seed):
                h, frozen, _ = self.one(seed, nops=NOPS, ndeps=2, late_prob=0.7, accept_prob=0.2)
                h.compare_all(PAIRS)
                for (a, k), (e, s) in frozen.items():
                    self.assertEqual(view_exposures(a, k), e, ("K2", seed, a, k))

    def test_random_histories_interleaved_reads_with_late_scans_and_advisory_changes(self):
        """Reads of the past between every few requests (so any per-view cache is warm when the next late scan,
        publication, amendment or withdrawal arrives): everything must still equal the model (K1-K4, R5-R8)."""
        for seed in range(201, 201 + max(3, SEEDS // 3)):
            with self.subTest(seed=seed):
                h = History(seed, ndeps=3, late_prob=0.5, accept_prob=0.15)
                for i in range(NOPS):
                    h.step()
                    if i % 6 == 5:
                        h.compare_all(12)
                h.compare_all(PAIRS)

    def test_random_history_idempotent_replays_change_nothing(self):
        h = History(7).run(40)
        n_log = len(h.m.log)
        # replay a batch of earlier requests with their keys: nothing may change
        key = "rp-key"
        r1 = scan("d1", h.m.highest, [("libz", "1.0.0")], key=key)
        self.assertEqual(r1.status, 200)
        h.m.scan("d1", h.m.highest, [("plain", "libz", "1.0.0")])
        pairs = h.pairs(40)
        before = h.snapshot(pairs)
        for _ in range(5):
            r = scan("d1", h.m.highest, [("libz", "1.0.0")], key=key)
            self.assertEqual((r.status, r.raw), (r1.status, r1.raw))
        self.assertEqual(h.snapshot(pairs), before)
        h.compare_all(40)


if __name__ == "__main__":
    unittest.main()
