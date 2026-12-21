"""R15: answers survive a restart that loads a snapshot (after reset/import) and the start-up compaction of a long journal
(> 5000 entries), byte for byte, and the quarter continues exactly as the model says.  Natively starts the candidate (TREE)."""
import os
import unittest

from hist4 import *

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, "..", "..", ".."))
TREE = os.environ.get("TREE", os.path.join(ROOT, "stage-4"))


class TestSnapshotRestart(unittest.TestCase):
    def test_import_then_kill_restart_loads_the_snapshot(self):
        svc = NativeService(TREE, 18318).start()
        try:
            with use_base(svc.url):
                h = History(41, late_prob=0.5).run(80)
                doc = call("GET", "/_test/export").raw
                reset(base_reset(feed_token="z", deployments=[{"deployment_id": "zz", "team_id": "t1", "criticality": 1, "windows": [0]}]))
                self.assertEqual(call("POST", "/_test/import", raw_body=doc).status, 204)
                pairs = h.pairs(80)
                before = h.raw_snapshot(pairs)
                h.compare_all(60)
            svc.kill(); svc.start()
            with use_base(svc.url):
                self.assertEqual(h.raw_snapshot(pairs), before)
                h.run(40)
                h.compare_all(60)
        finally:
            svc.kill()

    def test_long_journal_is_compacted_at_start_and_answers_do_not_change(self):
        svc = NativeService(TREE, 18319).start()
        try:
            with use_base(svc.url):
                h = History(43, late_prob=0.4)
                n = 0
                while len(h.m.log) < 5200:
                    h.step()
                    n += 1
                pairs = h.pairs(50)
                before = h.raw_snapshot(pairs)
            svc.kill(); svc.start()            # compacts the journal into a snapshot
            with use_base(svc.url):
                self.assertEqual(h.raw_snapshot(pairs), before)
                h.compare_all(40)
            svc.kill(); svc.start()            # loads the snapshot
            with use_base(svc.url):
                self.assertEqual(h.raw_snapshot(pairs), before)
                h.run(30)
                h.compare_all(40)
        finally:
            svc.kill()


if __name__ == "__main__":
    unittest.main()
