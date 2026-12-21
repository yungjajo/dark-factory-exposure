"""R15: every response sent stays true after kill -9, including `known` answers, late scans, amendments, acceptances,
since flags (stage-1 §2, stage-4.md).  Starts the stage-4 tree natively (TREE env, default <repo>/stage-4) in a NEW temp data
dir on D_PORT (default 18314) and kills it with SIGKILL/TerminateProcess.  Spec-first, black-box."""
import os
import unittest

from hist4 import *

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, "..", "..", ".."))
TREE = os.environ.get("TREE", os.path.join(ROOT, "stage-4"))
D_PORT = int(os.environ.get("D_PORT", "18314"))


def answers(h, pairs):
    live = (call("GET", "/exposures?limit=500", token=OPS).raw, summary().raw,
            *(deployment(d["deployment_id"]).raw for d in h.deps), *(get_adv(a).raw for a in sorted(h.m.live().advs)))
    return live, h.raw_snapshot(pairs)


class TestKill9(unittest.TestCase):
    def test_R15_known_views_and_replays_survive_kill9_several_times(self):
        svc = NativeService(TREE, D_PORT).start()
        try:
            with use_base(svc.url):
                h = History(21, late_prob=0.5).run(60)
                keyed = []
                hh = h.m.highest
                r = scan("d1", hh, [("libz", "1.0.0")], key="k9-scan")
                h.m.scan("d1", hh, [("plain", "libz", "1.0.0")])
                keyed.append((r, lambda: scan("d1", hh, [("libz", "1.0.0")], key="k9-scan")))
                pairs = h.pairs(80)
                before = answers(h, pairs)
            for cycle in range(3):
                svc.kill()
                svc.start()
                with use_base(svc.url):
                    self.assertEqual(answers(h, pairs), before, f"after kill -9 #{cycle + 1}")
                    for r0, f in keyed:
                        r1 = f()
                        self.assertEqual((r1.status, r1.raw), (r0.status, r0.raw))
            with use_base(svc.url):
                # the quarter continues exactly as the model says, then again survive a kill
                h.run(40)
                h.compare_all(80)
                pairs = h.pairs(60)
                before = answers(h, pairs)
            svc.kill()
            svc.start()
            with use_base(svc.url):
                self.assertEqual(answers(h, pairs), before)
                h.compare_all(60)
        finally:
            svc.kill()

    def test_R15_every_acknowledged_write_is_durable_after_an_immediate_kill(self):
        svc = NativeService(TREE, D_PORT + 1).start()
        try:
            with use_base(svc.url):
                reset(base_reset())
                for v in ("1.0.0", "1.1.0", "1.2.0"):
                    assert release("libz", v, 0).status == 201
                assert release("tick", "1.0.0", 30).status == 201
                assert advisory("A1", "libz", [R("1.0.0", "1.2.0")], 75, 30).status == 201
            acked = []
            for i in range(6):
                with use_base(svc.url):
                    r1 = scan("d1", 30 - i, [("libz", "1.0.0")], key=f"d-{i}a")
                    r2 = amend("A1", 30 + i, severity=50 + i, key=f"d-{i}b")
                    r3 = accept("d1", "A1", 99, 30 + i, key=f"d-{i}c")
                    acked.append((i, r1, r2, r3))
                svc.kill()
                svc.start()
            with use_base(svc.url):
                for i, r1, r2, r3 in acked:
                    self.assertEqual(r1.status, 200)
                    self.assertEqual(r2.status, 200)
                    self.assertEqual(r3.status, 201, r3)
                    n1 = scan("d1", 30 - i, [("libz", "1.0.0")], key=f"d-{i}a")
                    n2 = amend("A1", 30 + i, severity=50 + i, key=f"d-{i}b")
                    n3 = accept("d1", "A1", 99, 30 + i, key=f"d-{i}c")
                    self.assertEqual([(x.status, x.raw) for x in (n1, n2, n3)], [(x.status, x.raw) for x in (r1, r2, r3)], i)
                a = get_adv("A1").body["advisory"]
                self.assertEqual((a["severity"], a["amended_day"]), (55, 35))
                self.assertEqual(summary().body["day"], 35)
        finally:
            svc.kill()


R = lambda a, b: {"introduced": a, "fixed": b}

if __name__ == "__main__":
    unittest.main()
