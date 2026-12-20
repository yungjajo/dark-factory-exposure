"""kill -9 durability of requires / via / as_of on a natively started candidate (no docker).
usage: S3_TREE=<stage-3 dir> python -B -m unittest test_native_durability   (starts its own service, new temp data dir)"""
import os
import unittest
import lib
from lib import *
from test_via_asof import RandomHistory

TREE = os.environ.get("S3_TREE")
PORT = int(os.environ.get("S3_PORT", "18455"))


@unittest.skipUnless(TREE, "set S3_TREE to the stage-3 directory of the candidate")
class TestKill9(unittest.TestCase):
    def test_history_survives_sigkill_cycles(self):
        svc = NativeService(TREE, PORT).start()
        lib.BASE, lib.HOST, lib.PORT = svc.url, "127.0.0.1", PORT
        import test_via_asof as t
        try:
            for seed in (3, 5):
                h = RandomHistory(seed).run()
                hi = h.w.highest
                before = {D: (summary(f"?as_of={D}").raw, exposures(OPS, f"?limit=500&as_of={D}").raw,
                              deployment("d1", qs=f"?as_of={D}").raw) for D in range(hi + 1)}
                live = (summary().raw, exposures(OPS, "?limit=500").raw)
                k = fresh_key()
                r = release("zzz", "1.0.0", hi, requires=[req("libz")], key=k)
                for cycle in range(2):
                    svc.kill()
                    svc.start()
                    after = {D: (summary(f"?as_of={D}").raw, exposures(OPS, f"?limit=500&as_of={D}").raw,
                                 deployment("d1", qs=f"?as_of={D}").raw) for D in range(hi + 1)}
                    self.assertEqual(before, after, ("as_of history after kill -9", seed, cycle))
                    self.assertEqual((summary().raw, exposures(OPS, "?limit=500").raw), live)
                    r2 = release("zzz", "1.0.0", hi, requires=[req("libz")], key=k)
                    self.assertEqual((r.status, r.raw), (r2.status, r2.raw), "replay after kill -9")
                    self.assertEqual(summary(f"?as_of={hi + 1}").status, 422)
        finally:
            svc.kill()


if __name__ == "__main__":
    unittest.main()
