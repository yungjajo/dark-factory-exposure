"""R12/R15: the floors set by a stage-3 import (scan day < H = 409 stale_time, known < H = 422) survive restart (kill -9) and a stage-4
export -> import.  Starts the real stage-3 service and the candidate natively (new temp data dirs)."""
import os
import unittest

from hist4 import *
from test_import4 import s3i, TOK, S3_TREE

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, "..", "..", ".."))
TREE = os.environ.get("TREE", os.path.join(ROOT, "stage-4"))


class TestFloors(unittest.TestCase):
    def test_floors_survive_restart_and_export_import(self):
        TOK["t1"] = T1
        s3 = NativeService(S3_TREE, 18316).start()
        try:
            rec = s3i.Recorder(s3.url)
            reset(base_reset(), base=s3.url)
            H = s3i.build_history(rec, True)
            doc = call("GET", "/_test/export", base=s3.url).raw
        finally:
            s3.kill()
        TOK["t1"] = T1
        c = NativeService(TREE, 18317).start()
        try:
            def floors():
                self.assertEqual(scan("d1", H - 1, []).code, "stale_time")
                self.assertEqual(call("GET", f"/summary?as_of={H - 1}&known={H - 1}", token=OPS).status, 422)
                self.assertEqual(call("GET", f"/summary?as_of={H}&known={H}", token=OPS).status, 200)
            with use_base(c.url):
                reset(base_reset(feed_token="x-feed"))
                self.assertEqual(call("POST", "/_test/import", raw_body=doc).status, 204)
                floors()
                doc2 = call("GET", "/_test/export").raw
            c.kill(); c.start()
            with use_base(c.url):
                floors()                                   # after kill -9 restart
                reset(base_reset(feed_token="y-feed"))
                self.assertEqual(call("POST", "/_test/import", raw_body=doc2).status, 204)
                floors()                                   # after stage-4 export -> import
            c.kill(); c.start()
            with use_base(c.url):
                floors()
        finally:
            c.kill()


if __name__ == "__main__":
    unittest.main()
