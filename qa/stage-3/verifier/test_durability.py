"""NFR durability (S1 §2, stage-3 D10): every response sent and all history (as_of) survive a hard kill.
Env: CAND_DIR (stage-3 dir; the service is started as `python -m app` in a fresh data dir and killed with kill -9 semantics)
  or EXPOSURE_CONTAINER (running container of the candidate image; docker kill --signal=KILL).  Test ids K*."""
import os
import subprocess
import threading
import time
import unittest
import common
from common import *
import servers
from test_asof import History, paths, with_as_of

CAND_DIR = os.environ.get("CAND_DIR")
CONT = os.environ.get("EXPOSURE_CONTAINER")


class Target:
    def __init__(self):
        self.svc = None
        if CAND_DIR:
            self.svc = servers.Svc(CAND_DIR)
            self.svc.start()
            self.old = common.BASE
            common.BASE = self.svc.base

    def wait(self):
        t0 = time.time()
        while time.time() - t0 < 60:
            try:
                if call("GET", "/health", timeout=2)[0] == 200:
                    return
            except Exception:
                pass
            time.sleep(0.3)
        raise AssertionError("not healthy within 60 s")

    def kill_start(self):
        if self.svc:
            self.svc.kill9()
            self.svc.start()
        else:
            subprocess.run(["docker", "kill", "--signal=KILL", CONT], check=True, capture_output=True)
            subprocess.run(["docker", "start", CONT], check=True, capture_output=True)
            self.wait()

    def close(self):
        if self.svc:
            self.svc.stop()
            common.BASE = self.old


@unittest.skipUnless(CAND_DIR or CONT, "CAND_DIR or EXPOSURE_CONTAINER not set")
class Durability(unittest.TestCase):
    def setUp(self):
        self.t = Target()

    def tearDown(self):
        self.t.close()

    def test_K1_kill9_history_replays_and_every_response_stays_true(self):
        h = History(77, days=12)
        grid = {(d, lab): raw_get(with_as_of(p, d), tok) for d in h.order for lab, p, tok in paths(h.deps)}
        live = {lab: raw_get(p, tok) for lab, p, tok in paths(h.deps)}
        # idempotent responses incl. a release with requires and a plan
        top = max(h.order)
        k1, k2 = uniq("dur-r"), uniq("dur-p")
        rb = {"package": "durpkg", "version": "1.0.0", "day": top + 1, "requires": [req("p0", "1.0.0", None)]}
        r1 = call("POST", "/releases", FEED, rb, key=k1)
        pb = {"day": top + 2, "slots": 3}
        r2 = call("POST", "/plans", OPS, pb, key=k2)
        self.assertEqual((r1[0], r2[0]), (201, 201))
        live2 = {lab: raw_get(p, tok) for lab, p, tok in paths(h.deps)}
        for _ in range(3):
            self.t.kill_start()
        for (d, lab), want in grid.items():
            p, tok = [(p, t) for l, p, t in paths(h.deps) if l == lab][0]
            self.assertEqual(raw_get(with_as_of(p, d), tok), want, (d, lab))
        self.assertEqual({lab: raw_get(p, tok) for lab, p, tok in paths(h.deps)}, live2)
        self.assertEqual(call("POST", "/releases", FEED, rb, key=k1)[:2], r1[:2])
        self.assertEqual(call("POST", "/plans", OPS, pb, key=k2)[:2], r2[:2])
        self.assertEqual(err_code(post("/plans", OPS, {"day": top + 2, "slots": 1})[1]), "already_planned")
        self.assertEqual(err_code(post("/releases", FEED, dict(rb, requires=[], day=top + 2))[1]), "already_released")
        self.assertEqual(err_code(release("zz", "1.0.0", 0)[1]), "stale_time")
        # as_of ceiling survived: highest = top+2
        self.assertEqual(get("/summary?as_of=%d" % (top + 2), OPS)[0], 200)
        self.assertEqual(get("/summary?as_of=%d" % (top + 3), OPS)[0], 422)
        # a post-restart request is appended to the same history
        self.assertEqual(release("after", "1.0.0", top + 4)[0], 201)
        s, j = get("/summary?as_of=%d" % top, OPS)
        self.assertEqual(s, 200)

    def test_K2_kill_during_write_load_keeps_acked_releases_with_requires(self):
        std_reset()
        acked = []
        stop = threading.Event()

        def w(n):
            i = 0
            while not stop.is_set():
                i += 1
                body = {"package": "w%d" % n, "version": "1.0.%d" % i, "day": 0, "requires": [req("dep%d" % (i % 3), "1.0.0", None)]}
                try:
                    s, j, _ = call("POST", "/releases", FEED, body, key="k%d-%d" % (n, i), timeout=3)
                except Exception:
                    continue
                if s == 201:
                    acked.append((n, i))
        ts = [threading.Thread(target=w, args=(n,)) for n in range(8)]
        for t in ts:
            t.start()
        time.sleep(1.5)
        if self.t.svc:
            self.t.svc.kill9()
        else:
            subprocess.run(["docker", "kill", "--signal=KILL", CONT], check=True, capture_output=True)
        stop.set()
        for t in ts:
            t.join()
        if self.t.svc:
            self.t.svc.start()
        else:
            subprocess.run(["docker", "start", CONT], check=True, capture_output=True)
            self.t.wait()
        self.assertGreater(len(acked), 10)
        for n, i in acked:
            s, j = post("/releases", FEED, {"package": "w%d" % n, "version": "1.0.%d" % i, "day": 0, "requires": []})
            self.assertEqual((s, err_code(j)), (409, "already_released"), (n, i))
        s, doc, _ = call("GET", "/_test/export", timeout=30)
        self.assertEqual(s, 200)
        txt = json.dumps(doc)
        self.assertIn('"dep1"', txt)


import json  # noqa: E402

if __name__ == "__main__":
    unittest.main()
