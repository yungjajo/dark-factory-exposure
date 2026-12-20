"""R3 durability: requires EXPOSURE_CONTAINER (name of a running container started from the candidate image).
Kills it with SIGKILL, restarts, and checks every earlier response is still true. Skipped if unset."""
import os
import subprocess
import threading
import time
import unittest
import uuid
from common import *

C = os.environ.get("EXPOSURE_CONTAINER")


def wait_healthy():
    t0 = time.time()
    while time.time() - t0 < 60:
        try:
            if call("GET", "/health", timeout=2)[0] == 200:
                return time.time() - t0
        except Exception:
            pass
        time.sleep(0.3)
    raise AssertionError("not healthy within 60 s")


def kill():
    subprocess.run(["docker", "kill", "--signal=KILL", C], check=True, capture_output=True)


def start():
    subprocess.run(["docker", "start", C], check=True, capture_output=True)
    return wait_healthy()


@unittest.skipUnless(C, "EXPOSURE_CONTAINER not set")
class Durability(unittest.TestCase):
    def test_R3_kill9_every_response_stays_true(self):
        std_reset()
        release("p", "1.0.0", 0); release("p", "2.0.0", 0)
        advisory("A1", "p", [rng(None, "2.0.0")], sev=95, day=1)
        scan("d1", [("p", "1.0.0")], 2)
        post("/advisories/A1/exploited", FEED, {"day": 3})
        post("/deployments/d2/changes", OPS, {"day": 3, "criticality": 5})
        post("/tokens", OPS, {"team_id": "t1", "token": "rot", "day": 4})
        k = "dur-" + uuid.uuid4().hex
        body = {"day": 7, "slots": 3}
        r1 = call("POST", "/plans", OPS, body, key=k)
        k2 = "dur2-" + uuid.uuid4().hex
        rb = {"package": "p", "version": "1.0.0", "day": 7}
        rr = call("POST", "/releases", FEED, rb, key=k2)
        self.assertEqual((r1[0], rr[0]), (201, 409))
        snap = lambda: (get("/summary", OPS)[1], expos(OPS, "?limit=500"), get("/deployments/d2", OPS)[1])
        before = snap()
        for _ in range(3):
            kill()
            start()
        self.assertEqual(snap(), before)
        self.assertEqual(get("/deployments/d1", "rot")[0], 200)
        self.assertEqual(get("/deployments/d1", T1)[0], 401)
        self.assertEqual(call("POST", "/plans", OPS, body, key=k)[:2], r1[:2])
        self.assertEqual(call("POST", "/releases", FEED, rb, key=k2)[:2], rr[:2])
        self.assertEqual(err_code(post("/plans", OPS, {"day": 7, "slots": 1})[1]), "already_planned")
        self.assertEqual(err_code(release("z", "1.0.0", 6)[1]), "stale_time")

    def test_R3_kill_during_write_load(self):
        std_reset()
        acked = []
        stop = threading.Event()

        def w(n):
            i = 0
            while not stop.is_set():
                i += 1
                try:
                    s, j, _ = call("POST", "/releases", FEED,
                                   {"package": "w%d" % n, "version": "1.0.%d" % i, "day": 0},
                                   key="k%d-%d" % (n, i), timeout=3)
                except Exception:
                    continue
                if s == 201:
                    acked.append((n, i))
        ts = [threading.Thread(target=w, args=(n,)) for n in range(8)]
        for t in ts:
            t.start()
        time.sleep(1.5)
        kill()
        stop.set()
        for t in ts:
            t.join()
        start()
        self.assertGreater(len(acked), 10)
        for n, i in acked:  # every acknowledged release must still exist -> re-release is 409
            s, j = release("w%d" % n, "1.0.%d" % i, 0)
            self.assertEqual(s, 409, (n, i))


if __name__ == "__main__":
    unittest.main()
