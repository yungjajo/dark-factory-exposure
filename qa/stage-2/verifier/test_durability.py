"""R14/NFR durability: needs EXPOSURE_CONTAINER (running container of the candidate image; killed with SIGKILL)."""
import os
import subprocess
import threading
import time
import unittest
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
    def test_K1_kill9_every_stage2_response_stays_true(self):
        std_reset()
        for e, v in [("wren", "1.0.0-rc.1"), ("wren", "1.0.0"), ("heron", "1.0"), ("heron", "2.0"), ("crane", "1.2"), ("crane", "1.3")]:
            self.assertEqual(release("libz", v, 0, eco=e)[0], 201)
        release("p", "1.0.0"); release("p", "2.0.0")
        advisory("A1", "libz", [rng(None, "2.0")], sev=95, day=1, eco="heron")
        advisory("A2", "libz", [rng("1.0.0-rc.1", "1.0.0")], sev=60, day=1, eco="wren")
        scan("d1", [("heron", "libz", "1.0.0"), ("wren", "libz", "1.0.0-rc.1+b"), ("crane", "libz", "1.02")], 2)
        post("/advisories/A1/exploited", FEED, {"day": 3})
        self.assertEqual(post("/yanks", FEED, {"ecosystem": "heron", "package": "libz", "version": "2.0.0", "day": 4})[0], 200)
        self.assertEqual(post("/freezes", OPS, {"deployment_id": "d1", "from": 7, "until": 8, "day": 4})[0], 201)
        post("/tokens", OPS, {"team_id": "t1", "token": "rot", "day": 5})
        k = uniq("dur"); body = {"day": 7, "slots": 3}
        r1 = call("POST", "/plans", OPS, body, key=k)
        ky = uniq("dury"); yb = {"ecosystem": "wren", "package": "libz", "version": "1.0.0", "day": 7}
        ry = call("POST", "/yanks", FEED, yb, key=ky)
        kf = uniq("durf"); fb = {"deployment_id": "d2", "from": 9, "until": 12, "day": 7}
        rf = call("POST", "/freezes", OPS, fb, key=kf)
        self.assertEqual((r1[0], ry[0], rf[0]), (201, 200, 201))
        snap = lambda: (get("/summary", OPS)[1], expos(OPS, "?limit=500"), get("/deployments/d1", OPS)[1], get("/advisories/A2", OPS)[1])
        before = snap()
        for _ in range(3):
            kill(); start()
        self.assertEqual(snap(), before)
        self.assertEqual(call("POST", "/plans", OPS, body, key=k)[:2], r1[:2])
        self.assertEqual(call("POST", "/yanks", FEED, yb, key=ky)[:2], ry[:2])
        self.assertEqual(call("POST", "/freezes", OPS, fb, key=kf)[:2], rf[:2])
        s, j = post("/yanks", FEED, dict(yb, version="1.0.0+x"))
        self.assertEqual(err_code(j), "already_yanked")
        self.assertEqual(err_code(post("/plans", OPS, {"day": 7, "slots": 1})[1]), "already_planned")
        self.assertEqual(err_code(release("z", "1.0.0", 6)[1]), "stale_time")
        self.assertEqual(get("/deployments/d1", "rot")[0], 200)
        # freeze survived: d2 frozen on days 9..12 (d2 windows {1}: day 15 is not frozen, day 8? 8%7=1 -> before the freeze)
        s, j = post("/plans", OPS, {"day": 8, "slots": 5})
        self.assertEqual(s, 201)

    def test_K2_kill_during_write_load(self):
        std_reset()
        acked = []
        stop = threading.Event()

        def w(n):
            i = 0
            e = ["plain", "wren", "heron", "crane"][n % 4]
            while not stop.is_set():
                i += 1
                v = {"plain": "1.0.%d", "wren": "1.0.%d", "heron": "1.%d", "crane": "1.%d"}[e] % i
                try:
                    s, j, _ = call("POST", "/releases", FEED, {"ecosystem": e, "package": "w%d" % n, "version": v, "day": 0}, key="k%d-%d" % (n, i), timeout=3)
                except Exception:
                    continue
                if s == 201:
                    acked.append((n, e, v))
        ts = [threading.Thread(target=w, args=(n,)) for n in range(8)]
        for t in ts: t.start()
        time.sleep(1.5); kill(); stop.set()
        for t in ts: t.join()
        start()
        self.assertGreater(len(acked), 10)
        for n, e, v in acked:
            self.assertEqual(release("w%d" % n, v, 0, eco=e)[0], 409, (n, e, v))


if __name__ == "__main__":
    unittest.main()
