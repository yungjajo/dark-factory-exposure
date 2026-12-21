"""K5: a workload that uses no stage-4 feature gets, from this service and from the real stage-3
service (../stage-3), the same status and body for every request, except the added fields
(`amended_day` and `withdrawn_day` on advisories, `accepted_until` on exposures)."""
import json
import os
import random
import subprocess
import sys
import tempfile
import time
import unittest

from support import ROOT, Svc, TOK, free_port

DEPS = [
    {"deployment_id": "d1", "team_id": "t1", "criticality": 3, "windows": [0, 3]},
    {"deployment_id": "d2", "team_id": "t2", "criticality": 2, "windows": [1, 2, 3, 4]},
    {"deployment_id": "d3", "team_id": "t1", "criticality": 5, "windows": [0, 1, 2, 3, 4, 5, 6]},
]
PKGS = ["p1", "p2", "p3", "app"]
VERS = ["1.0.0", "1.1.0", "1.2.0", "2.0.0"]


def strip(x):
    if isinstance(x, dict):
        out = {}
        for k, v in x.items():
            if k in ("accepted_until",) or (k in ("amended_day", "withdrawn_day") and v is None):
                continue
            out[k] = strip(v)
        return out
    if isinstance(x, list):
        return [strip(i) for i in x]
    return x


class TestDifferential(unittest.TestCase):
    def setUp(self):
        self.stage3 = os.path.join(os.path.dirname(ROOT), "stage-3")
        if not os.path.isdir(os.path.join(self.stage3, "app")):
            self.skipTest("stage-3 is not next to stage-4")
        self.new = Svc().start()
        old = Svc()
        old.tmp = tempfile.mkdtemp(prefix="exposure-s3-")
        old.data_dir = os.path.join(old.tmp, "data")
        old.port = free_port()
        env = dict(os.environ, PORT=str(old.port), DATA_DIR=old.data_dir)
        old.proc = subprocess.Popen([sys.executable, "-B", "-m", "app"], cwd=self.stage3, env=env,
                                    stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        deadline = time.time() + 30
        while time.time() < deadline:
            try:
                if old.call("GET", "/health")[0] == 200:
                    break
            except OSError:
                time.sleep(0.05)
        self.old = old

    def tearDown(self):
        self.new.stop()
        self.old.stop()

    def both(self, method, path, body=None, who=None, key=None, raw=None):
        tok = None if who is None else TOK.get(who, who)
        a = self.old.call(method, path, body, token=tok, key=key, raw=raw)
        b = self.new.call(method, path, body, token=tok, key=key, raw=raw)
        self.assertEqual(a[0], b[0], (method, path, body, a, b))
        self.assertEqual(strip(b[1]), a[1], (method, path, body))
        return a

    def run_seed(self, seed, steps):
        rng = random.Random(seed)
        reset = {"teams": [{"team_id": "t1", "token": TOK["t1"]}, {"team_id": "t2", "token": TOK["t2"]}],
                 "deployments": DEPS, "feed_token": TOK["feed"], "scanner_token": TOK["scanner"],
                 "ops_token": TOK["ops"]}
        self.both("POST", "/_test/reset", reset)
        k = [0]

        def post(path, body, who):
            k[0] += 1
            return self.both("POST", path, body, who, "k%d" % k[0])

        day = 0
        advs = []
        for p in PKGS:
            for v in VERS:
                reqs = []
                if p == "app" and rng.random() < 0.7:
                    reqs = [{"package": "p1", "range": {"introduced": "1.0.0", "fixed": rng.choice(["1.2.0", "2.0.0"])}}]
                post("/releases", {"package": p, "version": v, "day": 0, "requires": reqs}, "feed")
        post("/yanks", {"package": "p2", "version": "1.2.0", "day": 0}, "feed")
        for i in range(steps):
            day += rng.choice([0, 0, 1, 1, 2, 3])
            r = rng.random()
            if r < 0.40:
                dep = rng.choice(DEPS)["deployment_id"]
                pk = [{"package": p, "version": rng.choice(VERS)} for p in PKGS if rng.random() < 0.7]
                post("/deployments/%s/scans" % dep, {"day": day, "packages": pk}, "scanner")
            elif r < 0.52:
                aid = "A%d" % len(advs)
                lo = rng.choice([None] + VERS[:-1])
                hi = rng.choice([None] + VERS[1:])
                if lo and hi and VERS.index(lo) >= VERS.index(hi):
                    lo = None
                post("/advisories", {"advisory_id": aid, "package": rng.choice(PKGS),
                                     "ranges": [{"introduced": lo, "fixed": hi}],
                                     "severity": rng.choice([10, 45, 75, 95]), "likelihood": 5, "day": day}, "feed")
                advs.append(aid)
            elif r < 0.60 and advs:
                post("/advisories/%s/exploited" % rng.choice(advs), {"day": day}, "feed")
            elif r < 0.68:
                post("/deployments/%s/changes" % rng.choice(DEPS)["deployment_id"],
                     {"day": day, "criticality": rng.randint(1, 5)}, "ops")
            elif r < 0.78:
                post("/plans", {"day": day, "slots": rng.randint(0, 5)}, "ops")
            elif r < 0.82:
                post("/freezes", {"deployment_id": rng.choice(DEPS)["deployment_id"], "from": day + 1,
                                  "until": day + 4, "day": day}, "ops")
            elif r < 0.85:
                post("/releases", {"package": "p9", "version": "%d.%d.0" % (rng.randint(1, 3), rng.randint(0, 3)),
                                   "day": day}, "feed")
            elif r < 0.88 and day > 0:
                post("/releases", {"package": "p8", "version": "1.0.0", "day": day - 1}, "feed")   # stale
            elif r < 0.90:
                post("/tokens", {"team_id": "t1", "token": "tt%d" % i, "day": day}, "ops")
            else:
                self.both("GET", "/advisories/%s" % rng.choice(advs or ["none"]), who="ops")
            if i % 5 == 0:
                for q in ("", "?limit=7", "?ecosystem=plain"):
                    self.both("GET", "/exposures" + q, who="ops")
                self.both("GET", "/summary", who="ops")
                self.both("GET", "/exposures", who="t1")
                self.both("GET", "/deployments/d1", who="ops")
        top = self.both("GET", "/summary", who="ops")[1]["day"]
        for a in range(0, top + 1):
            self.both("GET", "/exposures?limit=500&as_of=%d" % a, who="ops")
            self.both("GET", "/summary?as_of=%d" % a, who="ops")
            self.both("GET", "/deployments/d3?as_of=%d" % a, who="ops")
            self.both("GET", "/exposures?as_of=%d" % a, who="t2")
        # an export of one is a valid import for the other direction of the family
        st, doc = self.old.call("GET", "/_test/export")
        self.assertEqual(self.new.call("POST", "/_test/import", doc)[0], 204)
        for a in range(0, top + 1):
            old = self.old.get("ops", "/exposures?limit=500&as_of=%d" % a)
            new = self.new.get("ops", "/exposures?limit=500&as_of=%d" % a)
            self.assertEqual(strip(new[1]), old[1], a)
            self.assertEqual(self.old.get("ops", "/summary?as_of=%d" % a), self.new.get("ops", "/summary?as_of=%d" % a))

    def test_random_workloads(self):
        n = int(os.environ.get("DIFF_N", "4"))
        base = int(os.environ.get("DIFF_SEED", "1"))
        for seed in range(base, base + n):
            with self.subTest(seed=seed):
                self.run_seed(seed, int(os.environ.get("DIFF_STEPS", "120")))


if __name__ == "__main__":
    unittest.main()
