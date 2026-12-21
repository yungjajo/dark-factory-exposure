"""Durability (kill -9), export/import (section 13) and concurrency."""
import copy
import os
import threading
import time
import unittest

from support import Svc, TOK
from test_plans import random_fleet
import random


def populate(s):
    s.reset()
    for v in ("1.0.0", "1.1.0", "1.2.0"):
        s.release("libz", v, day=1)
    s.advisory("A1", "libz", [{"introduced": "1.0.0", "fixed": "1.2.0"}], sev=75, day=2)
    s.advisory("A2", "libz", [{"introduced": None, "fixed": "1.1.0"}], sev=95, day=2)
    s.scan("d1", [("libz", "1.0.0")], 3)
    s.scan("d2", [("libz", "1.1.0")], 3)
    s.post("feed", "/advisories/A1/exploited", {"day": 4})
    s.post("ops", "/deployments/d1/changes", {"day": 5, "criticality": 4, "windows": [0, 1, 2, 3, 4, 5, 6]})
    s.post("ops", "/tokens", {"team_id": "t1", "token": "rotated", "day": 6})
    s.post("ops", "/plans", {"day": 7, "slots": 5})
    s.scan("d1", [("libz", "1.2.0")], 8)
    s.scan("d1", [("libz", "1.0.0")], 9)


def snapshot_reads(s):
    out = {}
    out["summary"] = s.get("ops", "/summary")
    out["exposures"] = s.get("ops", "/exposures?limit=500")
    for d in ("d1", "d2"):
        out[d] = s.get("ops", "/deployments/" + d)
    out["adv"] = s.get("ops", "/advisories/A1")
    out["rotated"] = s.get("rotated", "/deployments/d1")
    out["old"] = s.get("t1", "/deployments/d1")
    return out


class TestDurability(unittest.TestCase):
    def test_kill_and_restart_keeps_every_response_true(self):
        s = Svc().start()
        try:
            populate(s)
            replay_body = {"day": 7, "slots": 5}
            plan = s.post("ops", "/plans", replay_body, key="plan-key-1")
            before = snapshot_reads(s)
            export_before = s.call("GET", "/_test/export")
            s.restart()
            self.assertEqual(snapshot_reads(s), before)
            self.assertEqual(s.call("GET", "/_test/export"), export_before)
            # idempotency survives the restart
            self.assertEqual(s.post("ops", "/plans", replay_body, key="plan-key-1"), plan)
            self.assertEqual(s.post("ops", "/plans", {"day": 7, "slots": 6}, key="plan-key-1")[1]["error"]["code"],
                             "idempotency_key_reuse")
            # highest day and plan day survive
            self.assertEqual(s.post("feed", "/releases", {"package": "x", "version": "1.0.0", "day": 1})[1]["error"]["code"], "stale_time")
            # held tokens survive
            self.assertEqual(s.post("ops", "/tokens", {"team_id": "t2", "token": "rotated", "day": 20})[1]["error"]["code"], "token_taken")
            self.assertEqual(s.post("ops", "/tokens", {"team_id": "t2", "token": TOK["t1"], "day": 20})[1]["error"]["code"], "token_taken")
        finally:
            s.stop()

    def test_every_acknowledged_write_survives_repeated_kills(self):
        s = Svc().start()
        try:
            s.reset()
            for i in range(30):
                s.release("p", "1.%d.0" % i, day=i)
                if i % 7 == 0:
                    s.restart()
            for i in range(30):
                st, _ = s.post("feed", "/releases", {"package": "p", "version": "1.%d.0" % i, "day": 100})
                self.assertEqual(st, 409)
        finally:
            s.stop()

    def test_torn_tail_is_discarded(self):
        s = Svc().start()
        try:
            s.reset()
            s.release("p", "1.0.0")
            s.kill()
            with open(os.path.join(s.data_dir, "journal.log"), "ab") as f:
                f.write(b'deadbeef {"t":"release","pack')  # torn, no newline
            s.start()
            self.assertEqual(s.post("feed", "/releases", {"package": "p", "version": "1.0.0", "day": 0})[0], 409)
            self.assertEqual(s.post("feed", "/releases", {"package": "p", "version": "1.0.1", "day": 0})[0], 201)
            s.restart()
            self.assertEqual(s.post("feed", "/releases", {"package": "p", "version": "1.0.1", "day": 0})[0], 409)
        finally:
            s.stop()

    def test_snapshot_compaction_and_reset_survive_restart(self):
        s = Svc().start()
        try:
            populate(s)
            s.reset()  # snapshot of a fresh state, journal truncated
            s.release("q", "2.0.0")
            s.restart()
            self.assertEqual(s.post("feed", "/releases", {"package": "q", "version": "2.0.0", "day": 0})[0], 409)
            self.assertEqual(s.get("ops", "/summary")[1]["open_exposures"], 0)
            self.assertEqual(s.post("scanner", "/deployments/d1/scans", {"day": 1, "packages": [
                {"package": "libz", "version": "1.0.0"}]})[1]["error"]["code"], "unknown_release")
        finally:
            s.stop()


class TestTransfer(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.s = Svc().start()

    @classmethod
    def tearDownClass(cls):
        cls.s.stop()

    def test_round_trip_exact_and_behaviour_identical(self):
        s = self.s
        populate(s)
        key_body = {"package": "libz", "version": "1.3.0", "day": 10}
        first = s.post("feed", "/releases", key_body, key="rk")
        st, doc = s.call("GET", "/_test/export")
        self.assertEqual(st, 200)
        reads = snapshot_reads(s)
        s.reset()
        self.assertEqual(s.get("ops", "/summary")[1]["open_exposures"], 0)
        self.assertEqual(s.call("POST", "/_test/import", doc)[0], 204)
        self.assertEqual(s.call("GET", "/_test/export"), (200, doc))
        self.assertEqual(snapshot_reads(s), reads)
        self.assertEqual(s.post("feed", "/releases", key_body, key="rk"), first)  # idempotency restored
        self.assertEqual(s.post("ops", "/plans", {"day": 7, "slots": 1}, key="zzz")[1]["error"]["code"], "stale_time")
        # random fleet
        random_fleet(s, random.Random(7))
        _, doc2 = s.call("GET", "/_test/export")
        s.reset()
        self.assertEqual(s.call("POST", "/_test/import", doc2)[0], 204)
        self.assertEqual(s.call("GET", "/_test/export"), (200, doc2))
        s.restart()  # an import is durable too
        self.assertEqual(s.call("GET", "/_test/export"), (200, doc2))

    def test_invalid_imports_change_nothing(self):
        s = self.s
        populate(s)
        _, doc = s.call("GET", "/_test/export")
        before = s.call("GET", "/_test/export")

        def mutate(fn):
            d = copy.deepcopy(doc)
            fn(d)
            return d

        bad = [
            {}, [], {"teams": []}, "x",
            mutate(lambda d: d.update(format="other")),
            mutate(lambda d: d.update(extra=1)),
            mutate(lambda d: d.pop("plans")),
            mutate(lambda d: d.update(highest_day=0)),
            mutate(lambda d: d.update(highest_day=1.5)),
            mutate(lambda d: d["scans"].pop()),
            mutate(lambda d: d["scans"][-1].update(seq=d["scans"][0]["seq"])),
            mutate(lambda d: d["scans"][-1].update(hw=10 ** 6)),
            mutate(lambda d: d.update(nseq=0)),
            mutate(lambda d: d.update(scan_floor=10 ** 6)),
            mutate(lambda d: d["advisories"][0].update(published_seq=d["scans"][0]["seq"])),
            mutate(lambda d: d["advisories"][0].update(withdrawal={"day": 1, "seq": 10 ** 6})),
            mutate(lambda d: d["advisories"][0].update(flag_day=3)),
            mutate(lambda d: d["acceptances"].append({"deployment_id": "d1", "advisory_id": "A1", "day": 5, "until": 2, "seq": 9})),
            mutate(lambda d: d["acceptances"].append({"deployment_id": "d1", "advisory_id": "nope", "day": 1, "until": 2, "seq": 9})),
            mutate(lambda d: d["deployments"][0].update(team_id="nope")),
            mutate(lambda d: d["deployments"][0]["packages"].append({"package": "ghost", "version": "9.9.9"})),
            mutate(lambda d: d["releases"].append(dict(d["releases"][0]))),
            mutate(lambda d: d["advisories"][0].update(severity=1000)),
            mutate(lambda d: d["idempotency"][0].update(status="x")),
            mutate(lambda d: d["held_tokens"].clear()),
            mutate(lambda d: d["plans"][0]["upgrades"].append({"deployment_id": "zz", "package": "libz", "version": "1.2.0"})),
        ]
        for i, b in enumerate(bad):
            st, r = s.call("POST", "/_test/import", b)
            self.assertEqual((i, st), (i, 422))
            self.assertEqual(r["error"]["code"], "validation_failed")
        self.assertEqual(s.call("POST", "/_test/import", raw=b"{broken")[0], 422)
        self.assertEqual(s.call("GET", "/_test/export"), before)


class TestConcurrency(unittest.TestCase):
    def test_fifty_in_flight(self):
        s = Svc().start()
        try:
            s.reset()
            results = []
            lock = threading.Lock()

            def worker(i):
                t0 = time.time()
                r = s.call("POST", "/releases", {"package": "p", "version": "1.%d.0" % i, "day": 1}, token=TOK["feed"], key="k%d" % i)
                with lock:
                    results.append((r[0], time.time() - t0))

            ts = [threading.Thread(target=worker, args=(i,)) for i in range(50)]
            [t.start() for t in ts]
            [t.join() for t in ts]
            self.assertEqual([r[0] for r in results], [201] * 50)
            self.assertLess(max(r[1] for r in results), 1.0)
            # same key and same body, 50 at once => one effect, identical answers
            out = []

            def same():
                out.append(s.call("POST", "/releases", {"package": "q", "version": "1.0.0", "day": 2}, token=TOK["feed"], key="same"))

            ts = [threading.Thread(target=same) for _ in range(50)]
            [t.start() for t in ts]
            [t.join() for t in ts]
            self.assertEqual(len({(r[0], str(r[1])) for r in out}), 1)
            self.assertEqual(out[0][0], 201)
            # concurrent scans + plans + reads keep the summary consistent
            errs = []

            def reader():
                for _ in range(10):
                    st, b = s.call("GET", "/summary", token=TOK["ops"])
                    if st != 200:
                        errs.append(st)

            ts = [threading.Thread(target=reader) for _ in range(25)]
            ts += [threading.Thread(target=worker, args=(100 + i,)) for i in range(25)]
            [t.start() for t in ts]
            [t.join() for t in ts]
            self.assertEqual(errs, [])
        finally:
            s.stop()


if __name__ == "__main__":
    unittest.main()
