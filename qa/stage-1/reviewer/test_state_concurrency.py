"""Spec-first checks: state transfer (S13) and concurrency (S1 'concurrent requests and retries', S2)."""
import json
import threading
import time
import unittest
from concurrent.futures import ThreadPoolExecutor

from lib import *

ANY = [{"introduced": None, "fixed": None}]


def build_world():
    for v in ("1.0.0", "1.1.0", "1.2.0"):
        release("libz", v, 0, key="w-rel-" + v)
    release("libq", "2.0.0", 0, key="w-relq")
    scan("d1", 1, [("libz", "1.0.0"), ("libq", "2.0.0")], key="w-scan1")
    scan("d3", 1, [("libz", "1.1.0")], key="w-scan3")
    advisory("A1", "libz", [{"introduced": None, "fixed": "1.2.0"}], 75, 2, key="w-adv1")
    advisory("A2", "libq", ANY, 95, 3, key="w-adv2")
    exploited("A1", 4, key="w-exp1")
    change("d2", 5, criticality=4, windows=[2, 5], key="w-chg")
    post("/tokens", {"team_id": "t2", "token": "t2-new", "day": 5}, OPS, key="w-tok")
    plan(7, 2, key="w-plan")


def snapshot():
    out = {"sum": summary().body, "ex": exposures(OPS, "?limit=500").body,
           "deps": {d: deployment(d).body for d in ("d1", "d2", "d3")},
           "adv": {a: call("GET", f"/advisories/{a}", token=OPS).body for a in ("A1", "A2")}}
    return out


class TestState(unittest.TestCase):
    def setUp(self):
        reset()

    def test_S13_export_import_roundtrip(self):
        build_world()
        before = snapshot()
        r1 = call("GET", "/_test/export")
        self.assertEqual(r1.status, 200)
        self.assertIsNotNone(r1.body, "export must be a JSON document")
        doc = r1.raw
        # wipe with a different configuration, then restore
        reset(base_reset(teams=[{"team_id": "tx", "token": "tx-tok"}], deployments=[], feed_token="f2", scanner_token="s2", ops_token="o2"))
        self.assertEqual(deployment("d1").status, 401)
        r = call("POST", "/_test/import", raw_body=doc)
        self.assertEqual(r.status, 204, r)
        self.assertEqual(snapshot(), before)
        # tokens (incl. rotated) restored; old rotated team token unknown
        self.assertEqual(deployment("d3", "t2-new").status, 200)
        self.assertEqual(deployment("d3", T2).status, 401)
        self.assertEqual(call("GET", "/health").status, 200)

    def test_S13_import_restores_idempotency_and_behaviour(self):
        build_world()
        r_rel = release("libz", "1.0.0", 0, key="w-rel-1.0.0")
        r_plan = plan(7, 2, key="w-plan")
        doc = call("GET", "/_test/export").raw
        reset()
        self.assertEqual(call("POST", "/_test/import", raw_body=doc).status, 204)
        # completed responses of S12 restored
        rr = release("libz", "1.0.0", 0, key="w-rel-1.0.0")
        self.assertEqual((rr.status, rr.body), (r_rel.status, r_rel.body))
        rp = plan(7, 2, key="w-plan")
        self.assertEqual((rp.status, rp.body), (r_plan.status, r_plan.body))
        # same key, different body -> still reuse
        self.assertEqual(release("libz", "1.1.0", 0, key="w-rel-1.0.0").code, "idempotency_key_reuse")
        # highest day restored: stale applies
        self.assertEqual(release("libx", "1.0.0", 3).code, "stale_time")
        # one plan per day restored
        self.assertEqual(plan(7, 1).code, "already_planned")
        # token rotation history restored
        self.assertEqual(post("/tokens", {"team_id": "t1", "token": T2, "day": 8}, OPS).code, "token_taken")
        self.assertEqual(post("/tokens", {"team_id": "t1", "token": "t2-new", "day": 8}, OPS).code, "token_taken")
        # an exposure that was open still has its original fix_by after import and new events behave normally
        e = [x for x in exposures().body["exposures"] if x["advisory_id"] == "A1"]
        self.assertTrue(all(x["fix_by"] == x["opened_day"] + 30 for x in e), e)
        self.assertEqual(release("libz", "1.3.0", 8).status, 201)

    def test_S13_import_is_independent_of_prior_state(self):
        build_world()
        doc = call("GET", "/_test/export").raw
        before = snapshot()
        release("libz", "3.0.0", 20)
        advisory("A9", "libz", ANY, 5, 20)
        self.assertEqual(call("POST", "/_test/import", raw_body=doc).status, 204)
        self.assertEqual(snapshot(), before)
        self.assertEqual(call("GET", "/advisories/A9", token=OPS).status, 404)
        self.assertEqual(release("libz", "3.0.0", 8).status, 201)  # release gone, day back to 7

    def test_S13_invalid_import_changes_nothing(self):
        build_world()
        before = snapshot()
        doc = call("GET", "/_test/export").raw
        for raw in ("", "null", "[]", "{}", '{"x":1}', "garbage", '"str"', "123", '{"teams": 5}', doc[: len(doc) // 2]):
            r = call("POST", "/_test/import", raw_body=raw)
            self.assertEqual((r.status, r.code), (422, "validation_failed"), raw[:60])
            self.assertEqual(snapshot(), before)

    def test_S13_export_no_auth_and_stable(self):
        build_world()
        a = call("GET", "/_test/export")
        b = call("GET", "/_test/export")
        self.assertEqual((a.status, b.status), (200, 200))
        self.assertEqual(a.body, b.body)

    def test_S13_roundtrip_preserves_open_exposure_fix_by_after_change(self):
        release("libz", "1.0.0", 0)
        scan("d1", 1, [("libz", "1.0.0")])
        advisory("A1", "libz", ANY, 95, 2)
        change("d1", 3, criticality=5)
        doc = call("GET", "/_test/export").raw
        reset()
        self.assertEqual(call("POST", "/_test/import", raw_body=doc).status, 204)
        e = exposures().body["exposures"][0]
        self.assertEqual((e["opened_day"], e["fix_by"]), (2, 9))
        self.assertEqual(summary().body["risk"], 5 * 95)

    def test_S13_import_timeout_budget_with_big_state(self):
        # state of moderate size must export/import well inside the 10 s budget
        for i in range(300):
            release(f"p{i % 100}", f"1.{i // 100}.{i % 100}", 0, key=f"b{i}")
        t = time.time()
        doc = call("GET", "/_test/export", timeout=15)
        t_exp = time.time() - t
        t = time.time()
        r = call("POST", "/_test/import", raw_body=doc.raw, timeout=15)
        t_imp = time.time() - t
        self.assertEqual(r.status, 204)
        self.assertLess(t_exp, 10)
        self.assertLess(t_imp, 10)


def parallel(fn, n=50):
    with ThreadPoolExecutor(max_workers=n) as ex:
        return list(ex.map(fn, range(n)))


class TestConcurrency(unittest.TestCase):
    def setUp(self):
        reset()

    def test_S12_same_key_same_body_parallel_applies_once(self):
        rs = parallel(lambda i: release("libz", "1.0.0", 0, key="same"))
        self.assertEqual({r.status for r in rs}, {201}, [r for r in rs if r.status != 201][:3])
        self.assertEqual(len({r.raw for r in rs}), 1)
        self.assertEqual(release("libz", "1.0.0", 0).code, "already_released")

    def test_S12_same_key_parallel_plans(self):
        release("libz", "1.0.0", 0)
        release("libz", "1.1.0", 0)
        scan("d3", 1, [("libz", "1.0.0")])
        advisory("A1", "libz", [{"introduced": None, "fixed": "1.1.0"}], 50, 2)
        rs = parallel(lambda i: plan(7, 5, key="pp"))
        self.assertEqual({r.status for r in rs}, {201})
        self.assertEqual(len({r.raw for r in rs}), 1)

    def test_S1_distinct_keys_same_release_one_wins(self):
        rs = parallel(lambda i: release("libz", "1.0.0", 0))
        codes = sorted((r.status, r.code) for r in rs)
        self.assertEqual(codes.count((201, None)), 1, codes)
        self.assertEqual(codes.count((409, "already_released")), 49, codes)

    def test_S1_distinct_keys_same_plan_day_one_wins(self):
        rs = parallel(lambda i: plan(7, i + 1))
        st = sorted(r.status for r in rs)
        self.assertEqual(st.count(201), 1, st)
        self.assertEqual(st.count(409), 49)
        self.assertTrue(all(r.code == "already_planned" for r in rs if r.status == 409))

    def test_S1_distinct_keys_same_advisory_and_exploit_one_wins(self):
        rs = parallel(lambda i: advisory("A1", "libz", ANY, 5, 0))
        self.assertEqual(sorted(r.status for r in rs).count(201), 1)
        rs = parallel(lambda i: exploited("A1", 1))
        self.assertEqual(sorted(r.status for r in rs).count(200), 1)
        self.assertEqual(call("GET", "/advisories/A1", token=OPS).body["advisory"]["exploited_day"], 1)

    def test_S12_same_key_different_bodies_exactly_one_applies(self):
        rs = parallel(lambda i: release("libz", f"1.0.{i}", 0, key="clash"))
        self.assertEqual(sorted(r.status for r in rs).count(201), 1)
        self.assertTrue(all(r.code == "idempotency_key_reuse" for r in rs if r.status != 201))

    def test_S3_concurrent_days_invariant(self):
        days = list(range(0, 50))
        rs = parallel(lambda i: release("libz", f"1.0.{i}", days[i]))
        ok_days = [days[i] for i, r in enumerate(rs) if r.status == 201]
        stale = [days[i] for i, r in enumerate(rs) if r.status == 409]
        self.assertEqual(len(ok_days) + len(stale), 50, [r for r in rs if r.status not in (201, 409)][:3])
        top = summary().body["day"]
        self.assertEqual(top, max(ok_days))
        self.assertTrue(all(d < top for d in stale), (stale, top))
        self.assertTrue(all(r.code == "stale_time" for r in rs if r.status == 409))
        # a later request at `top` still works, at top-1 is stale
        self.assertEqual(release("libz", "2.0.0", top).status, 201)

    def test_S1_concurrent_scans_all_deployments_consistent(self):
        release("libz", "1.0.0", 0)
        release("libz", "1.1.0", 0)
        advisory("A1", "libz", [{"introduced": None, "fixed": "1.1.0"}], 50, 0)
        vers = ["1.0.0", "1.1.0"]
        rs = parallel(lambda i: scan("d1", 1, [("libz", vers[i % 2])]))
        self.assertEqual({r.status for r in rs}, {200})
        d = deployment("d1").body["deployment"]
        ex = exposures().body["exposures"]
        # exposure must agree with the final state of the deployment (rule 1/2)
        running = d["packages"][0]["version"]
        self.assertEqual(len(ex), 1 if running == "1.0.0" else 0, (running, ex))
        s = summary().body
        self.assertEqual(s["open_exposures"], len(ex))

    def test_S2_concurrent_reads_during_writes(self):
        release("libz", "1.0.0", 0)
        def work(i):
            if i % 5 == 0:
                return scan("d1", 1, [("libz", "1.0.0")]).status
            if i % 5 == 1:
                return exposures().status
            if i % 5 == 2:
                return summary().status
            if i % 5 == 3:
                return deployment("d1", T1).status
            return call("GET", "/health").status
        sts = parallel(work)
        self.assertTrue(all(s in (200,) for s in sts), sts)


if __name__ == "__main__":
    unittest.main()
