"""R11: a real Stage-1 service (frozen 2eda75d) is driven mid-quarter, exported; Stage 2 imports it.
Env: EXPOSURE_S1_BASE (stage-1 service) and EXPOSURE_BASE (stage-2 candidate). Skipped if S1 base unset."""
import json
import os
import unittest
from common import *

S1 = os.environ.get("EXPOSURE_S1_BASE")


def s1(method, path, token=None, body=None, key=None):
    return rawcall(S1, method, path, token, body, key)


def s2(method, path, token=None, body=None, key=None):
    return rawcall(BASE, method, path, token, body, key)


def strip_eco(x):
    """Remove the stage-2 'ecosystem: plain' decoration to compare with stage-1 shapes."""
    if isinstance(x, dict):
        return {k: strip_eco(v) for k, v in x.items() if not (k == "ecosystem" and v == "plain")}
    if isinstance(x, list):
        return [strip_eco(v) for v in x]
    return x


@unittest.skipUnless(S1, "EXPOSURE_S1_BASE not set")
class ImportFromStage1(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cfg = {"teams": [{"team_id": "t1", "token": "t1-a"}, {"team_id": "t2", "token": "t2-a"}],
               "deployments": [{"deployment_id": "d1", "team_id": "t1", "criticality": 3, "windows": [0, 3]},
                               {"deployment_id": "d2", "team_id": "t1", "criticality": 2, "windows": [1, 4]},
                               {"deployment_id": "d3", "team_id": "t2", "criticality": 5, "windows": [0, 1, 2, 3, 4, 5, 6]}],
               "feed_token": "feed-a", "scanner_token": "scan-a", "ops_token": "ops-a"}
        assert s1("POST", "/_test/reset", None, cfg)[0] == 204
        cls.log = []   # (method,path,token,body,key,status,raw)

        def do(method, path, token, body, key):
            st, raw = s1(method, path, token, body, key)
            cls.log.append((method, path, token, body, key, st, raw))
            return st, raw
        cls.do = staticmethod(do)
        for v in ["1.0.0", "1.1.0", "1.2.0", "2.0.0"]:
            do("POST", "/releases", "feed-a", {"package": "libz", "version": v, "day": 0}, "r-" + v)
        do("POST", "/releases", "feed-a", {"package": "libz", "version": "1.0.0", "day": 0}, "r-dup")  # 409 refusal
        do("POST", "/releases", "feed-a", {"package": "app", "version": "1.0.0", "day": 0}, "r-app1")
        do("POST", "/releases", "feed-a", {"package": "app", "version": "1.1.0", "day": 1}, "r-app2")
        do("POST", "/advisories", "feed-a", {"advisory_id": "A1", "package": "libz", "ranges": [{"introduced": None, "fixed": "1.2.0"}], "severity": 95, "likelihood": 200, "day": 1}, "a1")
        do("POST", "/advisories", "feed-a", {"advisory_id": "A2", "package": "app", "ranges": [{"introduced": "1.0.0", "fixed": "1.1.0"}], "severity": 50, "likelihood": 10, "day": 1}, "a2")
        do("POST", "/deployments/d1/scans", "scan-a", {"day": 2, "packages": [{"package": "libz", "version": "1.0.0"}, {"package": "app", "version": "1.0.0"}]}, "s1")
        do("POST", "/deployments/d2/scans", "scan-a", {"day": 2, "packages": [{"package": "libz", "version": "1.1.0"}]}, "s2")
        do("POST", "/deployments/d3/scans", "scan-a", {"day": 3, "packages": [{"package": "libz", "version": "1.0.0"}]}, "s3")
        do("POST", "/advisories/A1/exploited", "feed-a", {"day": 4}, "x1")
        do("POST", "/deployments/d2/changes", "ops-a", {"day": 4, "criticality": 5}, "c1")
        do("POST", "/plans", "ops-a", {"day": 5, "slots": 2}, "p5")
        do("POST", "/deployments/d1/scans", "scan-a", {"day": 6, "packages": [{"package": "libz", "version": "1.2.0"}, {"package": "app", "version": "1.0.0"}]}, "s1b")
        do("POST", "/tokens", "ops-a", {"team_id": "t1", "token": "t1-b", "day": 6}, "tk1")
        do("POST", "/tokens", "ops-a", {"feed": True, "team_id": "t1", "token": "feed-b", "day": 6}, "tk-bad")   # refusal (422?)
        do("POST", "/plans", "ops-a", {"day": 7, "slots": 1}, "p7")
        do("POST", "/plans", "ops-a", {"day": 7, "slots": 3}, "p7again")   # already_planned refusal
        do("POST", "/releases", "feed-a", {"package": "libz", "version": "3.0.0", "day": 2}, "stale")  # stale_time refusal
        st, raw = s1("GET", "/_test/export")
        assert st == 200
        cls.doc = raw
        cls.s1_state = {p: s1("GET", p, "ops-a")[1] for p in ["/summary", "/exposures?limit=500", "/deployments/d1", "/deployments/d2", "/deployments/d3", "/advisories/A1", "/advisories/A2"]}
        cls.s1_exp = json.loads(cls.s1_state["/exposures?limit=500"])
        std_reset()  # dirty stage-2 state first, so import must replace it
        release("junk", "1.0.0"); advisory("JUNK", "junk", [rng(None, None)])
        cls.imp = s2("POST", "/_test/import", None, cls.doc)

    def test_I1_import_204(self):
        self.assertEqual(self.imp[0], 204, self.imp)

    def test_I2_state_equal_modulo_ecosystem(self):
        for p, raw in self.s1_state.items():
            st, raw2 = s2("GET", p, "ops-a")
            self.assertEqual(st, 200, p)
            self.assertEqual(strip_eco(json.loads(raw2)), json.loads(raw), p)
        # ecosystem decoration present
        e = json.loads(s2("GET", "/exposures?limit=500", "ops-a")[1])["exposures"]
        self.assertTrue(e and all(x["ecosystem"] == "plain" for x in e))
        d = json.loads(s2("GET", "/deployments/d1", "ops-a")[1])["deployment"]
        self.assertTrue(all(x["ecosystem"] == "plain" for x in d["packages"]))
        # junk from before the import is gone
        self.assertEqual(s2("GET", "/advisories/JUNK", "ops-a")[0], 404)

    def test_I3_completed_responses_repeat_byte_for_byte(self):
        n = 0
        for (m, path, tok, body, key, st, raw) in self.log:
            if st == 0:
                continue
            # the replay must be with the (old) token valid at that time; token changes: t1 had new token. Use same caller token if still known
            st2, raw2 = s2(m, path, tok, body, key)
            if st2 == 401:      # token rotated away; skip that probe (covered by I5)
                continue
            self.assertEqual((st2, raw2), (st, raw), (path, key))
            n += 1
        self.assertGreater(n, 15)

    def test_I4_quarter_continues(self):
        # highest day = 7: day 6 request is stale, day 7 ok
        st, raw = s2("POST", "/releases", "feed-a", {"package": "libz", "version": "9.0.0", "day": 6}, "n1")
        self.assertEqual((st, json.loads(raw)["error"]["code"]), (409, "stale_time"))
        st, raw = s2("POST", "/plans", "ops-a", {"day": 7, "slots": 5}, "n2")
        self.assertEqual((st, json.loads(raw)["error"]["code"]), (409, "already_planned"))
        st, raw = s2("POST", "/plans", "ops-a", {"day": 8, "slots": 5}, "n3")
        self.assertEqual(st, 201, raw)
        for u in json.loads(raw)["plan"]["upgrades"]:
            self.assertEqual(u["ecosystem"], "plain")
        # exposures keep opened_day/fix_by and exploited
        e = {(x["deployment_id"], x["advisory_id"]): x for x in json.loads(s2("GET", "/exposures?limit=500", "ops-a")[1])["exposures"]}
        for x in self.s1_exp["exposures"]:
            y = e[(x["deployment_id"], x["advisory_id"])]
            for k in ["opened_day", "fix_by", "exploited", "version", "package"]:
                self.assertEqual(x[k], y[k], k)
        # new scan on imported world closes/opens exposures and uses the old fix_by
        st, raw = s2("POST", "/deployments/d3/scans", "scan-a", {"day": 9, "packages": [{"package": "libz", "version": "1.2.0"}]}, "n4")
        self.assertEqual(st, 200)
        sm = json.loads(s2("GET", "/summary", "ops-a")[1])
        self.assertEqual(sm["day"], 9)

    def test_I5_tokens_and_idempotency_scoped(self):
        self.assertEqual(s2("GET", "/deployments/d1", "t1-a")[0], 401)   # rotated away
        self.assertEqual(s2("GET", "/deployments/d1", "t1-b")[0], 200)
        # a token that was held is taken
        st, raw = s2("POST", "/tokens", "ops-a", {"team_id": "t2", "token": "t1-a", "day": 20}, "tt1")
        self.assertEqual((st, json.loads(raw)["error"]["code"]), (409, "token_taken"))
        # same key, different body -> reuse conflict
        st, raw = s2("POST", "/plans", "ops-a", {"day": 30, "slots": 9}, "p7")
        self.assertEqual((st, json.loads(raw)["error"]["code"]), (409, "idempotency_key_reuse"))

    def test_I6_import_of_stage1_new_features_work_afterwards(self):
        st, raw = s2("POST", "/yanks", "feed-a", {"package": "libz", "version": "2.0.0", "day": 40}, "y1")
        self.assertEqual(st, 200)
        st, raw = s2("POST", "/releases", "feed-a", {"ecosystem": "wren", "package": "libz", "version": "1.0.0-rc.1", "day": 40}, "w1")
        self.assertEqual(st, 201)

    def test_I7_roundtrip_stage2_export_import(self):
        st, doc2 = s2("GET", "/_test/export")
        self.assertEqual(st, 200)
        snap = [s2("GET", p, "ops-a")[1] for p in ["/summary", "/exposures?limit=500", "/deployments/d1", "/advisories/A1"]]
        std_reset()
        self.assertEqual(s2("POST", "/_test/import", None, doc2)[0], 204)
        self.assertEqual([s2("GET", p, "ops-a")[1] for p in ["/summary", "/exposures?limit=500", "/deployments/d1", "/advisories/A1"]], snap)


@unittest.skipUnless(S1, "EXPOSURE_S1_BASE not set")
class ImportRejects(unittest.TestCase):
    def test_I8_invalid_documents_422_and_state_unchanged(self):
        std_reset()
        release("keep", "1.0.0")
        before = [rawcall(BASE, "GET", p, OPS)[1] for p in ["/summary", "/exposures?limit=500"]]
        good = rawcall(S1, "GET", "/_test/export")[1]
        docs = [b"", b"null", b"[]", b"{}", b"not json", b'{"format":"x"}', good[: len(good) // 2], b'"x"', b"123"]
        try:
            d = json.loads(good)
            if isinstance(d, dict):
                for k in list(d)[:6]:
                    dd = dict(d); dd[k] = "garbage"; docs.append(json.dumps(dd).encode())
                    dd = dict(d); del dd[k]; docs.append(json.dumps(dd).encode())
        except Exception:
            pass
        for doc in docs:
            st, raw = rawcall(BASE, "POST", "/_test/import", None, doc)
            self.assertIn(st, (422,), (doc[:60], st, raw[:100]))
        after = [rawcall(BASE, "GET", p, OPS)[1] for p in ["/summary", "/exposures?limit=500"]]
        self.assertEqual(before, after)
        self.assertEqual(rawcall(BASE, "GET", "/advisories/NOPE", OPS)[0], 404)
        self.assertEqual(release("keep", "1.0.0")[0], 409)


if __name__ == "__main__":
    unittest.main()
