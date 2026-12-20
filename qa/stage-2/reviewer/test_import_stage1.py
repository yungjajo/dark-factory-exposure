"""R11: POST /_test/import accepts a document exported by the real stage-1 service (stage-2.md "Upgrades").

Needs a stage-1 service built from 2eda75d: STAGE1_URL=http://127.0.0.1:<port>  (BASE_URL is the stage-2 service).
Also covers stage-2 -> stage-2 export/import (S1 §13) including yanks, freezes and idempotency records.
"""
import copy
import json
import os
import unittest

import lib
from lib import *

S1 = os.environ.get("STAGE1_URL")


def s1(method, path, body=None, token=None, key=None, raw_body=None):
    return call(method, path, body, token=token, key=key, raw_body=raw_body, base=S1)


def strip_eco(x):
    """remove the stage-2-only `ecosystem` key (value must be plain) to compare with stage-1 shapes."""
    if isinstance(x, dict):
        if "ecosystem" in x:
            assert x["ecosystem"] == "plain", x
        return {k: strip_eco(v) for k, v in x.items() if k != "ecosystem"}
    if isinstance(x, list):
        return [strip_eco(v) for v in x]
    return x


@unittest.skipUnless(S1, "set STAGE1_URL to a running stage-1 service built from 2eda75d")
class TestStage1Import(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.log = []   # (method, path, body, token, key, status, raw)
        reset_body = base_reset()
        assert s1("POST", "/_test/reset", reset_body).status == 204

        def rec(method, path, body, token, key):
            r = s1(method, path, body, token=token, key=key)
            cls.log.append((method, path, body, token, key, r.status, r.raw))
            return r

        cls.rec = staticmethod(rec)
        for i, v in enumerate(("1.0.0", "1.1.0", "1.2.0", "2.0.0")):
            assert rec("POST", "/releases", {"package": "libz", "version": v, "day": 0}, FEED, f"r{i}").status == 201
        for i, v in enumerate(("1.0.0", "1.5.0")):
            assert rec("POST", "/releases", {"package": "other", "version": v, "day": 1}, FEED, f"ro{i}").status == 201
        r = rec("POST", "/releases", {"package": "libz", "version": "1.0.0", "day": 1}, FEED, "dup")
        assert r.status == 409
        assert rec("POST", "/advisories", {"advisory_id": "A1", "package": "libz", "ranges": [{"introduced": "1.0.0", "fixed": "1.2.0"}],
                                           "severity": 95, "likelihood": 100, "day": 2}, FEED, "a1").status == 201
        assert rec("POST", "/advisories", {"advisory_id": "A2", "package": "other", "ranges": [{"introduced": None, "fixed": "1.5.0"}],
                                           "severity": 30, "likelihood": 500, "day": 2}, FEED, "a2").status == 201
        assert rec("POST", "/advisories/A1/exploited", {"day": 3}, FEED, "x1").status == 200
        for d, pk in (("d1", [("libz", "1.0.0"), ("other", "1.0.0")]), ("d2", [("libz", "1.1.0")]), ("d3", [("libz", "2.0.0")])):
            assert rec("POST", f"/deployments/{d}/scans", {"day": 4, "packages": [{"package": p, "version": v} for p, v in pk]},
                       SCAN, "s" + d).status == 200
        assert rec("POST", "/deployments/d1/changes", {"day": 5, "criticality": 5}, OPS, "c1").status == 200
        assert rec("POST", "/tokens", {"team_id": "t1", "token": "team1-new", "day": 6}, OPS, "tk1").status == 200
        assert rec("POST", "/plans", {"day": 7, "slots": 1}, OPS, "p7").status == 201
        assert rec("POST", "/deployments/d1/scans", {"day": 7, "packages": [{"package": "libz", "version": "1.2.0"}, {"package": "other", "version": "1.0.0"}]},
                   SCAN, "s2d1").status == 200
        assert rec("POST", "/plans", {"day": 8, "slots": 3}, OPS, "p8").status == 201
        assert rec("POST", "/advisories", {"advisory_id": "A1", "package": "libz", "ranges": [{"introduced": None, "fixed": None}],
                                           "severity": 1, "likelihood": 1, "day": 8}, FEED, "a1dup").status == 409
        cls.state1 = cls.snapshot(s1)
        cls.doc = s1("GET", "/_test/export").raw
        assert len(cls.doc) > 100

    def setUp(self):
        # a fresh stage-2 service state (different teams/tokens), then import the stage-1 document
        reset(base_reset(feed_token="other-feed", teams=[{"team_id": "zz", "token": "zz-tok"}],
                         deployments=[{"deployment_id": "zz1", "team_id": "zz", "criticality": 1, "windows": [0]}]))
        r = call("POST", "/_test/import", raw_body=self.doc)
        self.assertEqual(r.status, 204, r)

    @staticmethod
    def snapshot(fn):
        out = {}
        out["summary"] = fn("GET", "/summary", token=OPS).body
        out["exposures"] = fn("GET", "/exposures?limit=500", token=OPS).body
        for d in ("d1", "d2", "d3"):
            out["dep" + d] = fn("GET", f"/deployments/{d}", token=OPS).body
        for a in ("A1", "A2"):
            out["adv" + a] = fn("GET", f"/advisories/{a}", token=OPS).body
        return out

    def test_R11_state_equal_modulo_ecosystem_plain(self):
        now = self.snapshot(lambda m, p, token=None: call(m, p, token=token))
        self.assertEqual(strip_eco(now), self.state1)

    def test_R11_records_now_carry_ecosystem_plain(self):
        for e in exposures().body["exposures"]:
            self.assertEqual(e["ecosystem"], "plain")
        for p in deployment("d1").body["deployment"]["packages"]:
            self.assertEqual(p["ecosystem"], "plain")
        self.assertEqual(call("GET", "/advisories/A1", token=OPS).body["advisory"]["ecosystem"], "plain")

    def test_R11_completed_responses_repeat_exactly_as_stage1_wrote_them(self):
        for method, path, body, token, key, status, raw in self.log:
            tok = token
            r = call(method, path, body, token=tok, key=key)
            self.assertEqual(r.status, status, (path, key, raw, r.raw))
            self.assertEqual(r.body, json.loads(raw) if raw else None, (path, key))
            self.assertNotIn("ecosystem", r.raw, ("repeat must not gain an ecosystem", path, key))
            self.assertEqual(r.raw.strip(), raw.strip(), ("byte-for-byte (modulo trailing newline)", path, key))

    def test_R11_key_reuse_with_different_body_is_still_refused(self):
        r = call("POST", "/releases", {"package": "libz", "version": "9.9.9", "day": 8}, token=FEED, key="r0")
        self.assertEqual((r.status, r.code), (409, "idempotency_key_reuse"))
        r = call("POST", "/plans", {"day": 9, "slots": 1}, token=OPS, key="p7")
        self.assertEqual((r.status, r.code), (409, "idempotency_key_reuse"))

    def test_R11_quarter_continues(self):
        s = summary().body
        self.assertEqual(s["day"], self.state1["summary"]["day"])
        r = release("zzz", "1.0.0", s["day"] - 1)
        self.assertEqual((r.status, r.code), (409, "stale_time"))
        r = post("/plans", {"day": 8, "slots": 2}, OPS)
        self.assertEqual((r.status, r.code), (409, "already_planned"))
        r = plan(s["day"] + 1, 5)
        self.assertEqual(r.status, 201, r)
        for u in r.body["plan"]["upgrades"]:
            self.assertEqual(u["ecosystem"], "plain")
        # fix_by of imported exposures is unchanged and new things work, in new ecosystems too
        ex = {(e["deployment_id"], e["advisory_id"]): e for e in exposures().body["exposures"]}
        for e in self.state1["exposures"]["exposures"]:
            k = (e["deployment_id"], e["advisory_id"])
            if k in ex:
                self.assertEqual((ex[k]["opened_day"], ex[k]["fix_by"]), (e["opened_day"], e["fix_by"]))
        d = s["day"] + 2
        self.assertEqual(release("libz", "1.0", d, eco="heron").status, 201)
        self.assertEqual(release("libz", "3.0.0", d).status, 201)
        self.assertEqual(scan("d3", d, [("plain", "libz", "3.0.0"), ("heron", "libz", "1.0")]).status, 200)
        self.assertEqual(yank("libz", "3.0.0", d).status, 200)
        self.assertEqual(freeze("d1", d + 1, d + 2, d).status, 201)

    def test_R11_tokens_and_ids_survive(self):
        self.assertEqual(call("GET", "/deployments/d1", token="team1-new").status, 200)
        self.assertEqual(call("GET", "/deployments/d1", token=T1).status, 401)  # old token unknown
        r = post("/tokens", {"team_id": "t2", "token": T1, "day": 99}, OPS)
        self.assertEqual(r.code, "token_taken")  # a token held in the past stays taken

    def test_R11_invalid_documents_change_nothing(self):
        before = (call("GET", "/_test/export").raw, summary().raw)
        doc = json.loads(self.doc)
        bad = [b"", b"[]", b"{}", b"null", b"not json", b'{"format": 1}']
        d2 = copy.deepcopy(doc)
        d2["unexpected_key_from_nowhere"] = 1
        bad.append(json.dumps(d2).encode())
        for raw in bad:
            r = call("POST", "/_test/import", raw_body=raw)
            self.assertIn(r.status, (422,), (raw[:40], r))
        self.assertEqual((call("GET", "/_test/export").raw, summary().raw), before)


class TestStage2RoundTrip(unittest.TestCase):
    def test_R11_export_import_roundtrip_with_yanks_freezes_idempotency(self):
        reset()
        recs = []

        def rec(method, path, body, token, key):
            r = call(method, path, body, token=token, key=key)
            recs.append((method, path, body, token, key, r.status, r.raw))
            return r
        rec("POST", "/releases", {"package": "libz", "version": "1.0", "day": 0, "ecosystem": "heron"}, FEED, "e1")
        rec("POST", "/releases", {"package": "libz", "version": "2.0.0", "day": 0, "ecosystem": "heron"}, FEED, "e2")
        rec("POST", "/releases", {"package": "libz", "version": "1.0.0", "day": 0, "ecosystem": "crane"}, FEED, "e3")
        rec("POST", "/advisories", {"advisory_id": "A1", "ecosystem": "heron", "package": "libz",
                                    "ranges": [{"introduced": "0!1", "fixed": "2"}], "severity": 70, "likelihood": 5, "day": 1}, FEED, "e4")
        rec("POST", "/deployments/d1/scans", {"day": 2, "packages": [{"ecosystem": "heron", "package": "libz", "version": "1.0.0.0"},
                                                                    {"ecosystem": "crane", "package": "libz", "version": "1.02"}]}, SCAN, "e5")
        rec("POST", "/yanks", {"ecosystem": "heron", "package": "libz", "version": "2.0", "day": 3}, FEED, "e6")
        rec("POST", "/freezes", {"deployment_id": "d1", "from": 7, "until": 7, "day": 3}, OPS, "e7")
        rec("POST", "/yanks", {"package": "nothing", "version": "1.0.0", "day": 3}, FEED, "e8")
        p1 = rec("POST", "/plans", {"day": 4, "slots": 5}, OPS, "e9")
        self.assertEqual(p1.body["plan"]["upgrades"], [])  # only closer is yanked
        before = (summary().raw, exposures().raw, deployment("d1").raw, call("GET", "/advisories/A1", token=OPS).raw)
        doc = call("GET", "/_test/export").raw
        reset()
        self.assertEqual(call("POST", "/_test/import", raw_body=doc).status, 204)
        after = (summary().raw, exposures().raw, deployment("d1").raw, call("GET", "/advisories/A1", token=OPS).raw)
        self.assertEqual(before, after)
        for method, path, body, token, key, status, raw in recs:
            r = call(method, path, body, token=token, key=key)
            self.assertEqual((r.status, r.raw), (status, raw), (path, key))
        # yank / freeze state restored: still yanked, still frozen
        self.assertEqual(yank("libz", "2.0", 5, eco="heron").code, "already_yanked")
        pl = plan(7, 5)
        self.assertEqual([u for u in pl.body["plan"]["upgrades"] if u["deployment_id"] == "d1"], [])
        self.assertEqual(plan(4, 1).code, "already_planned")


if __name__ == "__main__":
    unittest.main()
