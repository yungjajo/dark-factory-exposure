"""R12, R15 (export/import part): POST /_test/import of documents exported by the REAL stage-3 / stage-2 / stage-1 services
(frozen trees in this repository, started natively with NEW temp data dirs), and a stage-4 export -> import round trip with
every S4 feature, byte-compared (stage-4.md "Upgrades"; stage-1 §13).  BASE_URL is the stage-4 service under test.
Env: S3_TREE/S2_TREE/S1_TREE (defaults: stage-3/, stage-2/, stage-1/ of this repository), S3_PORT=18313 S2_PORT=18312 S1_PORT=18311.
"""
import importlib.util
import json
import os
import unittest

from hist4 import *

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, "..", "..", ".."))
S3_TREE = os.environ.get("S3_TREE", os.path.join(ROOT, "stage-3"))
S2_TREE = os.environ.get("S2_TREE", os.path.join(ROOT, "stage-2"))
S1_TREE = os.environ.get("S1_TREE", os.path.join(ROOT, "stage-1"))
S3_PORT = int(os.environ.get("S3_PORT", "18313"))
S2_PORT = int(os.environ.get("S2_PORT", "18312"))
S1_PORT = int(os.environ.get("S1_PORT", "18311"))

_spec = importlib.util.spec_from_file_location("s3_import_helpers", os.path.join(ROOT, "qa", "stage-3", "reviewer", "test_import.py"))
s3i = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(s3i)          # only for build_history / Recorder / read_state (their tests are not collected here)
TOK = s3i.TOK

NEW_KEYS = ("accepted_until", "amended_day", "withdrawn_day")


def strip_new(x, extra=()):
    if isinstance(x, dict):
        return {k: strip_new(v, extra) for k, v in x.items() if k not in NEW_KEYS + tuple(extra)}
    if isinstance(x, list):
        return [strip_new(v, extra) for v in x]
    return x


def strip_all_old(x):
    return strip_new(x, ("ecosystem", "via"))


class OldImport:
    TREE, PORT, ECO = S3_TREE, S3_PORT, True
    STRIP = staticmethod(strip_new)

    @classmethod
    def setUpClass(cls):
        TOK["t1"] = T1
        cls.svc = NativeService(cls.TREE, cls.PORT).start()
        rec = s3i.Recorder(cls.svc.url)
        reset(base_reset(), base=cls.svc.url)
        cls.rec = rec
        cls.H = s3i.build_history(rec, cls.ECO)
        cls.state_old = s3i.read_state(cls.svc.url)
        g = lambda p: call("GET", p, token=OPS, base=cls.svc.url).raw
        cls.views_old = {}
        if cls.TREE == S3_TREE:
            cls.views_old = {D: (g(f"/summary?as_of={D}"), g(f"/exposures?as_of={D}&limit=500")) for D in range(cls.H + 1)}
        cls.doc = call("GET", "/_test/export", base=cls.svc.url).raw
        cls.tok = dict(TOK)
        cls.svc.kill()

    def setUp(self):
        TOK.update(self.tok)
        reset(base_reset(feed_token="other-feed", teams=[{"team_id": "zz", "token": "zz-tok"}],
                         deployments=[{"deployment_id": "zz1", "team_id": "zz", "criticality": 1, "windows": [0]}]))
        r = call("POST", "/_test/import", raw_body=self.doc)
        self.assertEqual(r.status, 204, r)

    # ---- R12
    def test_R12_state_equals_the_exporting_service_except_the_new_fields(self):
        now = s3i.read_state()
        self.assertEqual(self.STRIP(now), self.STRIP(self.state_old))

    def test_R12_new_fields_are_null_after_import(self):
        a = get_adv("A1").body["advisory"]
        self.assertEqual((a["amended_day"], a["withdrawn_day"]), (None, None))
        es = exposures().body["exposures"]
        self.assertTrue(es)
        for e in es:
            self.assertIn("accepted_until", e)
            self.assertIsNone(e["accepted_until"])

    def test_R12_completed_responses_repeat_exactly_without_new_fields(self):
        for role, method, path, body, key, status, raw in self.rec.log:
            r = call(method, path, body, token=TOK[role], key=key)
            self.assertEqual((r.status, r.raw.strip()), (status, raw.strip()), (path, key))
            for k in NEW_KEYS:
                self.assertNotIn(k, r.raw, ("a repeat must not gain stage-4 fields", path, key))

    def test_R12_key_reuse_refused_as_before(self):
        r = call("POST", "/releases", {"package": "libz", "version": "9.9.9", "day": self.H}, token=FEED, key="r1")
        self.assertEqual((r.status, r.code), (409, "idempotency_key_reuse"))

    def test_R12_a_scan_before_the_highest_day_of_the_document_is_stale(self):
        H = self.H
        for day in (H - 1, H - 2, H - 5, 0):
            r = scan("d1", day, [("libz", "1.1.0")])
            self.assertEqual((r.status, r.code), (409, "stale_time"), (day, r))
        self.assertEqual(summary().body["day"], H)
        r = scan("d1", H, [("libz", "1.1.0")])
        self.assertEqual(r.status, 200, r)

    def test_R12_known_must_be_at_least_the_highest_day_of_the_document(self):
        H = self.H
        for known in range(0, H):
            asof = known
            r = call("GET", f"/summary?as_of={asof}&known={known}", token=OPS)
            self.assertEqual((r.status, r.code), (422, "validation_failed"), (known, r))
            r = call("GET", f"/exposures?as_of={asof}&known={known}", token=OPS)
            self.assertEqual(r.status, 422, known)
        r = call("GET", f"/summary?as_of={H}&known={H}", token=OPS)
        self.assertEqual(r.status, 200, r)
        self.assertEqual(r.raw, call("GET", f"/summary?as_of={H}", token=OPS).raw)
        # known beyond the document's days works once the quarter continues
        self.assertEqual(plan(H + 1, 0).status, 201)
        self.assertEqual(call("GET", f"/summary?as_of={H}&known={H + 1}", token=OPS).status, 200)
        self.assertEqual(call("GET", f"/summary?as_of={H}&known={H - 1}", token=OPS).status, 422)

    def test_R12_quarter_continues_with_stage4_features(self):
        H = self.H
        r = release("zzz", "1.0.0", H - 1)
        self.assertEqual(r.code, "stale_time")
        # amendment / since / acceptance / withdrawal on imported advisories
        r = amend("A1", H + 1, severity=40)
        self.assertEqual(r.status, 200, r)
        self.assertEqual((r.body["advisory"]["amended_day"], r.body["advisory"]["withdrawn_day"]), (H + 1, None))
        es = {(e["deployment_id"], e["advisory_id"]): e for e in exposures().body["exposures"]}
        self.assertTrue(es)
        k = sorted(k for k, e in es.items() if e["advisory_id"] == "A1")[0]
        e = es[k]
        self.assertEqual(e["fix_by"], e["opened_day"] + 90, "severity 40 from the amendment on")
        acc = accept(k[0], "A1", H + 30, H + 1, token=OPS)
        self.assertEqual(acc.status, 201, acc)
        e2 = {(x["deployment_id"], x["advisory_id"]): x for x in exposures().body["exposures"]}[k]
        self.assertEqual(e2["accepted_until"], H + 30)
        # as_of before the amendment shows the old severity (95: +7); the acceptance is not yet in force
        old = {(x["deployment_id"], x["advisory_id"]): x for x in view_exposures(H)}[k]
        self.assertEqual(old["fix_by"], old["opened_day"] + 7)
        self.assertIsNone(old["accepted_until"])
        # withdrawal
        self.assertEqual(withdraw("A1", H + 2).status, 200)
        self.assertFalse([x for x in view_exposures() if x["advisory_id"] == "A1"])
        self.assertEqual(amend("A1", H + 2, severity=1).code, "withdrawn")
        # late scan inside the 14 days but not before H
        self.assertEqual(release("tick", "1.0.0", H + 20).status, 201)
        self.assertEqual(scan("d2", H + 10, [("libz", "1.0.0")]).status, 200)
        self.assertEqual(scan("d2", H + 8, [("libz", "1.0.0")]).status, 200)            # late, inside 14 days
        self.assertEqual(scan("d2", H + 5, [("libz", "1.0.0")]).code, "stale_time")      # H+20-14 = H+6

    def test_R12_invalid_documents_change_nothing(self):
        before = (call("GET", "/_test/export").raw, summary().raw)
        bad = [b"", b"[]", b"{}", b"null", b"not json"]
        d2 = json.loads(self.doc)
        d2["unexpected_key_from_nowhere"] = 1
        bad.append(json.dumps(d2).encode())
        for raw in bad:
            r = call("POST", "/_test/import", raw_body=raw)
            self.assertEqual(r.status, 422, (raw[:40], r))
        self.assertEqual((call("GET", "/_test/export").raw, summary().raw), before)


class TestStage3Import(OldImport, unittest.TestCase):
    def test_R12_history_of_the_stage3_document_is_kept(self):
        # the exporting service could answer every as_of in 0..H; so can this one (modulo the new fields, `via` kept)
        for D, (s_raw, e_raw) in self.views_old.items():
            s = call("GET", f"/summary?as_of={D}", token=OPS)
            e = call("GET", f"/exposures?as_of={D}&limit=500", token=OPS)
            self.assertEqual(s.status, 200, (D, s))
            self.assertEqual(strip_new(json.loads(s_raw)), strip_new(s.body), ("summary as_of", D))
            self.assertEqual(strip_new(json.loads(e_raw)), strip_new(e.body), ("exposures as_of", D))

    def test_R12_known_equals_plain_reads_at_the_document_day(self):
        H = self.H
        for D in range(H + 1):
            self.assertEqual(call("GET", f"/exposures?as_of={D}&known={H}&limit=500", token=OPS).raw,
                             call("GET", f"/exposures?as_of={D}&limit=500", token=OPS).raw, D)


class TestStage2Import(OldImport, unittest.TestCase):
    TREE, PORT = S2_TREE, S2_PORT
    STRIP = staticmethod(strip_new)

    def test_R12_state_equals_the_exporting_service_except_the_new_fields(self):
        now = s3i.read_state()
        self.assertEqual(strip_all_old(now), strip_all_old(self.state_old))


class TestStage1Import(OldImport, unittest.TestCase):
    """Stage-1 documents still import (stage-2.md "Upgrades"); the new floors for them are decision D10 (spec silent)."""
    TREE, PORT, ECO = S1_TREE, S1_PORT, False

    def test_R12_state_equals_the_exporting_service_except_the_new_fields(self):
        now = s3i.read_state()
        self.assertEqual(strip_all_old(now), strip_all_old(self.state_old))

    def test_R12_completed_responses_repeat_exactly_without_new_fields(self):
        for role, method, path, body, key, status, raw in self.rec.log:
            r = call(method, path, body, token=TOK[role], key=key)
            self.assertEqual((r.status, r.raw.strip()), (status, raw.strip()), (path, key))


class TestStage4RoundTrip(unittest.TestCase):
    """R12 (v4 document), R15: a stage-4 export carries everything, `known` views included, byte for byte."""

    def test_R15_export_import_roundtrip_is_byte_identical_and_the_quarter_continues(self):
        for seed in (3, 4, 5):
            with self.subTest(seed=seed):
                h = History(seed, late_prob=0.5).run(70)
                # requests with fixed keys, to replay after the import
                keyed = []
                hh = h.m.highest
                r = amend("A1", hh, severity=91, key="ek-amend") if "A1" in h.m.live().advs and not h.m.live().advs["A1"]["withdrawn"] else None
                if r is not None and r.status == 200:
                    h.m.amend("A1", hh, sev=91)
                    keyed.append(("POST", "/advisories/A1/amendments", {"day": hh, "severity": 91}, FEED, "ek-amend", r))
                pairs = h.pairs(60)
                snap = h.raw_snapshot(pairs)
                live = (call("GET", "/exposures?limit=500", token=OPS).raw, summary().raw,
                        *(deployment(d["deployment_id"]).raw for d in h.deps),
                        *(get_adv(a).raw for a in sorted(h.m.live().advs)))
                doc = call("GET", "/_test/export")
                self.assertEqual(doc.status, 200)
                reset(base_reset(feed_token="x-feed", deployments=[{"deployment_id": "zz", "team_id": "t1", "criticality": 1, "windows": [0]}]))
                r = call("POST", "/_test/import", raw_body=doc.raw)
                self.assertEqual(r.status, 204, r)
                self.assertEqual(h.raw_snapshot(pairs), snap, "known/as_of views survive export/import byte for byte")
                live2 = (call("GET", "/exposures?limit=500", token=OPS).raw, summary().raw,
                         *(deployment(d["deployment_id"]).raw for d in h.deps),
                         *(get_adv(a).raw for a in sorted(h.m.live().advs)))
                self.assertEqual(live2, live)
                for method, path, body, tok, key, r0 in keyed:
                    r1 = call(method, path, body, token=tok, key=key)
                    self.assertEqual((r1.status, r1.raw), (r0.status, r0.raw), "replay after import")
                # the quarter continues exactly as the model says
                h.run(40)
                h.compare_all(60)
                # export again (post-import state) and import it again
                doc2 = call("GET", "/_test/export")
                pairs2 = h.pairs(40)
                snap2 = h.raw_snapshot(pairs2)
                reset(base_reset(feed_token="y-feed", deployments=[{"deployment_id": "zz", "team_id": "t1", "criticality": 1, "windows": [0]}]))
                self.assertEqual(call("POST", "/_test/import", raw_body=doc2.raw).status, 204)
                self.assertEqual(h.raw_snapshot(pairs2), snap2)

    def test_R12_tampered_stage4_documents_change_nothing(self):
        h = History(11).run(40)
        doc = call("GET", "/_test/export").raw
        before = (call("GET", "/_test/export").raw, summary().raw, view_exposures())
        d = json.loads(doc)
        bad = [b"", b"{}", b"[]", b"null", doc[:len(doc) // 2].encode()]
        d2 = dict(d)
        d2["zz_unexpected"] = 1
        bad.append(json.dumps(d2).encode())
        for raw in bad:
            r = call("POST", "/_test/import", raw_body=raw)
            self.assertEqual(r.status, 422, (raw[:40], r))
        self.assertEqual((call("GET", "/_test/export").raw, summary().raw, view_exposures()), before)


if __name__ == "__main__":
    unittest.main()
