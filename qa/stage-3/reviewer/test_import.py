"""R8 (+R2 round trip): POST /_test/import of a document exported by the real stage-2 service (stage-3.md "Upgrades"),
of a stage-1 document (S2 "Upgrades", still working), and stage-3 export -> import.

The stage-2 / stage-1 services are started natively from the frozen trees in this repository (stage-2/ at 66817c7,
stage-1/ at 2eda75d), each with a NEW temp data directory.  Override with S2_TREE / S1_TREE.  BASE_URL is stage 3.
Ports: S2_PORT (default 18312), S1_PORT (default 18311).
"""
import json
import os
import unittest

from lib import *

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, "..", "..", ".."))
S2_TREE = os.environ.get("S2_TREE", os.path.join(ROOT, "stage-2"))
S1_TREE = os.environ.get("S1_TREE", os.path.join(ROOT, "stage-1"))
S2_PORT = int(os.environ.get("S2_PORT", "18312"))
S1_PORT = int(os.environ.get("S1_PORT", "18311"))

TOK = {"feed": FEED, "scan": SCAN, "ops": OPS, "t1": T1}


class Recorder:
    def __init__(self, base):
        self.base, self.log = base, []

    def __call__(self, role, method, path, body=None, key=None):
        r = call(method, path, body, token=TOK[role], key=key, base=self.base)
        self.log.append((role, method, path, body, key, r.status, r.raw))
        return r


def build_history(rec, with_eco=True):
    """A quarter on the given (stage-1 or stage-2) service; returns the highest day."""
    rec("feed", "POST", "/releases", {"package": "libz", "version": "1.0.0", "day": 0}, "r1")
    rec("feed", "POST", "/releases", {"package": "libz", "version": "1.1.0", "day": 0}, "r2")
    rec("feed", "POST", "/releases", {"package": "libz", "version": "2.0.0", "day": 1}, "r3")
    rec("feed", "POST", "/releases", {"package": "app", "version": "1.0.0", "day": 1}, "r4")
    rec("feed", "POST", "/releases", {"package": "libz", "version": "1.0.0", "day": 1}, "r5-dup")      # 409 recorded
    if with_eco:
        rec("feed", "POST", "/releases", {"ecosystem": "wren", "package": "libz", "version": "1.0.0-rc.1", "day": 1}, "r6")
        rec("feed", "POST", "/releases", {"ecosystem": "wren", "package": "libz", "version": "1.0.0", "day": 1}, "r7")
        rec("feed", "POST", "/releases", {"ecosystem": "heron", "package": "h", "version": "1.0", "day": 1}, "r8")
        rec("feed", "POST", "/releases", {"ecosystem": "heron", "package": "h", "version": "2.0", "day": 1}, "r9")
    rec("feed", "POST", "/advisories", {"advisory_id": "A1", "package": "libz",
                                        "ranges": [{"introduced": "1.0.0", "fixed": "1.1.0"}],
                                        "severity": 95, "likelihood": 100, "day": 2}, "a1")
    if with_eco:
        rec("feed", "POST", "/advisories", {"advisory_id": "A2", "ecosystem": "wren", "package": "libz",
                                            "ranges": [{"introduced": None, "fixed": "1.0.0"}],
                                            "severity": 50, "likelihood": 10, "day": 2}, "a2")
        rec("feed", "POST", "/advisories", {"advisory_id": "A3", "ecosystem": "heron", "package": "h",
                                            "ranges": [{"introduced": None, "fixed": "2.0"}],
                                            "severity": 75, "likelihood": 10, "day": 2}, "a3")
    ents = [{"package": "libz", "version": "1.0.0"}, {"package": "app", "version": "1.0.0"}]
    if with_eco:
        ents += [{"ecosystem": "wren", "package": "libz", "version": "1.0.0-rc.1"}, {"ecosystem": "heron", "package": "h", "version": "1.0.0"}]
    rec("scan", "POST", "/deployments/d1/scans", {"day": 3, "packages": ents}, "s1")
    rec("scan", "POST", "/deployments/d2/scans", {"day": 3, "packages": [{"package": "libz", "version": "1.1.0"}]}, "s2")
    rec("scan", "POST", "/deployments/d3/scans", {"day": 3, "packages": [{"package": "libz", "version": "1.0.0"}]}, "s3")
    rec("feed", "POST", "/advisories/A1/exploited", {"day": 4}, "x1")
    rec("ops", "POST", "/deployments/d1/changes", {"day": 5, "criticality": 5, "windows": [1, 4]}, "c1")
    rec("ops", "POST", "/tokens", {"team_id": "t1", "token": "team1-new", "day": 5}, "tk1")
    TOK["t1"] = "team1-new"
    if with_eco:
        rec("feed", "POST", "/yanks", {"package": "libz", "version": "2.0.0", "day": 6}, "y1")
        rec("ops", "POST", "/freezes", {"deployment_id": "d3", "from": 8, "until": 9, "day": 6}, "f1")
    rec("ops", "POST", "/plans", {"day": 7, "slots": 2}, "p7")
    rec("scan", "POST", "/deployments/d1/scans", {"day": 8, "packages": [{"package": "libz", "version": "1.1.0"}]}, "s4")
    rec("ops", "POST", "/plans", {"day": 9, "slots": 5}, "p9")
    return 9


def read_state(base=None):
    g = lambda p, t=OPS: call("GET", p, token=t, base=base)
    out = {"summary": g("/summary").body, "exposures": g("/exposures?limit=500").body}
    for d in ("d1", "d2", "d3"):
        out["dep" + d] = g(f"/deployments/{d}").body
    for a in ("A1",):
        out["adv" + a] = g(f"/advisories/{a}").body
    return out


def strip_via(x):
    if isinstance(x, dict):
        return {k: strip_via(v) for k, v in x.items() if k != "via"}
    if isinstance(x, list):
        return [strip_via(v) for v in x]
    return x


class ImportBase(unittest.TestCase):
    TREE = S2_TREE
    PORT = S2_PORT
    ECO = True

    @classmethod
    def setUpClass(cls):
        TOK["t1"] = T1
        cls.svc = NativeService(cls.TREE, cls.PORT).start()
        rec = Recorder(cls.svc.url)
        reset(base_reset(), base=cls.svc.url)
        cls.rec = rec
        cls.H = build_history(rec, cls.ECO)
        cls.state_old = read_state(cls.svc.url)
        cls.doc = call("GET", "/_test/export", base=cls.svc.url).raw
        cls.tok = dict(TOK)
        assert len(cls.doc) > 100
        cls.svc.kill()

    def setUp(self):
        TOK.update(self.tok)
        reset(base_reset(feed_token="other-feed", teams=[{"team_id": "zz", "token": "zz-tok"}],
                         deployments=[{"deployment_id": "zz1", "team_id": "zz", "criticality": 1, "windows": [0]}]))
        r = call("POST", "/_test/import", raw_body=self.doc)
        self.assertEqual(r.status, 204, r)


class TestStage2Import(ImportBase):
    def test_R8_state_equal_but_via(self):
        now = read_state()
        self.assertEqual(strip_via(now), self.state_old)

    def test_R8_via_of_imported_exposures_is_the_package_itself(self):
        es = exposures().body["exposures"]
        self.assertTrue(es)
        for e in es:
            self.assertEqual(e["via"], [e["package"]], e)

    def test_R8_releases_require_nothing_and_ecosystems_kept(self):
        # a stage-3 release of an imported package/version is already_released whatever it requires
        r = release("libz", "1.0.0", self.H, requires=[req("app")])
        self.assertEqual((r.status, r.code), (409, "already_released"), r)
        r = release("libz", "1.0.0", self.H, eco="wren", requires=[req("zz")])
        self.assertEqual((r.status, r.code), (409, "already_released"), r)
        r = release("libz", "1.0.0-rc.1+b", self.H, eco="wren")      # same class as the imported wren release
        self.assertEqual((r.status, r.code), (409, "already_released"), r)
        # plain and wren libz are different packages: a plain 1.0.0-rc.1 is not a plain version
        self.assertEqual(release("libz", "1.0.0-rc.1", self.H).status, 422)
        # scans of imported releases are fine; their requirement lists are empty (no edges): via == [package]
        r = scan("d2", self.H, [("libz", "1.0.0"), ("app", "1.0.0")])
        self.assertEqual(r.status, 200, r)
        for e in exposures(OPS, "?deployment_id=d2").body["exposures"]:
            self.assertEqual(e["via"], [e["package"]])

    def test_R8_completed_responses_repeat_exactly(self):
        for role, method, path, body, key, status, raw in self.rec.log:
            r = call(method, path, body, token=TOK[role], key=key)
            self.assertEqual((r.status, r.raw.strip()), (status, raw.strip()), (path, key))
            self.assertNotIn("requires", r.raw, ("a repeat must not gain stage-3 fields", path, key))
            self.assertNotIn('"via"', r.raw)

    def test_R8_key_reuse_still_refused(self):
        r = call("POST", "/releases", {"package": "libz", "version": "9.9.9", "day": self.H}, token=FEED, key="r1")
        self.assertEqual((r.status, r.code), (409, "idempotency_key_reuse"))
        r = call("POST", "/plans", {"day": self.H + 1, "slots": 1}, token=OPS, key="p7")
        self.assertEqual((r.status, r.code), (409, "idempotency_key_reuse"))

    def test_R8_quarter_continues(self):
        r = release("zzz", "1.0.0", self.H - 1)
        self.assertEqual((r.status, r.code), (409, "stale_time"))
        r = post("/plans", {"day": self.H, "slots": 2}, OPS)
        self.assertEqual((r.status, r.code), (409, "already_planned"))
        r = plan(self.H + 1, 5)
        self.assertEqual(r.status, 201, r)
        r = release("req", "1.0.0", self.H + 2, requires=[req("libz", "1.0.0", "2.0.0")])
        self.assertEqual(r.status, 201, r)
        self.assertEqual(r.body["release"]["requires"], [req("libz", "1.0.0", "2.0.0")])
        sc = scan("d1", self.H + 2, [("libz", "1.0.0"), ("req", "1.0.0")])
        self.assertEqual(sc.status, 200, sc)
        vias = {(e["advisory_id"]): e["via"] for e in exposures(OPS, "?deployment_id=d1").body["exposures"]}
        self.assertEqual(vias["A1"], ["req"])
        # fix_by / opened_day of imported exposures unchanged
        old = {(e["deployment_id"], e["advisory_id"]): e for e in self.state_old["exposures"]["exposures"]}
        for e in exposures(OPS, "?deployment_id=d2").body["exposures"] + exposures(OPS, "?deployment_id=d3").body["exposures"]:
            k = (e["deployment_id"], e["advisory_id"])
            if k in old:
                self.assertEqual((e["opened_day"], e["fix_by"]), (old[k]["opened_day"], old[k]["fix_by"]))

    def test_R8_as_of_floor_is_the_highest_day_of_the_document(self):
        H = self.H
        live = summary()
        for d in range(0, H):
            r = summary(f"?as_of={d}")
            self.assertEqual((r.status, r.code), (422, "validation_failed"), (d, r))
            self.assertEqual(exposures(OPS, f"?as_of={d}").status, 422, d)
            self.assertEqual(deployment("d1", qs=f"?as_of={d}").status, 422, d)
        for path in ("/summary", "/exposures", "/deployments/d1"):
            r = call("GET", f"{path}?as_of={H}", token=OPS)
            self.assertEqual(r.status, 200, (path, r))
            self.assertEqual(r.raw, call("GET", path, token=OPS).raw, (path, "as_of=H equals the imported state"))
            self.assertEqual(call("GET", f"{path}?as_of={H + 1}", token=OPS).status, 422, path)
        self.assertEqual(live.body["day"], H)
        # the floor stays after the quarter continues; days from the floor on work
        self.assertEqual(plan(H + 2, 0).status, 201)
        self.assertEqual(summary(f"?as_of={H - 1}").status, 422)
        self.assertEqual(summary(f"?as_of={H}").body["day"], H)
        self.assertEqual(summary(f"?as_of={H + 1}").body["day"], H + 1)
        self.assertEqual(summary(f"?as_of={H + 2}").status, 200)
        self.assertEqual(summary(f"?as_of={H + 3}").status, 422)

    def test_R8_as_of_after_import_shows_later_changes_correctly(self):
        H = self.H
        self.assertEqual(release("newpkg", "1.0.0", H + 1).status, 201)
        self.assertEqual(advisory("A9", "libz", [{"introduced": "1.0.0", "fixed": "1.1.0"}], 60, H + 1).status, 201)
        before = exposures(OPS, f"?as_of={H}").raw
        self.assertEqual(scan("d2", H + 2, [("libz", "1.0.0")]).status, 200)
        self.assertEqual(plan(H + 3, 0).status, 201)
        self.assertEqual(exposures(OPS, f"?as_of={H}").raw, before)
        ids_after = [(e["deployment_id"], e["advisory_id"]) for e in exposures(OPS, f"?as_of={H + 2}").body["exposures"]]
        self.assertIn(("d2", "A9"), ids_after)
        ids_before = [(e["deployment_id"], e["advisory_id"]) for e in exposures(OPS, f"?as_of={H + 1}").body["exposures"]]
        self.assertNotIn(("d2", "A9"), ids_before)

    def test_R8_stage3_export_after_floor_import_keeps_floor(self):   # decision D12 (spec silent): reversible
        doc3 = call("GET", "/_test/export")
        self.assertEqual(doc3.status, 200)
        reset(base_reset(feed_token="x-feed"))
        self.assertEqual(call("POST", "/_test/import", raw_body=doc3.raw).status, 204)
        self.assertEqual(summary(f"?as_of={self.H - 1}").status, 422)
        self.assertEqual(summary(f"?as_of={self.H}").status, 200)

    def test_R8_invalid_documents_change_nothing(self):
        before = (call("GET", "/_test/export").raw, summary().raw)
        doc = json.loads(self.doc)
        bad = [b"", b"[]", b"{}", b"null", b"not json"]
        d2 = json.loads(self.doc)
        d2["unexpected_key_from_nowhere"] = 1
        bad.append(json.dumps(d2).encode())
        for raw in bad:
            r = call("POST", "/_test/import", raw_body=raw)
            self.assertEqual(r.status, 422, (raw[:40], r))
        self.assertEqual((call("GET", "/_test/export").raw, summary().raw), before)


class TestStage1Import(ImportBase):
    """Stage-1 documents still import (stage-2.md "Upgrades"); as_of floor for them is decision D12 (spec silent)."""
    TREE = S1_TREE
    PORT = S1_PORT
    ECO = False

    def test_stage1_state_and_replay(self):
        now = read_state()

        def strip_eco(x):
            if isinstance(x, dict):
                return {k: strip_eco(v) for k, v in x.items() if k not in ("ecosystem", "via")}
            if isinstance(x, list):
                return [strip_eco(v) for v in x]
            return x
        self.assertEqual(strip_eco(now), self.state_old)
        for role, method, path, body, key, status, raw in self.rec.log:
            r = call(method, path, body, token=TOK[role], key=key)
            self.assertEqual((r.status, r.raw.strip()), (status, raw.strip()), (path, key))

    def test_stage1_quarter_continues_and_requires_work(self):
        r = release("zzz", "1.0.0", self.H - 1)
        self.assertEqual(r.code, "stale_time")
        r = release("req", "1.0.0", self.H + 1, requires=[req("libz")])
        self.assertEqual(r.status, 201, r)
        self.assertEqual(plan(self.H + 1, 0).status, 201)

    def test_stage1_as_of_floor_assumption(self):
        r = summary(f"?as_of={self.H}")
        self.assertEqual(r.status, 200, r)
        r = summary(f"?as_of={self.H - 1}")
        print(f"\n[info] stage-1 document import: as_of={self.H - 1} -> {r.status} (D12 assumes 422; the spec is silent)")


class TestStage3RoundTrip(unittest.TestCase):
    def test_R2_R6_export_import_roundtrip_with_requires_and_history(self):
        TOK["t1"] = T1
        reset(base_reset())
        rq = [req("libz", "1.0.0", "2.0.0"), req("ghost")]
        for v in ("1.0.0", "1.1.0", "2.0.0"):
            self.assertEqual(release("libz", v, 0).status, 201)
        self.assertEqual(release("app", "1.0.0", 1, requires=rq).status, 201)
        self.assertEqual(release("app", "2.0.0", 1, requires=[]).status, 201)
        self.assertEqual(advisory("A1", "libz", [{"introduced": None, "fixed": "1.1.0"}], 80, 2).status, 201)
        self.assertEqual(scan("d1", 3, [("libz", "1.0.0"), ("app", "1.0.0")]).status, 200)
        r_plan = plan(4, 3)
        self.assertEqual(scan("d1", 5, [("libz", "1.0.0"), ("app", "2.0.0")]).status, 200)
        self.assertEqual(exploited("A1", 6).status, 200)
        self.assertEqual(change("d1", 7, criticality=4).status, 200)
        self.assertEqual(scan("d1", 8, [("libz", "1.1.0"), ("app", "2.0.0")]).status, 200)
        self.assertEqual(plan(9, 0).status, 201)
        views = {}
        for D in range(0, 10):
            views[D] = (summary(f"?as_of={D}").raw, exposures(OPS, f"?as_of={D}").raw, deployment("d1", qs=f"?as_of={D}").raw)
        live = (summary().raw, exposures().raw, deployment("d1").raw)
        doc = call("GET", "/_test/export").raw
        reset(base_reset(feed_token="x"))
        self.assertEqual(call("POST", "/_test/import", raw_body=doc).status, 204)
        self.assertEqual((summary().raw, exposures().raw, deployment("d1").raw), live)
        for D in range(0, 10):
            got = (summary(f"?as_of={D}").raw, exposures(OPS, f"?as_of={D}").raw, deployment("d1", qs=f"?as_of={D}").raw)
            self.assertEqual(got, views[D], ("history survives export/import", D))
        self.assertEqual(summary("?as_of=10").status, 422)
        # requires survive: the release is already released; replays exact
        r = release("app", "1.0.0", 9, requires=[req("other")])
        self.assertEqual((r.status, r.code), (409, "already_released"), r)
        self.assertEqual(plan(9, 3).code, "already_planned")
        self.assertEqual(plan(4, 3).code, "stale_time")
        # a different export of the same state is a valid document again
        doc2 = call("GET", "/_test/export").raw
        reset(base_reset(feed_token="y"))
        self.assertEqual(call("POST", "/_test/import", raw_body=doc2).status, 204)
        self.assertEqual(exposures().raw, live[1])


if __name__ == "__main__":
    unittest.main()
