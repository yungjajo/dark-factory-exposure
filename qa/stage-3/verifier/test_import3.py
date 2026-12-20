"""R8 (stage-3 "Upgrades"): import of a document exported by the REAL stage-2 service (and stage-1 service).
Needs python only: the frozen stage-1/stage-2 services are started as subprocesses from S1_DIR/S2_DIR.
Env: EXPOSURE_BASE (candidate). Test ids IM*."""
import json
import unittest
from common import *
import servers
from test_asof import History, paths, with_as_of, capture


def strip_via(x):
    if isinstance(x, dict):
        return {k: strip_via(v) for k, v in x.items() if k != "via"}
    if isinstance(x, list):
        return [strip_via(v) for v in x]
    return x


def cand(method, path, token=None, body=None, key=None):
    return rawcall(BASE, method, path, token, body, key)


class FromStage2(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.svc = servers.Svc(servers.S2_DIR)
        cls.svc.start()
        B = cls.svc.base
        cls.log = []

        def do(method, path, token, body, key):
            st, raw = rawcall(B, method, path, token, body, key)
            cls.log.append((method, path, token, body, key, st, raw))
            return st, raw
        cfg = {"teams": [{"team_id": "t1", "token": "t1-a"}, {"team_id": "t2", "token": "t2-a"}],
               "deployments": [{"deployment_id": "d1", "team_id": "t1", "criticality": 3, "windows": [0, 1, 2, 3, 4, 5, 6]},
                               {"deployment_id": "d2", "team_id": "t1", "criticality": 2, "windows": [1, 4]},
                               {"deployment_id": "d3", "team_id": "t2", "criticality": 5, "windows": [0, 1, 2, 3, 4, 5, 6]}],
               "feed_token": "feed-a", "scanner_token": "scan-a", "ops_token": "ops-a"}
        assert rawcall(B, "POST", "/_test/reset", None, cfg)[0] == 204
        R = lambda p, v, d, e=None: do("POST", "/releases", "feed-a", dict({"package": p, "version": v, "day": d}, **({"ecosystem": e} if e else {})), "r-%s-%s-%s" % (p, v, e))
        for v in ["1.0.0", "1.1.0", "1.2.0", "2.0.0"]:
            R("libz", v, 0)
        for v in ["1.0.0-rc.1", "1.0.0", "1.1.0"]:
            R("libz", v, 0, "wren")
        for v in ["1.0", "1.1", "2.0"]:
            R("libz", v, 1, "heron")
        for v in ["1.0", "1.1~rc1", "1.1"]:
            R("libz", v, 1, "crane")
        R("libz", "1.0.0", 0)           # 409
        R("app", "1.0.0", 0); R("app", "1.1.0", 1)
        do("POST", "/advisories", "feed-a", {"advisory_id": "A1", "package": "libz", "ranges": [{"introduced": None, "fixed": "1.2.0"}], "severity": 95, "likelihood": 200, "day": 1}, "a1")
        do("POST", "/advisories", "feed-a", {"advisory_id": "A2", "ecosystem": "wren", "package": "libz", "ranges": [{"introduced": "1.0.0-rc.1", "fixed": "1.1.0"}], "severity": 50, "likelihood": 10, "day": 1}, "a2")
        do("POST", "/advisories", "feed-a", {"advisory_id": "A3", "ecosystem": "heron", "package": "libz", "ranges": [{"introduced": None, "fixed": "2.0"}], "severity": 75, "likelihood": 10, "day": 2}, "a3")
        do("POST", "/deployments/d1/scans", "scan-a", {"day": 2, "packages": [{"package": "libz", "version": "1.0.0"}, {"package": "app", "version": "1.0.0"}, {"ecosystem": "wren", "package": "libz", "version": "1.0.0+b"}, {"ecosystem": "heron", "package": "libz", "version": "1.0.0"}]}, "s1")
        do("POST", "/deployments/d2/scans", "scan-a", {"day": 2, "packages": [{"package": "libz", "version": "1.1.0"}, {"ecosystem": "crane", "package": "libz", "version": "1.1~rc1"}]}, "s2")
        do("POST", "/deployments/d3/scans", "scan-a", {"day": 3, "packages": [{"package": "libz", "version": "1.0.0"}, {"ecosystem": "heron", "package": "libz", "version": "1.1"}]}, "s3")
        do("POST", "/advisories/A1/exploited", "feed-a", {"day": 4}, "x1")
        do("POST", "/deployments/d2/changes", "ops-a", {"day": 4, "criticality": 5}, "c1")
        do("POST", "/yanks", "feed-a", {"ecosystem": "heron", "package": "libz", "version": "2.0", "day": 4}, "y1")
        do("POST", "/freezes", "ops-a", {"deployment_id": "d1", "from": 9, "until": 10, "day": 5}, "f1")
        do("POST", "/plans", "ops-a", {"day": 5, "slots": 2}, "p5")
        do("POST", "/deployments/d1/scans", "scan-a", {"day": 6, "packages": [{"package": "libz", "version": "1.2.0"}, {"package": "app", "version": "1.0.0"}]}, "s1b")
        do("POST", "/tokens", "ops-a", {"team_id": "t1", "token": "t1-b", "day": 6}, "tk1")
        do("POST", "/tokens", "ops-a", {"feed": True, "team_id": "t1", "token": "feed-b", "day": 6}, "tk-bad")
        do("POST", "/plans", "ops-a", {"day": 7, "slots": 1}, "p7")
        do("POST", "/plans", "ops-a", {"day": 7, "slots": 3}, "p7again")        # already_planned refusal
        do("POST", "/releases", "feed-a", {"package": "libz", "version": "3.0.0", "day": 2}, "stale")   # stale_time refusal
        do("POST", "/yanks", "feed-a", {"package": "libz", "version": "9.9.9", "day": 8}, "y-unknown")  # 409 unknown_release
        st, cls.doc = rawcall(B, "GET", "/_test/export")
        assert st == 200
        cls.reads = ["/summary", "/exposures?limit=500", "/deployments/d1", "/deployments/d2", "/deployments/d3", "/advisories/A1", "/advisories/A3"]
        cls.s2_state = {p: rawcall(B, "GET", p, "ops-a")[1] for p in cls.reads}
        cls.H = json.loads(cls.s2_state["/summary"])["day"]
        cls.S2_stale_probe = rawcall(B, "POST", "/releases", "feed-a", {"package": "q", "version": "1.0.0", "day": 1}, "probe")
        cls.svc.stop()

    def setUp(self):
        # candidate: dirty state first so the import must replace it; every test starts from a fresh import
        std_reset()
        release("junk", "1.0.0"); advisory("JUNK", "junk", [rng(None, None)])
        self.imp = cand("POST", "/_test/import", None, self.doc)

    @classmethod
    def tearDownClass(cls):
        cls.svc.stop()

    def test_IM1_204_and_state_equal_modulo_via(self):
        self.assertEqual(self.imp[0], 204, self.imp)
        for p, raw in self.s2_state.items():
            st, raw2 = cand("GET", p, "ops-a")
            self.assertEqual(st, 200, p)
            self.assertEqual(strip_via(json.loads(raw2)), json.loads(raw), p)
        self.assertEqual(cand("GET", "/advisories/JUNK", "ops-a")[0], 404)

    def test_IM2_every_exposure_has_via_equal_to_its_own_package(self):
        e = json.loads(cand("GET", "/exposures?limit=500", "ops-a")[1])["exposures"]
        self.assertGreater(len(e), 2)
        for x in e:
            self.assertEqual(x["via"], [x["package"]], x)

    def test_IM3_completed_responses_repeat_byte_for_byte(self):
        n = 0
        for (m, path, tok, body, key, st, raw) in self.log:
            st2, raw2 = cand(m, path, tok, body, key)
            if st2 == 401:
                continue
            self.assertEqual((st2, raw2), (st, raw), (path, key))
            n += 1
        self.assertGreater(n, 25)
        # in particular the release responses of stage 2 carry no `requires`
        st, raw = cand("POST", "/releases", "feed-a", {"package": "app", "version": "1.1.0", "day": 1}, "r-app-1.1.0-None")
        self.assertEqual(st, 201, raw)
        self.assertNotIn(b"requires", raw)

    def test_IM4_quarter_continues(self):
        st, raw = cand("POST", "/releases", "feed-a", {"package": "libz", "version": "9.0.0", "day": self.H - 1}, "n1")
        self.assertEqual((st, json.loads(raw)["error"]["code"]), (409, "stale_time"))
        st, raw = cand("POST", "/plans", "ops-a", {"day": self.H, "slots": 5}, "n2")
        self.assertEqual((st, json.loads(raw)["error"]["code"]), (409, "already_planned"))
        st, raw = cand("POST", "/plans", "ops-a", {"day": self.H + 1, "slots": 5}, "n3")
        self.assertEqual(st, 201, raw)
        e = {(x["deployment_id"], x["advisory_id"]): x for x in json.loads(cand("GET", "/exposures?limit=500", "ops-a")[1])["exposures"]}
        for x in json.loads(self.s2_state["/exposures?limit=500"])["exposures"]:
            y = e[(x["deployment_id"], x["advisory_id"])]
            for k in ["opened_day", "fix_by", "exploited", "version", "package", "ecosystem"]:
                self.assertEqual(x[k], y[k], k)

    def test_IM5_as_of_floor_is_the_documents_highest_day(self):
        H = self.H
        self.assertGreater(H, 1)
        for d in range(0, H):
            for p in ["/exposures", "/summary", "/deployments/d1"]:
                st, raw = cand("GET", p + "?as_of=%d" % d, "ops-a")
                self.assertEqual((st, json.loads(raw)["error"]["code"]), (422, "validation_failed"), (p, d))
        # as_of = H shows the imported state (via aside)
        for p in ["/summary", "/exposures?limit=500", "/deployments/d1"]:
            st, raw = cand("GET", p + ("&" if "?" in p else "?") + "as_of=%d" % H, "ops-a")
            self.assertEqual(st, 200)
            self.assertEqual(strip_via(json.loads(raw)), json.loads(self.s2_state[p]), p)
        st, a = cand("GET", "/exposures?limit=500", "ops-a")
        st, b = cand("GET", "/exposures?limit=500&as_of=%d" % H, "ops-a")
        self.assertEqual(a, b)
        # above the highest day is 422 too
        self.assertEqual(cand("GET", "/summary?as_of=%d" % (H + 1), "ops-a")[0], 422)

    def test_IM6_after_import_new_work_has_history_from_the_floor_up(self):
        H = self.H
        top = json.loads(cand("GET", "/summary", "ops-a")[1])["day"] + 3
        body = {"package": "newpkg", "version": "1.0.0", "day": top, "requires": [req("libz", "1.0.0", "2.0.0")]}
        st, raw = cand("POST", "/releases", "feed-a", body, "im6-r")
        self.assertEqual(st, 201, raw)
        self.assertEqual(json.loads(raw)["release"]["requires"], body["requires"])
        st, raw = cand("POST", "/deployments/d3/scans", "scan-a", {"day": top, "packages": [{"package": "libz", "version": "1.0.0"}, {"package": "newpkg", "version": "1.0.0"}]}, "im6-s")
        self.assertEqual(st, 200, raw)
        live = json.loads(cand("GET", "/exposures?limit=500&deployment_id=d3", "ops-a")[1])["exposures"]
        self.assertEqual({x["package"]: x["via"] for x in live if x["ecosystem"] == "plain"}.get("libz"), ["newpkg"])
        before = json.loads(cand("GET", "/exposures?limit=500&deployment_id=d3&as_of=%d" % (top - 1), "ops-a")[1])["exposures"]
        self.assertTrue(before)
        for x in before:
            self.assertEqual(x["via"], [x["package"]], "before the scan with the new release d3 had no requirements")
        self.assertEqual(cand("GET", "/summary?as_of=%d" % (H - 1), "ops-a")[0], 422)

    def test_IM7_stage3_export_after_floor_import_keeps_the_floor(self):
        st, doc3 = cand("GET", "/_test/export")
        self.assertEqual(st, 200)
        before = {p: cand("GET", p, "ops-a")[1] for p in ["/summary", "/exposures?limit=500"]}
        std_reset()
        self.assertEqual(cand("POST", "/_test/import", None, doc3)[0], 204)
        self.assertEqual({p: cand("GET", p, "ops-a")[1] for p in before}, before)
        self.assertEqual(cand("GET", "/summary?as_of=%d" % (self.H - 1), "ops-a")[0], 422)
        self.assertEqual(cand("GET", "/summary?as_of=%d" % self.H, "ops-a")[0], 200)


class ImportRejects(unittest.TestCase):
    def test_IM8_invalid_documents_422_state_unchanged(self):
        svc = servers.Svc(servers.S2_DIR)
        svc.start()
        try:
            rawcall(svc.base, "POST", "/_test/reset", None, {"teams": [{"team_id": "t1", "token": "a"}], "deployments": [
                {"deployment_id": "d1", "team_id": "t1", "criticality": 3, "windows": [0]}], "feed_token": "f", "scanner_token": "s", "ops_token": "o"})
            rawcall(svc.base, "POST", "/releases", "f", {"package": "libz", "version": "1.0.0", "day": 1}, "k")
            good = rawcall(svc.base, "GET", "/_test/export")[1]
        finally:
            svc.stop()
        std_reset()
        release("keep", "1.0.0")
        before = [rawcall(BASE, "GET", p, OPS)[1] for p in ["/summary", "/exposures?limit=500"]]
        docs = [b"", b"null", b"[]", b"{}", b"not json", b'{"format":"x"}', good[: len(good) // 2], b'"x"', b"123"]
        d = json.loads(good)
        for k in list(d)[:6]:
            dd = dict(d); dd[k] = "garbage"; docs.append(json.dumps(dd).encode())
            dd = dict(d); del dd[k]; docs.append(json.dumps(dd).encode())
        for doc in docs:
            st, raw = rawcall(BASE, "POST", "/_test/import", None, doc)
            self.assertEqual(st, 422, (doc[:60], st, raw[:100]))
        self.assertEqual([rawcall(BASE, "GET", p, OPS)[1] for p in ["/summary", "/exposures?limit=500"]], before)
        self.assertEqual(release("keep", "1.0.0")[0], 409)
        self.assertEqual(rawcall(BASE, "POST", "/_test/import", None, good)[0], 204)


class FromStage1(unittest.TestCase):
    def test_IM9_stage1_document_still_imports(self):
        svc = servers.Svc(servers.S1_DIR)
        svc.start()
        try:
            B = svc.base
            cfg = {"teams": [{"team_id": "t1", "token": "t1-a"}], "deployments": [{"deployment_id": "d1", "team_id": "t1", "criticality": 3, "windows": [0, 1, 2, 3, 4, 5, 6]}],
                   "feed_token": "f", "scanner_token": "s", "ops_token": "o"}
            rawcall(B, "POST", "/_test/reset", None, cfg)
            for v in ["1.0.0", "1.1.0"]:
                rawcall(B, "POST", "/releases", "f", {"package": "libz", "version": v, "day": 0}, "r" + v)
            rawcall(B, "POST", "/advisories", "f", {"advisory_id": "A1", "package": "libz", "ranges": [{"introduced": None, "fixed": "1.1.0"}], "severity": 80, "likelihood": 5, "day": 1}, "a1")
            rawcall(B, "POST", "/deployments/d1/scans", "s", {"day": 2, "packages": [{"package": "libz", "version": "1.0.0"}]}, "s1")
            rawcall(B, "POST", "/plans", "o", {"day": 3, "slots": 1}, "p3")
            doc = rawcall(B, "GET", "/_test/export")[1]
            summ = json.loads(rawcall(B, "GET", "/summary", "o")[1])
            first = rawcall(B, "POST", "/plans", "o", {"day": 3, "slots": 1}, "p3")
        finally:
            svc.stop()
        std_reset()
        self.assertEqual(rawcall(BASE, "POST", "/_test/import", None, doc)[0], 204)
        got = json.loads(rawcall(BASE, "GET", "/summary", "o")[1])
        self.assertEqual(got, summ)
        st, raw = rawcall(BASE, "POST", "/plans", "o", {"day": 3, "slots": 1}, "p3")
        self.assertEqual((st, raw), first)           # replay byte for byte
        e = json.loads(rawcall(BASE, "GET", "/exposures", "o")[1])["exposures"]
        self.assertEqual([(x["package"], x["via"]) for x in e], [("libz", ["libz"])])
        self.assertEqual(rawcall(BASE, "GET", "/summary?as_of=%d" % (summ["day"]), "o")[0], 200)


class Stage3RoundTrip(unittest.TestCase):
    def test_IM10_stage3_export_import_preserves_every_as_of_answer(self):
        h = History(41, days=14)
        st, doc = rawcall(BASE, "GET", "/_test/export")
        self.assertEqual(st, 200)
        grid = {(d, lab): raw_get(with_as_of(p, d), tok) for d in h.order for lab, p, tok in paths(h.deps)}
        std_reset()
        self.assertEqual(rawcall(BASE, "POST", "/_test/import", None, doc, timeout=30)[0], 204)
        for (d, lab), want in grid.items():
            p, tok = [(p, t) for l, p, t in paths(h.deps) if l == lab][0]
            self.assertEqual(raw_get(with_as_of(p, d), tok), want, (d, lab))
            self.assertEqual(want, h.live[d][lab], (d, lab))


if __name__ == "__main__":
    unittest.main()
