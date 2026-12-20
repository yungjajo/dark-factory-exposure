"""R1/R2 (stage-3 "Requirements"): validation table, record shape, 409 by same-version class, retries.
Test ids RQ*. Env: EXPOSURE_BASE."""
import unittest
from common import *


def rel(pkg, ver, requires, eco=None, day=0, key="auto", token=FEED):
    b = {"package": pkg, "version": ver, "day": day}
    if eco:
        b["ecosystem"] = eco
    if requires != "OMIT":
        b["requires"] = requires
    return post("/releases", token, b, key=key)


class Requires(unittest.TestCase):
    def setUp(self):
        std_reset()

    # ---- RQ1: accepted shapes
    def test_RQ1_valid_shapes_201_and_record_shows_requires(self):
        s, j = rel("p0", "1.0.0", "OMIT")
        self.assertEqual((s, j["release"]), (201, {"ecosystem": "plain", "package": "p0", "version": "1.0.0", "day": 0, "requires": []}))
        s, j = rel("p1", "1.0.0", [])
        self.assertEqual((s, j["release"]["requires"]), (201, []))
        r = [req("libz", "1.2.0", "2.0.0")]
        s, j = rel("p2", "1.0.0", r)
        self.assertEqual((s, j["release"]["requires"]), (201, r))
        # both bounds null, one-sided, required package never released
        r = [req("ghost1", None, None), req("ghost2", "1.0.0", None), req("ghost3", None, "9.9.9")]
        s, j = rel("p3", "1.0.0", r)
        self.assertEqual((s, j["release"]["requires"]), (201, r))   # order kept as published
        # exactly 10 entries
        r = [req("q%d" % i, "1.0.0", "2.0.0") for i in range(10)]
        s, j = rel("p4", "1.0.0", r)
        self.assertEqual((s, j["release"]["requires"]), (201, r))

    def test_RQ2_ecosystem_bounds_validated_in_release_ecosystem_and_kept_as_written(self):
        r = [req("libz", "1.0.0-rc.1+b5", "2.0.0+x")]
        s, j = rel("a1", "1.0.0", r, eco="wren")
        self.assertEqual((s, j["release"]["requires"], j["release"]["ecosystem"]), (201, r, "wren"))
        r = [req("libz", "2.0rc1", "1!0.3")]
        s, j = rel("a2", "1.0", r, eco="heron")
        self.assertEqual((s, j["release"]["requires"]), (201, r))
        r = [req("libz", "2:0.9~rc1-1", "1.10+dfsg.1")]     # epoch 2 > epoch 0: introduced is NEWER than fixed
        s, j = rel("a3", "1.0", r, eco="crane")
        self.assertEqual((s, err_code(j)), (422, "validation_failed"))
        r = [req("libz", "1.10+dfsg.1", "2:0.9~rc1-1")]
        s, j = rel("a3", "1.0", r, eco="crane")
        self.assertEqual((s, j["release"]["requires"]), (201, r))
        # plain syntax is strict: wren/heron bounds are not plain versions
        for bad in ["1.0.0-rc.1", "1.0", "1!0.3", "1.0.0+x", "01.0.0", "1.0.0.0"]:
            s, j = rel("a4", "1.0.0", [req("libz", bad, None)], eco=None)
            self.assertEqual((s, err_code(j)), (422, "validation_failed"), bad)
        s, j = rel("a5", "1.0.0", [req("libz", None, "x" * 65)], eco="crane")
        self.assertEqual((s, err_code(j)), (422, "validation_failed"))
        s, j = rel("a5", "1.0.0", [req("libz", None, "1" + "." + "0" * 70)], eco="heron")
        self.assertEqual((s, err_code(j)), (422, "validation_failed"))

    # ---- RQ3: rejected shapes, nothing released
    def test_RQ3_422_table(self):
        ok = req("libz", "1.0.0", "2.0.0")
        cases = {
            "11 entries": [req("q%d" % i, "1.0.0", "2.0.0") for i in range(11)],
            "own package": [req("rp", "1.0.0", "2.0.0")],
            "same package twice": [req("libz", "1.0.0", "2.0.0"), req("libz", "1.5.0", "3.0.0")],
            "same package twice identical": [ok, ok],
            "requires null": None,
            "requires object": {"package": "libz", "range": {"introduced": None, "fixed": None}},
            "requires string": "libz",
            "requires number": 3,
            "entry not object": ["libz"],
            "entry null": [None],
            "missing range": [{"package": "libz"}],
            "missing package": [{"range": {"introduced": None, "fixed": None}}],
            "extra field in entry": [dict(ok, extra=1)],
            "ecosystem field in entry": [dict(ok, ecosystem="plain")],
            "package not string": [{"package": 5, "range": ok["range"]}],
            "package uppercase": [req("Libz", "1.0.0", "2.0.0")],
            "package empty": [req("", "1.0.0", "2.0.0")],
            "package 65 chars": [req("a" * 65, "1.0.0", "2.0.0")],
            "package leading dash": [req("-a", "1.0.0", "2.0.0")],
            "range not object": [{"package": "libz", "range": "1.0.0"}],
            "range null": [{"package": "libz", "range": None}],
            "range extra field": [{"package": "libz", "range": {"introduced": None, "fixed": None, "x": 1}}],
            "introduced == fixed": [req("libz", "1.0.0", "1.0.0")],
            "introduced newer than fixed": [req("libz", "2.0.0", "1.0.0")],
            "bad version": [req("libz", "1.0", "2.0.0")],
            "version number": [{"package": "libz", "range": {"introduced": 1, "fixed": None}}],
            "second entry invalid": [ok, req("other", "x", None)],
        }
        for name, r in cases.items():
            with self.subTest(name):
                s, j = rel("rp", "1.0.0", r)
                self.assertEqual((s, err_code(j)), (422, "validation_failed"), name)
        # nothing was released by any of them
        self.assertEqual(rel("rp", "1.0.0", [])[0], 201)

    def test_RQ4_wren_same_version_class_bound_equals_check(self):
        # wren: build metadata is ignored in the order, so 1.0.0+a is not older than 1.0.0+b -> introduced == fixed as a class
        s, j = rel("w", "1.0.0", [req("libz", "1.0.0+a", "1.0.0+b")], eco="wren")
        self.assertEqual((s, err_code(j)), (422, "validation_failed"))

    # ---- RQ5: 409 already_released ignores requires; 422 precedes it
    def test_RQ5_409_by_same_version_class_whatever_requires_says(self):
        self.assertEqual(rel("w", "1.0.0", [req("libz", "1.0.0", "2.0.0")], eco="wren")[0], 201)
        for v, r in [("1.0.0", []), ("1.0.0+x", [req("zzz", None, None)]), ("1.0.0", [req("libz", "1.0.0", "2.0.0")])]:
            s, j = rel("w", v, r, eco="wren")
            self.assertEqual((s, err_code(j)), (409, "already_released"), (v, r))
        s, j = rel("w", "1.0.0", "OMIT", eco="wren")
        self.assertEqual((s, err_code(j)), (409, "already_released"))
        # other ecosystem, same name: independent package
        self.assertEqual(rel("w", "1.0.0", [req("libz", None, None)], eco="crane")[0], 201)
        # body validation before the state check
        s, j = rel("w", "1.0.0", [req("w", None, None)], eco="wren")
        self.assertEqual((s, err_code(j)), (422, "validation_failed"))
        # first record unchanged: shown by the export
        s, j = call("GET", "/_test/export")[:2]
        self.assertEqual(s, 200)
        self.assertIn('"libz"', json.dumps(j))

    # ---- RQ6: check order (S1 §4) with requires in the body
    def test_RQ6_check_order(self):
        bad = [req("rp", None, None)]
        self.assertEqual(rel("rp", "1.0.0", bad, token=None)[0], 401)
        self.assertEqual(rel("rp", "1.0.0", bad, token="nope")[0], 401)
        self.assertEqual(rel("rp", "1.0.0", [], token=OPS)[0], 403)
        self.assertEqual(rel("rp", "1.0.0", [], token=T1)[0], 403)
        self.assertEqual(rel("rp", "1.0.0", [], token=SCAN)[0], 403)
        self.assertEqual(rel("keep", "1.0.0", [], day=9)[0], 201)
        # stale day + invalid requires: body (422) comes before stale_time
        s, j = rel("rp", "1.0.0", bad, day=1)
        self.assertEqual((s, err_code(j)), (422, "validation_failed"))
        s, j = rel("rp", "1.0.0", [], day=1)
        self.assertEqual((s, err_code(j)), (409, "stale_time"))
        # idempotency key required, invalid -> 422
        s, j, _ = call("POST", "/releases", FEED, {"package": "x", "version": "1.0.0", "day": 9, "requires": []})
        self.assertEqual((s, err_code(j)), (422, "validation_failed"))

    # ---- RQ7: retries
    def test_RQ7_idempotency_with_requires(self):
        k = uniq("rq7")
        r = [req("libz", "1.0.0", "2.0.0")]
        a = call("POST", "/releases", FEED, {"package": "x", "version": "1.0.0", "day": 0, "requires": r}, key=k)
        b = call("POST", "/releases", FEED, {"package": "x", "version": "1.0.0", "day": 0, "requires": r}, key=k)
        self.assertEqual((a[0], a[1]), (b[0], b[1]))
        self.assertEqual(a[0], 201)
        # same key, different requires => reuse conflict
        c = call("POST", "/releases", FEED, {"package": "x", "version": "1.0.0", "day": 0, "requires": []}, key=k)
        self.assertEqual((c[0], err_code(c[1])), (409, "idempotency_key_reuse"))
        # requires omitted vs [] is a different body
        k2 = uniq("rq7b")
        call("POST", "/releases", FEED, {"package": "y", "version": "1.0.0", "day": 0}, key=k2)
        c = call("POST", "/releases", FEED, {"package": "y", "version": "1.0.0", "day": 0, "requires": []}, key=k2)
        self.assertEqual((c[0], err_code(c[1])), (409, "idempotency_key_reuse"))

    # ---- RQ8: export keeps requires (round trip)
    def test_RQ8_export_import_roundtrip_keeps_requires(self):
        r = [req("libz", "1.0.0", "2.0.0"), req("other", None, "3.0.0")]
        rel("a", "1.0.0", r)
        rel("w", "1.0.0-rc.1", [req("libz", "1.0.0+b", None)], eco="wren")
        release("libz", "1.0.0")
        advisory("A1", "libz", [rng(None, "2.0.0")])
        scan("d1", [("a", "1.0.0"), ("libz", "1.0.0")], 1)
        before = [get(p, OPS)[1] for p in ["/exposures?limit=500", "/summary", "/deployments/d1"]]
        s, doc, _ = call("GET", "/_test/export")
        self.assertEqual(s, 200)
        std_reset()
        self.assertEqual(call("POST", "/_test/import", body=doc, timeout=30)[0], 204)
        self.assertEqual([get(p, OPS)[1] for p in ["/exposures?limit=500", "/summary", "/deployments/d1"]], before)
        # the release is still there with its requires (409) and still drives via
        self.assertEqual(rel("a", "1.0.0", [], day=0)[0], 409)
        self.assertEqual(before[0]["exposures"][0]["via"], ["a"])

    def test_RQ9_requires_never_changes_scan_or_release_acceptance(self):
        # required package absent / out of range: scans and releases are still accepted
        rel("a", "1.0.0", [req("libz", "1.0.0", "2.0.0")])
        self.assertEqual(scan("d1", [("a", "1.0.0")], 1)[0], 200)
        release("libz", "5.0.0", 1)
        self.assertEqual(scan("d1", [("a", "1.0.0"), ("libz", "5.0.0")], 2)[0], 200)


import json  # noqa: E402

if __name__ == "__main__":
    unittest.main()
