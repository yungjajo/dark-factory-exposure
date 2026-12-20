"""R1-R4: ecosystems are part of package identity; records carry ecosystem; ordering; /exposures filter. (stage-2.md "Ecosystems")"""
import unittest

from lib import *


class TestIdentity(unittest.TestCase):
    def setUp(self):
        reset()

    def test_R1_same_name_in_each_ecosystem_is_a_different_package(self):
        for e in ECOS:
            r = release("libz", "1.0.0" if e in ("plain", "wren") else "1.0", 0, eco=e)
            self.assertEqual(r.status, 201, (e, r))
        # already_released is per ecosystem
        self.assertEqual(release("libz", "1.0.0", 0).code, "already_released")  # plain by default
        self.assertEqual(release("libz", "1.0.0", 0, eco="plain").code, "already_released")
        self.assertEqual(release("libz", "1.0.0", 0, eco="wren").code, "already_released")
        self.assertEqual(release("libz", "1.0", 0, eco="heron").code, "already_released")
        self.assertEqual(release("libz", "1.0", 0, eco="crane").code, "already_released")
        # same text, one more in another eco is fine; heron 1.0.0 is the same as heron 1.0 (R6)
        self.assertEqual(release("libz", "1.0.0", 0, eco="heron").code, "already_released")

    def test_R1_missing_ecosystem_is_plain_and_written_back(self):
        r = release("libz", "1.0.0", 0)
        self.assertEqual(r.body, {"release": {"ecosystem": "plain", "package": "libz", "version": "1.0.0", "day": 0}})
        r = release("libz", "2.0.0", 0, eco="plain")
        self.assertEqual(r.body, {"release": {"ecosystem": "plain", "package": "libz", "version": "2.0.0", "day": 0}})
        r = release("libz", "2.0.0", 0, eco="heron")
        self.assertEqual(r.body["release"]["ecosystem"], "heron")
        self.assertEqual(r.body["release"]["version"], "2.0.0")

    def test_R1_advisory_applies_only_to_its_ecosystem(self):
        for e in ("wren", "crane"):
            self.assertEqual(release("libz", "1.0.0", 0, eco=e).status, 201)
        self.assertEqual(advisory("A1", "libz", [{"introduced": None, "fixed": None}], 50, 0, eco="crane").status, 201)
        self.assertEqual(scan("d1", 1, [("wren", "libz", "1.0.0")]).status, 200)
        self.assertEqual(all_exposures(), [])
        self.assertEqual(scan("d1", 2, [("crane", "libz", "1.0.0")]).status, 200)
        ex = all_exposures()
        self.assertEqual([(e["ecosystem"], e["package"], e["advisory_id"]) for e in ex], [("crane", "libz", "A1")])
        # a deployment may run both
        self.assertEqual(scan("d1", 3, [("wren", "libz", "1.0.0"), ("crane", "libz", "1.0.0")]).status, 200)
        ex = all_exposures()
        self.assertEqual([(e["ecosystem"], e["advisory_id"]) for e in ex], [("crane", "A1")])
        # default ecosystem plain has no libz release
        r = scan("d1", 4, [("libz", "1.0.0")])
        self.assertEqual((r.status, r.code), (409, "unknown_release"))

    def test_R1_advisory_before_release_and_unknown_release_per_ecosystem(self):
        self.assertEqual(advisory("A1", "later", [{"introduced": None, "fixed": None}], 50, 0, eco="heron").status, 201)
        self.assertEqual(release("later", "1.0.0", 1, eco="wren").status, 201)
        r = scan("d1", 2, [("heron", "later", "1.0.0")])
        self.assertEqual((r.status, r.code), (409, "unknown_release"))  # released in wren only
        r = scan("d1", 2, [("later", "1.0.0")])
        self.assertEqual((r.status, r.code), (409, "unknown_release"))  # not in plain either
        self.assertEqual(scan("d1", 2, [("wren", "later", "1.0.0")]).status, 200)
        self.assertEqual(all_exposures(), [])
        self.assertEqual(release("later", "1.0.0", 3, eco="heron").status, 201)
        self.assertEqual(scan("d1", 4, [("heron", "later", "1.0.0")]).status, 200)
        self.assertEqual(len(all_exposures()), 1)

    def test_R1_scan_duplicate_is_per_ecosystem(self):
        for e in ECOS:
            self.assertEqual(release("libz", "1.0.0", 0, eco=e).status, 201)
        r = scan("d1", 1, [(e, "libz", "1.0.0") for e in ECOS])
        self.assertEqual(r.status, 200, r)
        # same package twice in one ecosystem (even different text/version) is a duplicate
        self.assertEqual(release("libz", "1.0", 0, eco="heron").code, "already_released")
        self.assertEqual(release("libz", "2.0.0", 0, eco="wren").status, 201)
        r = scan("d1", 2, [("wren", "libz", "1.0.0"), ("wren", "libz", "2.0.0")])
        self.assertEqual((r.status, r.code), (422, "validation_failed"))
        r = scan("d1", 2, [("libz", "1.0.0"), ("plain", "libz", "1.0.0")])
        self.assertEqual((r.status, r.code), (422, "validation_failed"))
        r = scan("d1", 2, [("heron", "libz", "1.0.0"), ("heron", "libz", "1.0")])
        self.assertEqual((r.status, r.code), (422, "validation_failed"))
        # state unchanged by the failed scans
        self.assertEqual(deployment("d1").body["deployment"]["last_scan_day"], 1)

    def test_R1_scan_unknown_release_is_atomic(self):
        self.assertEqual(release("a", "1.0.0", 0, eco="wren").status, 201)
        self.assertEqual(scan("d1", 1, [("wren", "a", "1.0.0")]).status, 200)
        r = scan("d1", 2, [("wren", "a", "1.0.0"), ("heron", "a", "1.0")])
        self.assertEqual((r.status, r.code), (409, "unknown_release"))
        dep = deployment("d1").body["deployment"]
        self.assertEqual(dep["last_scan_day"], 1)
        self.assertEqual(len(dep["packages"]), 1)

    def test_R1_extra_fields_still_rejected(self):
        r = post("/releases", {"package": "a", "version": "1.0.0", "day": 0, "ecosystem": "wren", "extra": 1}, FEED)
        self.assertEqual(r.status, 422)
        r = post("/deployments/d1/scans", {"day": 0, "packages": [{"package": "a", "version": "1.0.0", "x": 1}]}, SCAN)
        self.assertEqual(r.status, 422)


class TestShapesAndOrder(unittest.TestCase):
    def setUp(self):
        reset()
        for e in ECOS:
            for p in ("zeta", "alpha", "libz"):
                self.assertEqual(release(p, "1.0.0", 0, eco=e).status, 201)

    def test_R3_deployment_packages_order_ecosystem_then_name(self):
        ents = [(e, p, "1.0.0") for e in reversed(ECOS) for p in ("zeta", "libz", "alpha")]
        self.assertEqual(scan("d1", 1, ents).status, 200)
        pk = deployment("d1").body["deployment"]["packages"]
        self.assertEqual([(p["ecosystem"], p["package"]) for p in pk],
                         [(e, p) for e in ("crane", "heron", "plain", "wren") for p in ("alpha", "libz", "zeta")])
        self.assertEqual(sorted(pk[0].keys()), ["ecosystem", "package", "version"])
        # also in the response of the scan itself, to the team and to ops
        r = scan("d1", 2, ents[::-1])
        self.assertEqual([(p["ecosystem"], p["package"]) for p in r.body["deployment"]["packages"]],
                         [(e, p) for e in ("crane", "heron", "plain", "wren") for p in ("alpha", "libz", "zeta")])
        self.assertEqual(deployment("d1", T1).status, 200)

    def test_R3_string_order_not_numeric_or_locale(self):
        self.assertEqual(release("a-b", "1.0.0", 0).status, 201)
        self.assertEqual(release("a1", "1.0.0", 0).status, 201)
        self.assertEqual(release("a10", "1.0.0", 0).status, 201)
        self.assertEqual(release("a2", "1.0.0", 0).status, 201)
        self.assertEqual(scan("d1", 1, [("a2", "1.0.0"), ("a10", "1.0.0"), ("a1", "1.0.0"), ("a-b", "1.0.0")]).status, 200)
        names = [p["package"] for p in deployment("d1").body["deployment"]["packages"]]
        self.assertEqual(names, ["a-b", "a1", "a10", "a2"])

    def test_R2_records_carry_ecosystem(self):
        self.assertEqual(release("pk", "2.0", 0, eco="heron").status, 201)
        self.assertEqual(release("pk", "1.0", 0, eco="heron").status, 201)
        a = advisory("A1", "pk", [{"introduced": None, "fixed": "2.0"}], 95, 0, eco="heron")
        self.assertEqual(a.status, 201)
        self.assertEqual(a.body["advisory"], {"advisory_id": "A1", "ecosystem": "heron", "package": "pk",
                                              "ranges": [{"introduced": None, "fixed": "2.0"}], "severity": 95,
                                              "likelihood": 100, "published_day": 0, "exploited_day": None})
        self.assertEqual(call("GET", "/advisories/A1", token=OPS).body, a.body)
        ex = exploited("A1", 1)
        self.assertEqual(ex.body["advisory"]["ecosystem"], "heron")
        self.assertEqual(scan("d1", 2, [("heron", "pk", "1.0")]).status, 200)
        e = all_exposures()
        self.assertEqual(e, [{"deployment_id": "d1", "advisory_id": "A1", "ecosystem": "heron", "package": "pk",
                              "version": "1.0", "opened_day": 2, "fix_by": 9, "exploited": True, "overdue": False}])
        self.assertEqual(exposures(T1).body["exposures"], e)
        p = plan(3, 5)
        self.assertEqual(p.status, 201)
        self.assertEqual(p.body["plan"]["upgrades"],
                         [{"deployment_id": "d1", "ecosystem": "heron", "package": "pk", "version": "2.0"}])
        # default ecosystem shows as plain
        self.assertEqual(release("pp", "1.0.0", 3).body["release"]["ecosystem"], "plain")
        self.assertEqual(scan("d1", 4, [("pp", "1.0.0")]).body["deployment"]["packages"],
                         [{"ecosystem": "plain", "package": "pp", "version": "1.0.0"}])

    def test_R2_summary_and_deployment_unchanged_fields(self):
        self.assertEqual(sorted(summary().body.keys()), ["day", "exploited_open", "open_exposures", "overdue", "risk"])
        self.assertEqual(sorted(deployment("d1").body["deployment"].keys()),
                         ["criticality", "deployment_id", "last_scan_day", "packages", "team_id", "windows"])


class TestExposureFilter(unittest.TestCase):
    def setUp(self):
        reset(base_reset(deployments=[
            {"deployment_id": "d1", "team_id": "t1", "criticality": 3, "windows": [0]},
            {"deployment_id": "d2", "team_id": "t2", "criticality": 3, "windows": [0]}]))
        for e in ECOS:
            self.assertEqual(release("libz", "1.0.0", 0, eco=e).status, 201)
            self.assertEqual(advisory(f"A-{e}", "libz", [{"introduced": None, "fixed": None}], 50, 0, eco=e).status, 201)
        self.assertEqual(scan("d1", 1, [(e, "libz", "1.0.0") for e in ECOS]).status, 200)
        self.assertEqual(scan("d2", 1, [("wren", "libz", "1.0.0"), ("heron", "libz", "1.0.0")]).status, 200)

    def test_R4_filter(self):
        for e in ECOS:
            r = exposures(OPS, f"?ecosystem={e}")
            self.assertEqual(r.status, 200)
            self.assertTrue(all(x["ecosystem"] == e for x in r.body["exposures"]), e)
            n = 2 if e in ("wren", "heron") else 1
            self.assertEqual(len(r.body["exposures"]), n, (e, r))
        self.assertEqual(len(exposures(OPS).body["exposures"]), 6)
        # order: deployment_id then advisory_id
        r = exposures(OPS, "?ecosystem=heron")
        self.assertEqual([(x["deployment_id"], x["advisory_id"]) for x in r.body["exposures"]],
                         [("d1", "A-heron"), ("d2", "A-heron")])

    def test_R4_filter_combines_with_team_deployment_limit_after(self):
        r = exposures(T1, "?ecosystem=wren")
        self.assertEqual([x["deployment_id"] for x in r.body["exposures"]], ["d1"])
        r = exposures(OPS, "?ecosystem=wren&deployment_id=d2")
        self.assertEqual([x["deployment_id"] for x in r.body["exposures"]], ["d2"])
        r = exposures(OPS, "?ecosystem=crane&deployment_id=d2")
        self.assertEqual(r.body, {"exposures": [], "has_more": False})
        r = exposures(OPS, "?ecosystem=heron&limit=1")
        self.assertEqual((len(r.body["exposures"]), r.body["has_more"]), (1, True))
        r = exposures(OPS, "?ecosystem=heron&limit=1&after=d1/A-heron")
        self.assertEqual([(x["deployment_id"]) for x in r.body["exposures"]], ["d2"])
        self.assertFalse(r.body["has_more"])
        # unrelated `after` from another ecosystem still positions in the full order
        r = exposures(OPS, "?ecosystem=heron&after=d1/A-wren")
        self.assertEqual([(x["deployment_id"], x["advisory_id"]) for x in r.body["exposures"]],
                         [("d2", "A-heron")])

    def test_R4_filter_validation_order(self):
        r = exposures(OPS, "?ecosystem=npm&deployment_id=nope")
        self.assertIn(r.status, (404, 422))  # order between an unknown id and a bad query value is not specified
        r = exposures(OPS, "?ecosystem=npm&limit=0")
        self.assertEqual(r.status, 422)
        r = exposures(T1, "?ecosystem=npm")
        self.assertEqual(r.status, 422)
        self.assertEqual(call("GET", "/exposures?ecosystem=npm").status, 401)
        self.assertEqual(call("GET", "/exposures?ecosystem=wren", token=FEED).status, 403)


if __name__ == "__main__":
    unittest.main()
