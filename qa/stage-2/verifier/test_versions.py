"""S2 Versions / Ecosystems (R1 R5 R6 R7). Traceability ids in test names: V-*."""
import unittest
from common import *
import oracle

ECOS = ["plain", "wren", "heron", "crane"]

VALID = {
    "plain": ["0.0.0", "1.2.3", "10.20.30", "999999999.999999999.999999999"],
    "wren": ["1.4.0", "1.4.0-rc.2", "1.4.0+exp.7", "1.4.0-rc.2+exp.7", "1.0.0+001", "1.0.0-0a", "1.0.0-00a",
             "1.0.0--", "1.0.0-a.-", "1.0.0-0", "1.0.0-123456789", "1.0.0-" + "a" * 58],
    "heron": ["1", "2.0", "1.4.2", "1!0.3", "2.0rc1", "2.0.post3", "3.1.dev0", "1.0.0.0.7", "0!2", "5!1.2.3.4.5a0",
              "1.0b2", "7.8a1"],
    "crane": ["1.2", "1.2-3", "2:0.9~rc1-1", "1.10+dfsg.1", "1", "0:3", "1.2-a", "1.2-~", "1~", "000000001.5",
              "1.2-0.1", "1." + "a" * 62],
}
INVALID = {
    "plain": ["1.0", "1.0.0.0", "01.0.0", "1.0.0-rc", "v1.0.0", "1.0.0 ", "", "1.0.x", "1000000000.0.0", "-1.0.0",
              "1.0.0+b", "1..0", "1.0.0\n"],
    "wren": ["1.0", "1.0.0-", "1.0.0+", "1.0.0-rc..1", "1.0.0-01", "1.0.0-rc.1000000000", "1.0.0-rc_1", "01.0.0",
             "1.0.0+a..b", "1.0.0-a+b+c", "1.0.0-1000000000", "1.0.0-" + "a" * 59, "v1.0.0", "1.0.0-rc.", "1.0.0 -rc",
             "1.0.0-.rc"],
    "heron": ["", "1.0.0.0.0.0", "1.0rc", "1.0rc01", "01!1.0", "1.0.post", "1.0.dev", "1.0.post-1", "1.0rc1.dev0",
              "1.0.1a", "1.0c1", "1.0.rc1", "1.0post1", "1.0.a1", "!1.0", "1!!1.0", "1.0.", ".1", "v1.0", "1.0+local",
              "1.0a1.2", "1000000000", "1.01", "1!2!3", "1.0.0.0.0.post01"],
    "crane": ["", "a1", ".1", "~1", "1.2-", ":1.2", "01:1.2", "1:2:3", "1.2-3-4", "1.2_3", "1.2 3", "1000000000",
              "1.1000000000", "1.2-1000000000", "1:", "x:1.2", "1.2!", "1." + "a" * 63, "-1"],
}

ORDER = {
    "plain": ["0.0.0", "0.0.1", "0.1.0", "1.0.0", "1.2.9", "1.2.10", "1.9.0", "1.10.0", "2.0.0", "10.0.0",
              "999999999.999999999.999999999"],
    "wren": ["1.0.0-alpha", "1.0.0-alpha.1", "1.0.0-alpha.beta", "1.0.0-beta", "1.0.0-beta.2", "1.0.0-beta.11",
             "1.0.0-rc.1", "1.0.0-rc.1+x", "1.0.0", "1.0.0+build5", "1.0.0+z", "1.0.0-1", "1.0.0-0", "1.0.0-A",
             "1.0.0-a", "1.0.0-a-b", "1.0.0-alpha-1", "1.0.0-0a", "1.0.0-9a", "1.0.0-10", "1.0.0-2", "1.0.0-zzz",
             "1.0.1", "0.9.9", "1.0.0-alpha.1.2", "1.0.0-1.1", "1.0.0-1.a", "1.0.0-a.1"],
    "heron": ["1.0", "1.0.0", "0!1.0", "1.0.0.0.0", "1!0.1", "2.0.dev0", "2.0.dev1", "2.0a1", "2.0a2", "2.0b1", "2.0rc1",
              "2.0", "2.0.0", "2.0.post0", "2.0.post1", "1.9", "1.10", "1.0.dev0", "10.0", "2.0.1.dev0", "2.0.0.0.1",
              "1.0a0", "1.0.0a0", "1.0.post5", "1!0", "1.0b0"],
    "crane": ["1.2", "1.2-0", "1.02", "1.2-1", "1.2-1.1", "1.2~rc1", "1.2~rc1-1", "1.2a", "1.2.1", "1.2+dfsg", "1.10",
              "1.9", "1:0.1", "0:1.2", "2:0.9~rc1-1", "1.2~", "1.2.0", "1.2b", "1.2-a", "1.2-~1", "1.0", "1.10+dfsg.1",
              "1.2-~", "1.2~~", "1.2A", "1.2-2", "1.2-10", "1.2-1~1"],
}


def classes(eco, vs):
    """Return (representatives to release, all texts)."""
    reps = []
    for v in vs:
        if not any(oracle.cmp(eco, v, r) == 0 for r in reps):
            reps.append(v)
    return reps


class VectorSelfCheck(unittest.TestCase):
    def test_V0_vectors_agree_with_oracle(self):
        for e in ECOS:
            for v in VALID[e]:
                self.assertTrue(oracle.valid(e, v), (e, v))
            for v in INVALID[e]:
                self.assertFalse(oracle.valid(e, v), (e, v))
            for v in ORDER[e]:
                self.assertTrue(oracle.valid(e, v), (e, v))


class Syntax(unittest.TestCase):
    def setUp(self):
        std_reset()

    def _release_all(self, eco, vs, bad):
        n = 0
        for v in vs:
            s, j = release("p" + str(n % 3), v, 0, eco=eco) if False else release("pkg", v, 0, eco=eco)
            if bad:
                self.assertEqual((s, err_code(j)), (422, "validation_failed"), (eco, v))
            else:
                self.assertEqual(s, 201, (eco, v, j))
                self.assertEqual(j["release"]["version"], v)
                self.assertEqual(j["release"]["ecosystem"], eco)

    def test_V1_valid_versions_accepted_all_ecosystems(self):
        for e in ECOS:
            std_reset()
            vs = classes(e, VALID[e])
            self.assertEqual(len(vs), len(VALID[e]), e)  # no equal pairs in my valid list
            self._release_all(e, vs, False)

    def test_V2_invalid_versions_422_all_ecosystems(self):
        for e in ECOS:
            std_reset()
            self._release_all(e, INVALID[e], True)

    def test_V3_wrong_types_422(self):
        for e in ECOS:
            for v in [1, 1.5, None, True, ["1.0.0"], {"a": 1}]:
                s, j, _ = call("POST", "/releases", FEED, {"package": "p", "ecosystem": e, "version": v, "day": 0}, key=uniq())
                self.assertEqual(s, 422, (e, v))
            s, j, _ = call("POST", "/releases", FEED, {"package": "p", "ecosystem": e, "day": 0}, key=uniq())
            self.assertEqual(s, 422)

    def test_V4_version_syntax_is_per_ecosystem(self):
        # a wren-only text is not a plain version, and vice versa
        self.assertEqual(release("p", "1.0.0-rc.1")[0], 422)  # plain by default
        self.assertEqual(release("p", "1.0.0-rc.1", eco="plain")[0], 422)
        self.assertEqual(release("p", "1.0.0-rc.1", eco="wren")[0], 201)
        self.assertEqual(release("p", "1.0.0", eco="heron")[0], 201)
        self.assertEqual(release("p", "1.0", eco="wren")[0], 422)
        self.assertEqual(release("p", "1.0", eco="crane")[0], 201)
        self.assertEqual(release("q", "2.0rc1", eco="crane")[0], 201)  # valid crane ("rc" letters)
        self.assertEqual(release("q", "2.0rc1", eco="wren")[0], 422)

    def test_V5_length_64_boundary(self):
        self.assertEqual(release("p", "1.0.0-" + "a" * 58, eco="wren")[0], 201)
        self.assertEqual(release("p", "1.0.0-" + "a" * 59, eco="wren")[0], 422)
        self.assertEqual(release("p", "1." + "a" * 62, eco="crane")[0], 201)
        self.assertEqual(release("p", "1." + "a" * 63, eco="crane")[0], 422)
        self.assertEqual(release("p", "1.0.0.0.0." + "0" * 0 + "0", eco="heron")[0], 422)  # 6 numbers

    def test_V6_ecosystem_values(self):
        for bad in ["PLAIN", "Wren", "", " plain", "pypi", None, 1, True, ["plain"], {"x": 1}]:
            s, j, _ = call("POST", "/releases", FEED, {"package": "p", "ecosystem": bad, "version": "1.0.0", "day": 0}, key=uniq())
            self.assertEqual((s, err_code(j)), (422, "validation_failed"), bad)
        for bad in ["PLAIN", None, "x"]:
            s, j, _ = call("POST", "/advisories", FEED, {"advisory_id": "A", "package": "p", "ecosystem": bad,
                                                         "ranges": [rng(None, "1.0.0")], "severity": 1, "likelihood": 1, "day": 0}, key=uniq())
            self.assertEqual(s, 422, bad)
            s, j = scan("d1", [("p", "1.0.0")], 0)  # baseline ok? p not released -> 409; only check bad eco below
        s, j, _ = call("POST", "/deployments/d1/scans", SCAN, {"day": 0, "packages": [{"ecosystem": "nope", "package": "p", "version": "1.0.0"}]}, key=uniq())
        self.assertEqual(s, 422)
        s, j, _ = call("POST", "/deployments/d1/scans", SCAN, {"day": 0, "packages": [{"ecosystem": None, "package": "p", "version": "1.0.0"}]}, key=uniq())
        self.assertEqual(s, 422)

    def test_V7_missing_ecosystem_is_plain_and_echoed(self):
        s, j = release("p", "1.0.0")
        self.assertEqual((s, j["release"]), (201, {"ecosystem": "plain", "package": "p", "version": "1.0.0", "day": 0}))
        self.assertEqual(release("p", "1.0.0", eco="plain")[0], 409)
        s, j = advisory("A1", "p", [rng(None, "2.0.0")], eco=None)
        self.assertEqual(s, 201)
        self.assertEqual(j["advisory"]["ecosystem"], "plain")
        s, j = get("/advisories/A1", OPS)
        self.assertEqual(j["advisory"]["ecosystem"], "plain")


class Ordering(unittest.TestCase):
    """V-ORD: exposure membership under every pair of versions exercises the total order through the API."""

    def run_eco(self, eco):
        vs = ORDER[eco]
        reps = classes(eco, vs)
        n = len(vs)
        deps = [{"deployment_id": "d%d" % i, "team_id": "t1", "criticality": 1, "windows": [0]} for i in range(n)]
        std_reset(deployments=deps)
        for r in reps:
            self.assertEqual(release("lib", r, 0, eco=eco)[0], 201, r)
        # scan each deployment with one text (may be an alternate spelling of a released class)
        for i, v in enumerate(vs):
            s, j = scan("d%d" % i, [(eco, "lib", v)], 0)
            self.assertEqual(s, 200, (v, j))
            self.assertEqual(j["deployment"]["packages"], [{"ecosystem": eco, "package": "lib", "version": v}])
        # advisories: for each bound text b -> one "introduced=b" and one "fixed=b" advisory
        for k, b in enumerate(vs):
            s, j = advisory("I%d" % k, "lib", [rng(b, None)], eco=eco)
            self.assertEqual(s, 201, (b, j))
            s, j = advisory("F%d" % k, "lib", [rng(None, b)], eco=eco)
            self.assertEqual(s, 201, (b, j))
            self.assertEqual(j["advisory"]["ranges"], [rng(None, b)])
        got = set()
        after = None
        while True:
            q = "?limit=500" + ("&after=" + after if after else "")
            j = expos(OPS, q)
            for e in j["exposures"]:
                got.add((e["deployment_id"], e["advisory_id"]))
                self.assertEqual(e["ecosystem"], eco)
                i = int(e["deployment_id"][1:])
                self.assertEqual(e["version"], vs[i])
            if not j["has_more"]:
                break
            after = j["exposures"][-1]["deployment_id"] + "/" + j["exposures"][-1]["advisory_id"]
        want = set()
        for i, a in enumerate(vs):
            for k, b in enumerate(vs):
                c = oracle.cmp(eco, a, b)
                if c >= 0:
                    want.add(("d%d" % i, "I%d" % k))
                if c < 0:
                    want.add(("d%d" % i, "F%d" % k))
        self.assertEqual(sorted(got - want), [], "unexpected exposures (%s)" % eco)
        self.assertEqual(sorted(want - got), [], "missing exposures (%s)" % eco)

    def test_V10_order_plain(self): self.run_eco("plain")
    def test_V11_order_wren(self): self.run_eco("wren")
    def test_V12_order_heron(self): self.run_eco("heron")
    def test_V13_order_crane(self): self.run_eco("crane")


class Sameness(unittest.TestCase):
    def setUp(self):
        std_reset()

    def test_V20_same_version_duplicate_release_409(self):
        pairs = [("heron", "1.0", "1.0.0"), ("heron", "1.0", "0!1.0"), ("heron", "2.0.0.0.0", "2"),
                 ("wren", "1.0.0", "1.0.0+exp"), ("wren", "1.0.0-rc.1", "1.0.0-rc.1+zz"),
                 ("crane", "1.2", "1.02"), ("crane", "1.2", "1.2-0"), ("crane", "1.2", "0:1.2"), ("crane", "3:1.2-0", "3:1.02-00")]
        for n, (e, a, b) in enumerate(pairs):
            pk = "dup%d" % n
            self.assertEqual(release(pk, a, 0, eco=e)[0], 201, (e, a))
            s, j = release(pk, b, 0, eco=e)
            self.assertEqual((s, err_code(j)), (409, "already_released"), (e, a, b))
        # not same version -> allowed
        self.assertEqual(release("x", "1.0.0", 0, eco="plain")[0], 201)
        self.assertEqual(release("x", "1.0.1", 0, eco="plain")[0], 201)
        self.assertEqual(release("y", "1.0.0-rc.1", 0, eco="wren")[0], 201)
        self.assertEqual(release("y", "1.0.0-rc.2", 0, eco="wren")[0], 201)

    def test_V21_same_name_other_ecosystem_is_other_package(self):
        for e in ECOS:
            self.assertEqual(release("libz", "1.0.0", 0, eco=e)[0], 201, e)
        self.assertEqual(release("libz", "1.0.0", 0)[0], 409)  # plain again
        s, j = release("libz", "1.0.0", 0, eco="wren")
        self.assertEqual(s, 409)

    def test_V22_scan_accepts_equivalent_text_and_keeps_text(self):
        release("lib", "1.0", 0, eco="heron")
        s, j = scan("d1", [("heron", "lib", "1.0.0")], 0)
        self.assertEqual(s, 200)
        self.assertEqual(j["deployment"]["packages"], [{"ecosystem": "heron", "package": "lib", "version": "1.0.0"}])
        s, j = get("/deployments/d1", OPS)
        self.assertEqual(j["deployment"]["packages"][0]["version"], "1.0.0")
        s, j = scan("d1", [("heron", "lib", "0!1")], 1)
        self.assertEqual(s, 200)
        s, j = scan("d1", [("heron", "lib", "1.0.1")], 1)
        self.assertEqual((s, err_code(j)), (409, "unknown_release"))
        # unreleased in other ecosystem
        s, j = scan("d1", [("crane", "lib", "1.0")], 1)
        self.assertEqual((s, err_code(j)), (409, "unknown_release"))
        s, j = scan("d1", [("lib", "1.0.0")], 1)  # plain
        self.assertEqual((s, err_code(j)), (409, "unknown_release"))

    def test_V23_wren_build_metadata_ignored_for_release_lookup(self):
        release("lib", "1.0.0", 0, eco="wren")
        self.assertEqual(scan("d1", [("wren", "lib", "1.0.0+local.9")], 0)[0], 200)

    def test_V24_scan_duplicate_package_same_ecosystem_422_even_if_equivalent_spelling(self):
        release("lib", "1.0", 0, eco="heron")
        s, j = scan("d1", [("heron", "lib", "1.0"), ("heron", "lib", "1.0.0")], 0)
        self.assertEqual((s, err_code(j)), (422, "validation_failed"))
        release("lib", "1.0.0", 0, eco="wren")
        s, j = scan("d1", [("heron", "lib", "1.0"), ("wren", "lib", "1.0.0")], 0)  # different packages: allowed
        self.assertEqual(s, 200)
        s, j = scan("d1", [("lib", "1.0.0"), ("lib", "1.0.0")], 0)
        self.assertEqual(s, 422)

    def test_V25_packages_order_ecosystem_then_name(self):
        for e, p in [("wren", "aaa"), ("plain", "zzz"), ("crane", "zzz"), ("heron", "mmm"), ("heron", "aaa"), ("plain", "b"), ("crane", "a")]:
            v = {"plain": "1.0.0", "wren": "1.0.0", "heron": "1.0", "crane": "1.0"}[e]
            self.assertEqual(release(p, v, 0, eco=e)[0], 201)
        pk = [("wren", "aaa"), ("plain", "zzz"), ("crane", "zzz"), ("heron", "mmm"), ("heron", "aaa"), ("plain", "b"), ("crane", "a")]
        v = {"plain": "1.0.0", "wren": "1.0.0", "heron": "1.0", "crane": "1.0"}
        s, j = scan("d1", [(e, p, v[e]) for e, p in pk], 0)
        self.assertEqual(s, 200)
        got = [(x["ecosystem"], x["package"]) for x in j["deployment"]["packages"]]
        self.assertEqual(got, sorted(pk))
        self.assertEqual(got[0][0], "crane")
        s, j = get("/deployments/d1", OPS)
        self.assertEqual([(x["ecosystem"], x["package"]) for x in j["deployment"]["packages"]], sorted(pk))

    def test_V26_ranges_ordered_in_own_ecosystem(self):
        # introduced must be strictly older than fixed (same version counts as not older)
        cases = [("heron", "1.0", "1.0.0"), ("heron", "2.0", "1.0"), ("wren", "1.0.0+a", "1.0.0+b"), ("crane", "1.2", "1.02"),
                 ("plain", "1.0.0", "1.0.0"), ("plain", "2.0.0", "1.0.0"), ("wren", "1.0.0", "1.0.0-rc.1")]
        for i, (e, lo, hi) in enumerate(cases):
            s, j = advisory("B%d" % i, "p", [rng(lo, hi)], eco=e)
            self.assertEqual((s, err_code(j)), (422, "validation_failed"), (e, lo, hi))
        ok = [("heron", "1.0", "1.0.1"), ("wren", "1.0.0-rc.1", "1.0.0"), ("crane", "1.2~rc1", "1.2"), ("plain", "0.0.0", "0.0.1")]
        for i, (e, lo, hi) in enumerate(ok):
            self.assertEqual(advisory("G%d" % i, "p", [rng(lo, hi)], eco=e)[0], 201, (e, lo, hi))
        # bounds in the advisory's ecosystem
        s, j = advisory("X1", "p", [rng("1.0.0-rc.1", None)], eco="plain")
        self.assertEqual(s, 422)
        s, j = advisory("X2", "p", [rng(None, "1.0")], eco="wren")
        self.assertEqual(s, 422)
        s, j = advisory("X3", "p", [rng(None, "1.0.0")], eco="heron")
        self.assertEqual(s, 201)  # valid heron text
        s, j = advisory("X4", "p", [rng(None, "x")], eco="crane")
        self.assertEqual(s, 422)
        s, j = advisory("X5", "p", [rng(None, 5)], eco="crane")
        self.assertEqual(s, 422)
        s, j = advisory("X6", "p", [rng(None, "1." + "0" * 70)], eco="crane")
        self.assertEqual(s, 422)
        s, j = advisory("X7", "p", [rng(None, None)], eco="crane")
        self.assertEqual(s, 201)  # both null allowed by S1 §3

    def test_V27_range_text_kept_as_published(self):
        rs = [rng("1.0", "2.0.0"), rng("0!3", None)]
        s, j = advisory("R1", "p", rs, eco="heron")
        self.assertEqual(s, 201)
        self.assertEqual(j["advisory"]["ranges"], rs)
        self.assertEqual(j["advisory"]["ecosystem"], "heron")
        s, j = get("/advisories/R1", OPS)
        self.assertEqual(j["advisory"]["ranges"], rs)

    def test_V28_exposure_version_text_latest_scan(self):
        release("lib", "1.0", 0, eco="heron")
        advisory("A1", "lib", [rng(None, "2.0")], eco="heron")
        scan("d1", [("heron", "lib", "1.0.0")], 1)
        e = expos()["exposures"]
        self.assertEqual([(x["ecosystem"], x["version"]) for x in e], [("heron", "1.0.0")])
        self.assertEqual(set(e[0]), {"deployment_id", "advisory_id", "ecosystem", "package", "version", "opened_day", "fix_by", "exploited", "overdue"})
        # re-scan with another spelling: same exposure (opened_day unchanged), text updated
        scan("d1", [("heron", "lib", "0!1.0")], 3)
        e2 = expos()["exposures"]
        self.assertEqual(len(e2), 1)
        self.assertEqual(e2[0]["opened_day"], 1)
        self.assertEqual(e2[0]["version"], "0!1.0")

    def test_V29_exposures_ecosystem_filter(self):
        for e in ECOS:
            v = {"plain": "1.0.0", "wren": "1.0.0", "heron": "1.0", "crane": "1.0"}[e]
            release("libz", v, 0, eco=e)
            advisory("A-" + e, "libz", [rng(None, None)], eco=e)
        v = {"plain": "1.0.0", "wren": "1.0.0", "heron": "1.0", "crane": "1.0"}
        scan("d1", [(e, "libz", v[e]) for e in ECOS], 1)
        scan("d2", [("wren", "libz", "1.0.0")], 1)
        allx = expos()["exposures"]
        self.assertEqual(len(allx), 5)
        self.assertEqual([x["deployment_id"] + "/" + x["advisory_id"] for x in allx], sorted(x["deployment_id"] + "/" + x["advisory_id"] for x in allx))
        for e in ECOS:
            ex = expos(OPS, "?ecosystem=" + e)["exposures"]
            self.assertTrue(ex and all(x["ecosystem"] == e for x in ex), e)
        self.assertEqual(len(expos(OPS, "?ecosystem=wren")["exposures"]), 2)
        self.assertEqual(len(expos(OPS, "?ecosystem=wren&deployment_id=d2")["exposures"]), 1)
        self.assertEqual(len(expos(OPS, "?ecosystem=wren&limit=1")["exposures"]), 1)
        j = expos(OPS, "?ecosystem=wren&limit=1")
        self.assertTrue(j["has_more"])
        j2 = expos(OPS, "?ecosystem=wren&limit=1&after=" + j["exposures"][0]["deployment_id"] + "/" + j["exposures"][0]["advisory_id"])
        self.assertEqual((len(j2["exposures"]), j2["has_more"]), (1, False))
        for bad in ["", "PLAIN", "x", "plain,wren", "Wren"]:
            s, jj = get("/exposures?ecosystem=" + bad, OPS)
            self.assertEqual((s, err_code(jj)), (422, "validation_failed"), bad)
        # team scope still applies
        self.assertEqual(get("/exposures?ecosystem=heron", T1)[0], 200)
        self.assertEqual(expos(T2, "?ecosystem=heron")["exposures"], [])

    def test_V30_same_name_independent_advisories(self):
        release("libz", "1.0.0", 0, eco="wren"); release("libz", "1.0.0", 0, eco="crane")
        advisory("AW", "libz", [rng(None, "2.0.0")], eco="wren")
        scan("d1", [("crane", "libz", "1.0.0")], 1)
        self.assertEqual(expos()["exposures"], [])
        scan("d1", [("crane", "libz", "1.0.0"), ("wren", "libz", "1.0.0")], 2)
        e = expos()["exposures"]
        self.assertEqual([(x["ecosystem"], x["advisory_id"]) for x in e], [("wren", "AW")])
        # advisory published after the scan opens exposure on publication day, ecosystem-correct
        advisory("AC", "libz", [rng(None, "1.0.1")], eco="crane", day=3)
        e = expos()["exposures"]
        self.assertEqual(sorted((x["ecosystem"], x["advisory_id"], x["opened_day"]) for x in e), [("crane", "AC", 3), ("wren", "AW", 1) if False else ("wren", "AW", 2)])


if __name__ == "__main__":
    unittest.main()
