"""R5/R6/R7: per-ecosystem version syntax, total order, same-version equivalence, as-written text. (stage-2.md "Versions")

Order is observed through the public API only: advisory ranges + scans + exposures.
"""
import itertools
import unittest

from lib import *

VALID = {
    "plain": ["0.0.0", "1.2.3", "999999999.999999999.999999999", "10.0.0"],
    "wren": ["1.4.0", "1.4.0-rc.2", "1.4.0+exp.7", "1.4.0-rc.2+exp.7", "0.0.0", "1.0.0-0", "1.0.0-a-b", "1.0.0--",
             "1.0.0-0a", "1.0.0-00a", "1.0.0+007", "1.0.0+-", "1.0.0-rc.1.2.3", "1.0.0-" + "a" * 58],
    "heron": ["2.0", "1.4.2", "1!0.3", "2.0rc1", "2.0.post3", "3.1.dev0", "1", "0", "1.2.3.4.5", "0!1", "1.0a0",
              "1.0b5", "1.0.post0", "1.0.dev0", "999999999!1", "1.0.0.0.0rc999999999"],
    "crane": ["1.2", "1.2-3", "2:0.9~rc1-1", "1.10+dfsg.1", "0", "1", "1.02", "1.2-0", "0:1", "1~", "1.0~~", "1a",
              "1.2-abc", "1.2-+", "1.2-~", "1.2-007", "1.007", "999999999:1", "1.2-.", "1.+.~"],
}
INVALID = {
    "plain": ["1.2", "1.2.3.4", "01.2.3", "1.02.3", "1.2.03", "1.2.3-rc1", "1.2.x", " 1.2.3", "1.2.3 ", "",
              "1000000000.0.0", "+1.2.3", "1.2.3\n", "v1.2.3", "1.2.3+b", "\u0661.2.3", "-1.2.3", "1..3"],
    "wren": ["1.0.0-", "1.0.0+", "1.0.0-rc..1", "1.0.0-01", "1.0.0-1000000000", "1.0.0-rc_1", "1.0.0-rc.", "1.0",
             "01.0.0", "1.0.0-rc+", "1.0.0+a..b", "1.0.0-rc.01", "1.0.0+exp+2", "v1.0.0", "1.0.0-rc.1.", "1.0.0 ",
             "1.0.0-" + "a" * 59, "1.0.0+a.", "1.0.0-rc\u00e9", "1.0.0-.rc"],
    "heron": ["1.2.3.4.5.6", "1!", "!1", "1!2!3", "2.0rc", "2.0.post", "2.0.dev", "2.0-rc1", "2.0rc1.post1", "2.0.rc1",
              "2.0post1", "2.0a1b2", "01.0", "1.01", "1.0.", ".1", "1..0", "2.0c1", "1.0RC1", "1e0", "01!1", "1!01",
              "1.0.post01", "1.0a-1", "1.0+local", "", "1.0 ", "1.0a01", "1000000000.0", "1.0.0.0.0.0a1", "1.0.Post1"],
    "crane": ["", "a1", ":1", "1:", "1:2:3", "1.2-", "1.2-3-4", "01:1", "1.2_3", "1.2 ", "1000000000", "1.2-1000000000",
              "x:1.2", "1.2-a_b", "-1", "1.2-3\n", "1:-1", "1.2~-", "1000000000:1", "1.1000000000", "~1", ".1", "1.2/3",
              "1.2\u00e9"],
}
LONG = {  # 64 chars valid, 65 invalid (each ecosystem's own syntax)
    "plain": None,
    "wren": ("1.0.0-" + "a" * 58, "1.0.0-" + "a" * 59),
    "heron": None,
    "crane": ("1." + "a" * 62, "1." + "a" * 63),
}
# ordered ascending, pairwise distinct classes (derived by hand from the spec's rules)
ORDER = {
    "plain": ["0.0.0", "0.0.9", "0.1.0", "0.9.0", "1.0.0", "1.2.9", "1.10.0", "2.0.0", "10.0.0", "10.0.1", "100.0.0"],
    "wren": ["0.9.0", "1.0.0-A", "1.0.0-a", "1.0.0-a-", "1.0.0-alpha", "1.0.0-alpha.beta", "1.0.0-alpha.1",
             "1.0.0-alpha.1.a", "1.0.0-alpha.10", "1.0.0-beta", "1.0.0-rc.1", "1.0.0-0", "1.0.0-1", "1.0.0-9",
             "1.0.0-10", "1.0.0", "1.0.1-0", "1.0.1", "1.1.0", "2.0.0"],
    "heron": ["0.9", "1.0.dev0", "1.0.dev5", "1.0a0", "1.0a3", "1.0b0", "1.0rc0", "1.0rc2", "1.0", "1.0.post0",
              "1.0.post1", "1.0.0.1.dev0", "1.0.0.1", "1.0.1.dev0", "1.0.1", "1.1", "1.10", "2.0", "1!0.1", "1!0.2",
              "2!0.0"],
    "crane": ["0:0.9", "1.0~~", "1.0~rc1", "1.0~rc2", "1.0", "1.0-1", "1.0-2", "1.0-10", "1.0a", "1.0b", "1.0.0~1",
              "1.0.", "1.0.1", "1.0+", "1.0+dfsg", "1.1", "1.2", "1.10", "1.10a", "1.10.", "2.0",
              "1:0.1", "1:0.1-1", "2:0.0"],
}
# groups of different texts that are the SAME version
SAME = {
    "plain": [],
    "wren": [["1.0.0", "1.0.0+a", "1.0.0+b.2", "1.0.0+007"], ["1.0.0-rc.1", "1.0.0-rc.1+x", "1.0.0-rc.1+y.z"]],
    "heron": [["1.0", "1.0.0", "0!1.0", "1.0.0.0.0", "0!1.0.0"], ["1.0rc1", "1.0.0rc1", "0!1.0.0.0rc1"],
              ["1.0.post0", "1.0.0.post0"], ["1.0.dev0", "1.0.0.dev0"], ["3", "3.0", "0!3.0.0"]],
    "crane": [["1.2", "1.2-0", "0:1.2", "1.02", "1.2-00", "0:1.02-0"], ["1.0", "1.00", "1.000-000"],
              ["1.2-3", "1.2-03", "0:1.02-3"], ["0", "0:0", "00", "0-0"], ["1.0.", "1.0.0", "1.0.00", "1.0.-0"]],
}
DIFFERENT_BUT_LOOK_SAME = {
    "crane": [("1.2", "1.2.0"), ("1.2", "1.2a"), ("1.0", "1.0~"), ("1.2-0", "1.2-0.0")],
    "wren": [("1.0.0-1", "1.0.0-01x"), ("1.0.0-rc", "1.0.0-rc.0")],
    "heron": [("1.0", "1.0.post0"), ("1.0", "1.0.dev0"), ("1.0", "1!1.0")],
}


class TestOracleSelf(unittest.TestCase):
    """Sanity of the oracle against the spec's own examples (so a service mismatch is not an oracle bug)."""

    def test_valid_invalid_vectors_consistent_with_oracle(self):
        for eco in ECOS:
            for v in VALID[eco]:
                self.assertIsNotNone(parse(eco, v), (eco, v))
            for v in INVALID[eco]:
                self.assertIsNone(parse(eco, v), (eco, v))

    def test_order_lists_are_strictly_ascending(self):
        for eco in ECOS:
            for a, b in zip(ORDER[eco], ORDER[eco][1:]):
                self.assertEqual(cmp(eco, a, b), -1, (eco, a, b))
            for g in SAME[eco]:
                for a, b in itertools.combinations(g, 2):
                    self.assertEqual(cmp(eco, a, b), 0, (eco, a, b))
            for a, b in DIFFERENT_BUT_LOOK_SAME.get(eco, []):
                self.assertNotEqual(cmp(eco, a, b), 0, (eco, a, b))


class TestSyntax(unittest.TestCase):
    """R5: any text that is not a version of the package's ecosystem is 422; valid is accepted."""

    @classmethod
    def setUpClass(cls):
        reset()

    def test_release_syntax_per_ecosystem(self):
        n = 0
        for eco in ECOS:
            for v in VALID[eco]:
                n += 1
                r = release(f"ok{n}", v, 0, eco=eco)
                self.assertEqual(r.status, 201, (eco, v, r))
                self.assertEqual(r.body["release"]["version"], v)
            for v in INVALID[eco]:
                n += 1
                r = release(f"bad{n}", v, 0, eco=eco)
                self.assertEqual((r.status, r.code), (422, "validation_failed"), (eco, v, r))

    def test_cross_ecosystem_text_is_not_valid(self):
        # a version of another ecosystem is not a version here
        n = 0
        for eco in ECOS:
            for other in ECOS:
                if other == eco:
                    continue
                for v in VALID[other]:
                    n += 1
                    r = release(f"cross{n}", v, 0, eco=eco)
                    ok = parse(eco, v) is not None
                    self.assertEqual(r.status, 201 if ok else 422, (eco, v, r))
                    if ok and r.status == 201:
                        # avoid leaving dup noise: nothing
                        pass

    def test_length_64(self):
        for eco, pair in LONG.items():
            if not pair:
                continue
            good, bad = pair
            self.assertEqual(len(good), 64)
            self.assertEqual(len(bad), 65)
            self.assertIsNotNone(parse(eco, good))
            self.assertEqual(release("long64", good, 0, eco=eco).status, 201, eco)
            r = release("long65", bad, 0, eco=eco)
            self.assertEqual((r.status, r.code), (422, "validation_failed"), (eco, r))
        # a syntactically valid but over-long plain/heron version
        r = release("longheron", "1" + ".0" * 40 + "rc1", 0, eco="heron")
        self.assertEqual(r.status, 422)
        v = "1!" + "0." * 30 + "0"
        self.assertLessEqual(len(v), 64)

    def test_non_string_versions(self):
        for eco in ECOS:
            for v in (None, 1, 1.5, True, [], {}, ["1.0.0"]):
                r = post("/releases", {"package": "nonstr", "version": v, "day": 0, "ecosystem": eco}, FEED)
                self.assertEqual((r.status, r.code), (422, "validation_failed"), (eco, v, r))

    def test_scan_range_yank_syntax(self):
        for eco in ECOS:
            reset()
            ok = VALID[eco][0]
            self.assertEqual(release("p", ok, 0, eco=eco).status, 201)
            for bad in INVALID[eco][:6]:
                r = scan("d1", 0, [(eco, "p", bad)])
                self.assertEqual((r.status, r.code), (422, "validation_failed"), (eco, bad, r))
                r = advisory("AX", "p", [{"introduced": bad, "fixed": None}], 10, 0, eco=eco)
                self.assertEqual((r.status, r.code), (422, "validation_failed"), (eco, bad, r))
                r = advisory("AX", "p", [{"introduced": None, "fixed": bad}], 10, 0, eco=eco)
                self.assertEqual((r.status, r.code), (422, "validation_failed"), (eco, bad, r))
                r = yank("p", bad, 0, eco=eco)
                self.assertEqual((r.status, r.code), (422, "validation_failed"), (eco, bad, r))

    def test_range_bounds_are_in_the_advisory_ecosystem(self):
        reset()
        # a wren-style bound in a plain advisory is invalid; a plain-style bound in a heron advisory is valid
        r = advisory("A1", "p", [{"introduced": "1.0.0-rc1", "fixed": None}], 10, 0)
        self.assertEqual(r.status, 422, r)
        r = advisory("A2", "p", [{"introduced": "1.0", "fixed": None}], 10, 0, eco="heron")
        self.assertEqual(r.status, 201, r)
        r = advisory("A3", "p", [{"introduced": "1.0", "fixed": None}], 10, 0, eco="plain")
        self.assertEqual(r.status, 422, r)
        r = advisory("A4", "p", [{"introduced": "1.0", "fixed": None}], 10, 0, eco="crane")
        self.assertEqual(r.status, 201, r)

    def test_introduced_older_than_fixed(self):
        for eco in ECOS:
            reset()
            vs = ORDER[eco]
            lo, hi = vs[2], vs[5]
            self.assertEqual(advisory("OK", "p", [{"introduced": lo, "fixed": hi}], 10, 0, eco=eco).status, 201, eco)
            r = advisory("BAD1", "p", [{"introduced": hi, "fixed": lo}], 10, 0, eco=eco)
            self.assertEqual((r.status, r.code), (422, "validation_failed"), (eco, r))
            r = advisory("BAD2", "p", [{"introduced": lo, "fixed": lo}], 10, 0, eco=eco)
            self.assertEqual(r.status, 422, (eco, r))
            for g in SAME[eco]:
                r = advisory("BAD3", "p", [{"introduced": g[0], "fixed": g[1]}], 10, 0, eco=eco)
                self.assertEqual(r.status, 422, ("same version bounds differently written", eco, g[:2], r))
            # one-sided and null/null are fine
            self.assertEqual(advisory("N1", "p", [{"introduced": None, "fixed": None}], 10, 0, eco=eco).status, 201)


class TestOrderViaRanges(unittest.TestCase):
    """R5: every pair order of ORDER[eco] is observed through ranges: v inside {introduced: null, fixed: b} iff v < b,
    and inside {introduced: b, fixed: null} iff v >= b."""

    def run_eco(self, eco):
        reset()
        vs = ORDER[eco]
        for v in vs:
            self.assertEqual(release("pk", v, 0, eco=eco).status, 201, (eco, v))
        for i, b in enumerate(vs):
            self.assertEqual(advisory(f"F{i:02d}", "pk", [{"introduced": None, "fixed": b}], 10, 0, eco=eco).status, 201)
            self.assertEqual(advisory(f"I{i:02d}", "pk", [{"introduced": b, "fixed": None}], 10, 0, eco=eco).status, 201)
        for a_i, a in enumerate(vs):
            r = scan("d1", 1, [(eco, "pk", a)])
            self.assertEqual(r.status, 200, r)
            got = {e["advisory_id"] for e in all_exposures(qs="?deployment_id=d1")}
            exp = set()
            for b_i, b in enumerate(vs):
                c = cmp(eco, a, b)
                if c < 0:
                    exp.add(f"F{b_i:02d}")
                if c >= 0:
                    exp.add(f"I{b_i:02d}")
            self.assertEqual(got, exp, (eco, a))

    def test_plain(self):
        self.run_eco("plain")

    def test_wren(self):
        self.run_eco("wren")

    def test_heron(self):
        self.run_eco("heron")

    def test_crane(self):
        self.run_eco("crane")

    def test_pairs_distinct_but_close_are_not_conflated(self):
        for eco, pairs in DIFFERENT_BUT_LOOK_SAME.items():
            for a, b in pairs:
                reset()
                self.assertEqual(release("pk", a, 0, eco=eco).status, 201, (eco, a))
                r = release("pk", b, 0, eco=eco)
                self.assertEqual(r.status, 201, ("distinct versions must both be releasable", eco, a, b, r))


class TestSameVersion(unittest.TestCase):
    """R6: 'same version' = neither is older, whatever the text. Applies to every rule about a released version."""

    def test_already_released_by_class(self):
        for eco in ECOS:
            for g in SAME[eco]:
                reset()
                self.assertEqual(release("pk", g[0], 0, eco=eco).status, 201)
                for other in g[1:]:
                    r = release("pk", other, 0, eco=eco)
                    self.assertEqual((r.status, r.code), (409, "already_released"), (eco, g[0], other, r))

    def test_scan_by_class_keeps_scan_text(self):
        for eco in ECOS:
            for g in SAME[eco]:
                reset()
                self.assertEqual(release("pk", g[0], 0, eco=eco).status, 201)
                for i, other in enumerate(g):
                    r = scan("d1", 1 + i, [(eco, "pk", other)])
                    self.assertEqual(r.status, 200, (eco, other, r))
                    pk = deployment("d1").body["deployment"]["packages"][0]
                    self.assertEqual((pk["ecosystem"], pk["package"], pk["version"]), (eco, "pk", other))

    def test_scan_unknown_release_by_class(self):
        for eco in ECOS:
            reset()
            vs = ORDER[eco]
            self.assertEqual(release("pk", vs[3], 0, eco=eco).status, 201)
            r = scan("d1", 1, [(eco, "pk", vs[4])])
            self.assertEqual((r.status, r.code), (409, "unknown_release"), (eco, r))

    def test_range_inclusion_uses_order_not_text(self):
        for eco in ("wren", "heron", "crane"):
            for g in SAME[eco]:
                reset()
                a, b = g[0], g[-1]
                self.assertEqual(release("pk", a, 0, eco=eco).status, 201)
                # fixed written differently from the running text: running version is NOT inside [.., fixed=same)
                self.assertEqual(advisory("F", "pk", [{"introduced": None, "fixed": b}], 10, 0, eco=eco).status, 201)
                # introduced = same version: running version IS inside
                self.assertEqual(advisory("I", "pk", [{"introduced": b, "fixed": None}], 10, 0, eco=eco).status, 201)
                self.assertEqual(scan("d1", 1, [(eco, "pk", a)]).status, 200)
                got = {e["advisory_id"] for e in all_exposures()}
                self.assertEqual(got, {"I"}, (eco, g))

    def test_yank_by_class_answers_as_released(self):
        for eco in ("wren", "heron", "crane"):
            for g in SAME[eco]:
                reset()
                self.assertEqual(release("pk", g[0], 0, eco=eco).status, 201)
                r = yank("pk", g[-1], 1, eco=eco)
                self.assertEqual(r.status, 200, (eco, g, r))
                self.assertEqual(r.body, {"yank": {"ecosystem": eco, "package": "pk", "version": g[0], "day": 1}})
                r = yank("pk", g[1], 2, eco=eco)
                self.assertEqual((r.status, r.code), (409, "already_yanked"), (eco, g, r))

    def test_records_keep_text_as_written(self):
        for eco in ("wren", "heron", "crane"):
            reset()
            g = SAME[eco][0]
            rel_text, scan_text, bound_text = g[0], g[-1], g[1]
            self.assertEqual(release("pk", rel_text, 0, eco=eco).status, 201)
            a = advisory("A1", "pk", [{"introduced": bound_text, "fixed": None}], 50, 0, eco=eco)
            self.assertEqual(a.status, 201)
            self.assertEqual(a.body["advisory"]["ranges"], [{"introduced": bound_text, "fixed": None}])
            got = call("GET", "/advisories/A1", token=OPS).body["advisory"]
            self.assertEqual(got["ranges"], [{"introduced": bound_text, "fixed": None}])
            self.assertEqual(got["ecosystem"], eco)
            self.assertEqual(scan("d1", 1, [(eco, "pk", scan_text)]).status, 200)
            ex = all_exposures()
            self.assertEqual([e["version"] for e in ex], [scan_text])
            self.assertEqual(deployment("d1").body["deployment"]["packages"][0]["version"], scan_text)
            # latest scan wins on text
            self.assertEqual(scan("d1", 2, [(eco, "pk", rel_text)]).status, 200)
            self.assertEqual([e["version"] for e in all_exposures()], [rel_text])

    def test_equal_text_variants_keep_one_exposure(self):
        # re-scan with the same version written differently: still the same exposure (opened_day / fix_by unchanged)
        reset()
        self.assertEqual(release("pk", "1.0", 0, eco="heron").status, 201)
        self.assertEqual(advisory("A1", "pk", [{"introduced": None, "fixed": None}], 50, 0, eco="heron").status, 201)
        self.assertEqual(scan("d1", 1, [("heron", "pk", "1.0")]).status, 200)
        e1 = all_exposures()
        self.assertEqual(scan("d1", 5, [("heron", "pk", "1.0.0")]).status, 200)
        e2 = all_exposures()
        self.assertEqual(len(e2), 1)
        self.assertEqual((e2[0]["opened_day"], e2[0]["fix_by"]), (e1[0]["opened_day"], e1[0]["fix_by"]))
        self.assertEqual(e2[0]["version"], "1.0.0")

    def test_text_survives_import_export(self):
        reset()
        self.assertEqual(release("pk", "1.0", 0, eco="heron").status, 201)
        self.assertEqual(release("pk", "1.0.0", 0, eco="heron").code, "already_released")
        self.assertEqual(advisory("A1", "pk", [{"introduced": "0!1.0.0", "fixed": None}], 50, 0, eco="heron").status, 201)
        self.assertEqual(scan("d1", 1, [("heron", "pk", "1.0.0.0")]).status, 200)
        before = (call("GET", "/advisories/A1", token=OPS).body, deployment("d1").body, all_exposures())
        doc = call("GET", "/_test/export").raw
        reset()
        self.assertEqual(call("POST", "/_test/import", raw_body=doc).status, 204)
        after = (call("GET", "/advisories/A1", token=OPS).body, deployment("d1").body, all_exposures())
        self.assertEqual(before, after)


class TestUnknownEcosystem(unittest.TestCase):
    BAD = ["PLAIN", "Plain", "", "npm", " plain", "plain ", None, 1, True, [], {}, ["plain"], "wren\n", "heron2", "\u0445"]

    @classmethod
    def setUpClass(cls):
        reset()
        release("pk", "1.0.0", 0)

    def test_release_advisory_scan_yank_filter(self):
        for e in self.BAD:
            r = post("/releases", {"package": "pe", "version": "1.0.0", "day": 0, "ecosystem": e}, FEED)
            self.assertEqual((r.status, r.code), (422, "validation_failed"), ("release", e, r))
            r = post("/advisories", {"advisory_id": "AE", "package": "pe", "ranges": [{"introduced": None, "fixed": None}],
                                     "severity": 1, "likelihood": 1, "day": 0, "ecosystem": e}, FEED)
            self.assertEqual((r.status, r.code), (422, "validation_failed"), ("advisory", e, r))
            r = post("/deployments/d1/scans", {"day": 0, "packages": [{"package": "pk", "version": "1.0.0", "ecosystem": e}]}, SCAN)
            self.assertEqual((r.status, r.code), (422, "validation_failed"), ("scan", e, r))
            r = post("/yanks", {"package": "pk", "version": "1.0.0", "day": 0, "ecosystem": e}, FEED)
            self.assertEqual((r.status, r.code), (422, "validation_failed"), ("yank", e, r))
        for q in ("", "=", "=PLAIN", "=npm", "=%20", "=plain,wren", "=wren%00"):
            r = exposures(OPS, "?ecosystem" + q)
            self.assertEqual((r.status, r.code), (422, "validation_failed"), ("filter", q, r))
        r = exposures(OPS, "?ecosystem=heron")
        self.assertEqual(r.status, 200)


if __name__ == "__main__":
    unittest.main()
