"""R1, R2: release `requires` (stage-3.md "Requirements"): validation table, record shape, 409/422/idempotency order.
Spec-first, black-box.  BASE_URL selects the service."""
import unittest

from lib import *

R = req


def fresh():
    reset()


class TestShape(unittest.TestCase):
    def setUp(self):
        fresh()

    def test_R2_requires_always_shown(self):
        r = release("libz", "1.0.0", 0)
        self.assertEqual(r.status, 201, r)
        rel = r.body["release"]
        self.assertEqual(rel["requires"], [])
        self.assertEqual(rel["package"], "libz")
        self.assertEqual(rel["version"], "1.0.0")
        self.assertEqual(rel["day"], 0)
        self.assertEqual(rel["ecosystem"], "plain")
        r = release("libz", "1.1.0", 0, requires=[])
        self.assertEqual((r.status, r.body["release"]["requires"]), (201, []))

    def test_R2_requires_kept_as_published(self):
        rq = [R("zlib", "1.2.0", "2.0.0"), R("aaa", None, None), R("mmm", None, "9.0.0"), R("nnn", "0.0.1", None)]
        r = release("app", "2.1.0", 3, requires=rq)
        self.assertEqual(r.status, 201, r)
        self.assertEqual(r.body["release"]["requires"], rq)  # order and null bounds kept
        self.assertEqual(r.body["release"]["day"], 3)

    def test_R2_ten_requirements_allowed_and_unreleased_package_ok(self):
        rq = [R(f"dep{i}", "1.0.0", "2.0.0") for i in range(10)]
        r = release("app", "1.0.0", 0, requires=rq)
        self.assertEqual(r.status, 201, r)
        self.assertEqual(len(r.body["release"]["requires"]), 10)

    def test_R2_text_as_written_in_release_ecosystem(self):
        r = release("app", "1.0", 0, eco="heron", requires=[R("lib", "1.9", "2.0.post1")])
        self.assertEqual(r.status, 201, r)
        self.assertEqual(r.body["release"]["requires"], [R("lib", "1.9", "2.0.post1")])
        self.assertEqual(r.body["release"]["ecosystem"], "heron")
        r = release("app", "1.0.0", 0, eco="wren", requires=[R("lib", "1.0.0-rc.1+b5", "1.0.0")])
        self.assertEqual(r.status, 201, r)
        self.assertEqual(r.body["release"]["requires"], [R("lib", "1.0.0-rc.1+b5", "1.0.0")])
        r = release("app", "1.0", 0, eco="crane", requires=[R("lib", "1:1.2~rc1-1", "2:0.1")])
        self.assertEqual(r.status, 201, r)
        self.assertEqual(r.body["release"]["requires"], [R("lib", "1:1.2~rc1-1", "2:0.1")])

    def test_R1_each_ecosystem_with_own_syntax(self):
        # a wren pre-release bound is valid for wren and invalid for plain
        self.assertEqual(release("a1", "1.0.0", 0, eco="wren", requires=[R("lib", "1.0.0-rc.1", None)]).status, 201)
        self.assertEqual(release("a2", "1.0.0", 0, eco="plain", requires=[R("lib", "1.0.0-rc.1", None)]).status, 422)
        # heron "1.0" valid for heron, invalid for plain/wren
        self.assertEqual(release("a3", "1.0", 0, eco="heron", requires=[R("lib", "1.0", None)]).status, 201)
        self.assertEqual(release("a4", "1.0.0", 0, eco="wren", requires=[R("lib", "1.0", None)]).status, 422)
        self.assertEqual(release("a5", "1.0.0", 0, requires=[R("lib", "1.0", None)]).status, 422)
        # crane epoch
        self.assertEqual(release("a6", "1.0", 0, eco="crane", requires=[R("lib", "1:2", None)]).status, 201)
        self.assertEqual(release("a7", "1.0.0", 0, requires=[R("lib", "1:2", None)]).status, 422)


class TestInvalid(unittest.TestCase):
    def setUp(self):
        fresh()

    def bad(self, requires, eco=None, name="app", ver="1.0.0", why=""):
        fresh()
        b = {"package": name, "version": ver, "day": 0, "requires": requires}
        if eco:
            b["ecosystem"] = eco
        r = post("/releases", b, FEED)   # sends `requires` even when it is null
        self.assertEqual((r.status, r.code), (422, "validation_failed"), (why, requires, r))
        # a refused release is not recorded
        ok = release(name, ver, 0, eco=eco)
        self.assertEqual(ok.status, 201, (why, ok))
        fresh()

    def test_R1_wrong_types(self):
        for v in (None, {}, "x", 1, True, [None], [1], ["libz"], [[]], {"package": "a", "range": {}}):
            with self.subTest(requires=v):
                self.bad(v, why="type")

    def test_R1_too_many(self):
        self.bad([R(f"dep{i}") for i in range(11)], why="11 entries")
        self.bad([R(f"dep{i}") for i in range(300)], why="300 entries")

    def test_R1_entry_shape(self):
        rg = {"introduced": None, "fixed": None}
        self.bad([{"package": "libz"}], why="range missing")
        self.bad([{"range": rg}], why="package missing")
        self.bad([{"package": "libz", "range": rg, "extra": 1}], why="unknown field in entry")
        self.bad([{"package": "libz", "range": rg, "ecosystem": "plain"}], why="ecosystem in entry")
        self.bad([{"package": "libz", "range": {"introduced": None}}], why="fixed missing")
        self.bad([{"package": "libz", "range": {"fixed": None}}], why="introduced missing")
        self.bad([{"package": "libz", "range": {"introduced": None, "fixed": None, "x": 1}}], why="unknown field in range")
        self.bad([{"package": "libz", "range": None}], why="range null")
        self.bad([{"package": "libz", "range": []}], why="range list")
        self.bad([{"package": "libz", "range": "1.0.0"}], why="range str")
        self.bad([{"package": None, "range": rg}], why="package null")
        self.bad([{"package": 5, "range": rg}], why="package int")

    def test_R1_package_names(self):
        for n in ("", "Libz", "-lib", "li b", "lib/z", "a" * 65, "lib_z", "libé"):
            self.bad([R(n)], why=f"name {n!r}")
        ok = release("app", "1.0.0", 0, requires=[R("a" * 64)])
        self.assertEqual(ok.status, 201, ok)
        ok = release("app", "1.1.0", 0, requires=[R("0lib-z9")])
        self.assertEqual(ok.status, 201, ok)

    def test_R1_self_and_duplicates(self):
        self.bad([R("app")], why="self")
        self.bad([R("lib"), R("app")], why="self among others")
        self.bad([R("lib", "1.0.0", "2.0.0"), R("lib", "3.0.0", "4.0.0")], why="same package twice")
        self.bad([R("lib"), R("other"), R("lib")], why="same package twice, apart")
        # same name in the release's own package only counts in its ecosystem: other pkg named like us is fine
        r = release("lib", "1.0.0", 0, eco="wren", requires=[R("app")])
        self.assertEqual(r.status, 201, r)

    def test_R1_bounds(self):
        self.bad([R("lib", "2.0.0", "1.0.0")], why="introduced newer than fixed")
        self.bad([R("lib", "1.0.0", "1.0.0")], why="introduced == fixed")
        self.bad([R("lib", "1.0", "2.0.0")], why="not a plain version")
        self.bad([R("lib", "1.0.0", "01.0.0")], why="leading zero")
        self.bad([R("lib", "1.0.0", "2.0.0.0")], why="4 components")
        self.bad([R("lib", 1, None)], why="int bound")
        self.bad([R("lib", "", None)], why="empty bound")
        self.bad([R("lib", None, "1.0.0-rc")], why="pre-release in plain")
        self.bad([R("lib", "1.0.0", "2.0.0"), R("x", "9", None)], why="second entry invalid")
        self.bad([R("lib", "1.0", "1.0.0")], eco="heron", name="app", ver="1.0", why="heron: introduced same class as fixed")
        self.bad([R("lib", "1.0.post1", "1.0")], eco="heron", name="app", ver="1.0", why="heron: post after release")
        self.bad([R("lib", "1.0.0+a", "1.0.0+b")], eco="wren", why="wren: build metadata ignored -> same version")
        self.bad([R("lib", "1.0.0", "1.0.0-rc.1")], eco="wren", why="wren: pre-release is older than release")
        self.bad([R("lib", "1.0.0", "x" * 70)], why="too long")
        self.bad([R("lib", "1" * 10 + ".0.0", None)], why="10 digit number")
        # valid counterparts in a class where order differs per ecosystem
        r = release("a1", "1.0.0", 0, eco="wren", requires=[R("lib", "1.0.0-rc.1", "1.0.0")])
        self.assertEqual(r.status, 201, r)
        r = release("a2", "1.0", 0, eco="heron", requires=[R("lib", "1.0.dev1", "1.0")])
        self.assertEqual(r.status, 201, r)
        r = release("a3", "1.0", 0, eco="crane", requires=[R("lib", "1.0~rc1", "1.0")])
        self.assertEqual(r.status, 201, r)

    def test_R1_null_and_nonlist_bounds_for_unbounded_ranges_valid(self):
        r = release("a", "1.0.0", 0, requires=[R("lib", None, None)])
        self.assertEqual(r.status, 201, r)


class TestOrderAndIdempotency(unittest.TestCase):
    def setUp(self):
        fresh()

    def test_requires_validated_before_already_released(self):
        self.assertEqual(release("app", "1.0.0", 0).status, 201)
        r = release("app", "1.0.0", 0, requires=[R("app")])
        self.assertEqual((r.status, r.code), (422, "validation_failed"), r)
        r = release("app", "1.0.0", 0, requires=[R("lib", "1.0.0", "2.0.0")])
        self.assertEqual((r.status, r.code), (409, "already_released"), r)
        r = release("app", "1.0.0", 0, requires=[])
        self.assertEqual((r.status, r.code), (409, "already_released"), r)

    def test_already_released_by_same_version_class_whatever_requires_say(self):
        self.assertEqual(release("app", "1.0", 0, eco="heron", requires=[R("x")]).status, 201)
        r = release("app", "1.0.0", 0, eco="heron", requires=[R("y")])
        self.assertEqual((r.status, r.code), (409, "already_released"), r)
        r = release("app", "0!1.0.0.0", 0, eco="heron")
        self.assertEqual((r.status, r.code), (409, "already_released"), r)

    def test_422_before_stale_time_and_auth_first(self):
        self.assertEqual(release("app", "1.0.0", 5).status, 201)
        r = release("app2", "1.0.0", 1, requires=[R("app2")])
        self.assertEqual((r.status, r.code), (422, "validation_failed"), r)
        r = release("app2", "1.0.0", 1, requires=[R("lib")])
        self.assertEqual((r.status, r.code), (409, "stale_time"), r)
        r = release("app2", "1.0.0", 5, requires=[R("app2")], token="nope")
        self.assertEqual((r.status, r.code), (401, "unauthenticated"), r)
        r = release("app2", "1.0.0", 5, requires=[R("app2")], token=OPS)
        self.assertEqual((r.status, r.code), (403, "forbidden"), r)

    def test_idempotent_repeat_and_key_reuse(self):
        rq = [R("lib", "1.0.0", "2.0.0")]
        k = fresh_key()
        r1 = release("app", "1.0.0", 0, requires=rq, key=k)
        r2 = release("app", "1.0.0", 0, requires=rq, key=k)
        self.assertEqual((r1.status, r1.raw), (r2.status, r2.raw))
        self.assertEqual(r1.status, 201)
        r3 = release("app", "1.0.0", 0, requires=[R("lib", "1.0.0", "2.0.1")], key=k)
        self.assertEqual((r3.status, r3.code), (409, "idempotency_key_reuse"), r3)
        r4 = release("app", "1.0.0", 0, key=k)
        self.assertEqual((r4.status, r4.code), (409, "idempotency_key_reuse"), r4)
        # refusal replays too
        k2 = fresh_key()
        a = release("app", "1.0.0", 0, requires=rq, key=k2)
        self.assertEqual(a.code, "already_released")
        b = release("app", "1.0.0", 0, requires=rq, key=k2)
        self.assertEqual((a.status, a.raw), (b.status, b.raw))

    def test_unknown_top_level_field_still_422(self):
        r = post("/releases", {"package": "a", "version": "1.0.0", "day": 0, "require": []}, FEED)
        self.assertEqual(r.status, 422, r)

    def test_requires_in_export_import_roundtrip(self):
        rq = [R("lib", "1.0.0", "2.0.0"), R("zz")]
        self.assertEqual(release("app", "1.0.0", 1, requires=rq).status, 201)
        self.assertEqual(release("app", "1.1.0", 1).status, 201)
        doc = call("GET", "/_test/export")
        self.assertEqual(doc.status, 200)
        reset(base_reset(feed_token="zzz"))
        r = call("POST", "/_test/import", raw_body=doc.raw)
        self.assertEqual(r.status, 204, r)
        # the release is still released, requires shown by replay with the original key semantic: a repeat is a 409
        r = release("app", "1.0.0", 1, requires=[R("zz")])
        self.assertEqual((r.status, r.code), (409, "already_released"), r)


if __name__ == "__main__":
    unittest.main()
