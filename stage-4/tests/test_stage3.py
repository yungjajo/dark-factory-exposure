"""Stage 3: `requires`, `via`, plan rules 3/4 (against a brute-force oracle written from the
spec's sentences), `as_of` (invariants I1/I2 over random histories), and the upgrade from a real
stage-2 service's export."""
import itertools
import json
import os
import random
import re
import subprocess
import sys
import tempfile
import time
import unittest

import plan_rules
from support import ROOT, Svc, TOK, free_port

ANY = {"introduced": None, "fixed": None}


def rng(lo=None, hi=None):
    return {"introduced": lo, "fixed": hi}


def req(pkg, lo=None, hi=None):
    return {"package": pkg, "range": rng(lo, hi)}


class Case(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.s = Svc().start()

    @classmethod
    def tearDownClass(cls):
        cls.s.stop()

    def setUp(self):
        self.s.reset()

    def err(self, resp, status, code):
        st, b = resp
        self.assertEqual(st, status, b)
        self.assertEqual(b["error"]["code"], code)

    def rel(self, pkg, ver, requires=None, eco=None, day=0, expect=201):
        body = {"package": pkg, "version": ver, "day": day}
        if eco is not None:
            body["ecosystem"] = eco
        if requires is not None:
            body["requires"] = requires
        st, b = self.s.post("feed", "/releases", body)
        self.assertEqual(st, expect, b)
        return b

    def adv(self, aid, pkg, ranges, sev=50, day=0, eco=None):
        body = {"advisory_id": aid, "package": pkg, "ranges": ranges, "severity": sev,
                "likelihood": 1, "day": day}
        if eco is not None:
            body["ecosystem"] = eco
        st, b = self.s.post("feed", "/advisories", body)
        self.assertEqual(st, 201, b)

    def scan(self, dep, pkgs, day, eco=None):
        st, b = self.s.post("scanner", "/deployments/%s/scans" % dep, {
            "day": day, "packages": [
                dict({"package": p, "version": v}, **({"ecosystem": eco} if eco else {}))
                for p, v in pkgs]})
        self.assertEqual(st, 200, b)
        return b

    def exposures(self, query="", who="ops"):
        st, b = self.s.get(who, "/exposures" + query)
        self.assertEqual(st, 200, b)
        return b["exposures"]

    def via(self, dep="d1"):
        return {(e["advisory_id"]): e["via"] for e in self.exposures("?deployment_id=" + dep)}


class TestRequiresValidation(Case):
    def test_release_record_shows_requires(self):
        b = self.rel("app", "1.0.0")
        self.assertEqual(b["release"]["requires"], [])
        reqs = [req("libz", "1.2.0", "2.0.0"), req("other", None, None)]
        b = self.rel("app", "2.0.0", reqs)
        self.assertEqual(b, {"release": {"ecosystem": "plain", "package": "app", "version": "2.0.0",
                                         "day": 0, "requires": reqs}})
        self.rel("app", "3.0.0", [])
        # "requires" is optional; the package it names need not be released
        st, doc = self.s.call("GET", "/_test/export")
        recs = {r["version"]: r["requires"] for r in doc["releases"]}
        self.assertEqual(recs, {"1.0.0": [], "2.0.0": reqs, "3.0.0": []})

    def test_422_table(self):
        good = rng("1.0.0", "2.0.0")
        bad = [
            None, "x", {}, [None], [1], [[]], [{"package": "libz"}], [{"range": good}],
            [{"package": "libz", "range": good, "extra": 1}],
            [{"package": "app", "range": good}],                       # its own package
            [req("libz", "1.0.0", "2.0.0"), req("libz", None, None)],  # twice
            [{"package": "Bad Name", "range": good}], [{"package": 5, "range": good}],
            [{"package": "libz", "range": None}], [{"package": "libz", "range": []}],
            [{"package": "libz", "range": {"introduced": "1.0.0"}}],
            [{"package": "libz", "range": {"introduced": "x", "fixed": None}}],
            [{"package": "libz", "range": {"introduced": "2.0.0", "fixed": "1.0.0"}}],
            [{"package": "libz", "range": {"introduced": "1.0.0", "fixed": "1.0.0"}}],
            [{"package": "libz", "range": {"introduced": None, "fixed": None, "x": 1}}],
            [req("p%d" % i) for i in range(11)],
        ]
        for i, r in enumerate(bad):
            st, b = self.s.post("feed", "/releases", {"package": "app", "version": "1.0.0", "day": 0,
                                                      "requires": r})
            self.assertEqual((st, b["error"]["code"]), (422, "validation_failed"), (i, r))
        # none of it was released
        self.rel("app", "1.0.0")
        # ten entries are fine
        self.rel("app", "1.1.0", [req("p%d" % i) for i in range(10)])

    def test_bounds_follow_the_releases_ecosystem(self):
        # heron "1.0" = "1.0.0"; wren needs MAJOR.MINOR.PATCH; plain does not take pre-releases
        self.rel("app", "1.0", [req("libz", "1.0", "2.0.post1")], eco="heron")
        self.rel("app", "1.0.0", [req("libz", "1.0", None)], eco="wren", expect=422)
        self.rel("app", "1.0.0", [req("libz", "1.0.0-rc.1", "1.0.0")], eco="wren")
        self.rel("app", "1.0.0", [req("libz", "1.0.0-rc.1", None)], expect=422)
        self.rel("app", "1.2", [req("libz", "1.0", "1:2.0~rc1-1")], eco="crane")

    def test_already_released_is_by_same_version_whatever_requires_say(self):
        self.rel("app", "1.0", eco="heron")
        self.rel("app", "1.0.0", [req("libz")], eco="heron", expect=409)
        self.rel("app", "1.0.0", [req("libz", "x")], eco="heron", expect=422)   # 422 before 409
        st, b = self.s.call("GET", "/_test/export")
        self.assertEqual([r["requires"] for r in b["releases"]], [[]])

    def test_requires_survives_restart_and_export_import(self):
        reqs = [req("libz", "1.2.0", "2.0.0")]
        self.rel("app", "2.1.0", reqs, day=3)
        self.s.restart()
        st, doc = self.s.call("GET", "/_test/export")
        self.assertEqual(doc["releases"][0]["requires"], reqs)
        self.assertEqual(self.s.call("POST", "/_test/import", doc)[0], 204)
        self.assertEqual(self.s.call("GET", "/_test/export")[1]["releases"][0]["requires"], reqs)
        # the same release again is a repeat whose first answer is returned
        st, b = self.s.call("POST", "/releases", {"package": "app", "version": "2.1.0", "day": 3,
                                                  "requires": reqs}, token=TOK["feed"], key="rr")
        self.assertEqual(st, 409)

    def test_idempotent_replay_includes_requires(self):
        body = {"package": "app", "version": "1.0.0", "day": 0, "requires": [req("libz")]}
        a = self.s.call("POST", "/releases", body, token=TOK["feed"], key="k1")
        b = self.s.call("POST", "/releases", body, token=TOK["feed"], key="k1")
        self.assertEqual(a, b)
        self.assertEqual(a[0], 201)
        body2 = dict(body, requires=[req("libz2")])
        self.err(self.s.call("POST", "/releases", body2, token=TOK["feed"], key="k1"), 409,
                 "idempotency_key_reuse")


class TestVia(Case):
    def setUp(self):
        self.s.reset(deployments=[
            {"deployment_id": "d1", "team_id": "t1", "criticality": 3, "windows": [0, 1, 2, 3, 4, 5, 6]},
            {"deployment_id": "d2", "team_id": "t2", "criticality": 1, "windows": [1]}])

    def test_the_spec_example(self):
        for p in ("libz",):
            self.rel(p, "1.4.0")
        self.rel("api", "1.0.0", [req("libz", "1.0.0", "2.0.0")])
        self.rel("worker", "1.0.0", [req("libz", None, None)])
        self.adv("A1", "libz", [rng(None, "2.0.0")])
        self.scan("d1", [("libz", "1.4.0"), ("api", "1.0.0"), ("worker", "1.0.0")], 1)
        e = self.exposures()[0]
        self.assertEqual(e["via"], ["api", "worker"])
        self.assertEqual([k for k in e], ["deployment_id", "advisory_id", "ecosystem", "package",
                                          "version", "via", "opened_day", "fix_by", "exploited",
                                          "overdue", "accepted_until"])

    def test_top_level_itself_chain_diamond(self):
        for p in ("a", "b", "c", "d", "lone"):
            self.rel(p, "1.0.0")
        self.rel("a", "1.0.1", [req("b"), req("c")])
        self.rel("b", "1.0.1", [req("d")])
        self.rel("c", "1.0.1", [req("d")])
        self.adv("AD", "d", [ANY])
        self.adv("AB", "b", [ANY])
        self.adv("AL", "lone", [ANY])
        self.adv("AA", "a", [ANY])
        self.scan("d1", [("a", "1.0.1"), ("b", "1.0.1"), ("c", "1.0.1"), ("d", "1.0.0"),
                         ("lone", "1.0.0")], 1)
        self.assertEqual(self.via(), {"AA": ["a"], "AB": ["a"], "AD": ["a"], "AL": ["lone"]})
        # a second top-level package reaching the same one, sorted by name
        self.rel("e", "1.0.0", [req("d")], day=1)
        self.rel("0e", "1.0.0", [req("d")], day=1)
        self.scan("d1", [("a", "1.0.1"), ("b", "1.0.1"), ("c", "1.0.1"), ("d", "1.0.0"),
                         ("e", "1.0.0"), ("0e", "1.0.0")], 2)
        self.assertEqual(self.via(), {"AA": ["a"], "AB": ["a"], "AD": ["0e", "a", "e"]})

    def test_requirement_need_not_hold_and_absent_packages_are_ignored(self):
        self.rel("app", "1.0.0", [req("libz", "5.0.0", None), req("ghost")])
        self.rel("libz", "1.0.0")
        self.adv("A1", "libz", [ANY])
        self.scan("d1", [("app", "1.0.0"), ("libz", "1.0.0")], 1)     # the range is not met: still an edge
        self.assertEqual(self.via(), {"A1": ["app"]})

    def test_cycle(self):
        self.rel("x", "1.0.0", [req("y")])
        self.rel("y", "1.0.0", [req("x")])
        self.rel("top", "1.0.0", [req("x")])
        self.adv("AX", "x", [ANY])
        self.adv("AY", "y", [ANY])
        self.scan("d1", [("x", "1.0.0"), ("y", "1.0.0")], 1)
        self.assertEqual(self.via(), {"AX": [], "AY": []})            # nothing outside requires them
        self.scan("d1", [("x", "1.0.0"), ("y", "1.0.0"), ("top", "1.0.0")], 2)
        self.assertEqual(self.via(), {"AX": ["top"], "AY": ["top"]})

    def test_follows_the_version_run_and_the_latest_scan(self):
        self.rel("app", "1.0.0")
        self.rel("app", "2.0.0", [req("libz")])
        self.rel("libz", "1.0.0")
        self.adv("A1", "libz", [ANY])
        self.scan("d1", [("app", "1.0.0"), ("libz", "1.0.0")], 1)
        self.assertEqual(self.via(), {"A1": ["libz"]})
        self.scan("d1", [("app", "2.0.0"), ("libz", "1.0.0")], 2)     # same exposure, new version of app
        self.assertEqual(self.via(), {"A1": ["app"]})
        self.scan("d1", [("libz", "1.0.0")], 3)
        self.assertEqual(self.via(), {"A1": ["libz"]})
        self.scan("d1", [], 4)
        self.assertEqual(self.exposures(), [])

    def test_same_names_in_other_ecosystems_are_other_packages(self):
        self.rel("libz", "1.0.0", eco="crane")
        self.rel("app", "1.0.0", [req("libz")], eco="heron")
        self.rel("libz", "1.0.0", eco="heron")
        self.adv("A1", "libz", [ANY], eco="crane")
        self.adv("A2", "libz", [ANY], eco="heron")
        st, b = self.s.post("scanner", "/deployments/d1/scans", {"day": 1, "packages": [
            {"ecosystem": "crane", "package": "libz", "version": "1.0.0"},
            {"ecosystem": "heron", "package": "app", "version": "1.0.0"},
            {"ecosystem": "heron", "package": "libz", "version": "1.0.0"}]})
        self.assertEqual(st, 200, b)
        self.assertEqual(self.via(), {"A1": ["libz"], "A2": ["app"]})

    def test_team_and_paging_carry_via(self):
        self.rel("libz", "1.0.0")
        self.rel("app", "1.0.0", [req("libz")])
        self.adv("A1", "libz", [ANY])
        self.adv("A2", "libz", [ANY])
        self.scan("d1", [("app", "1.0.0"), ("libz", "1.0.0")], 1)
        rows = self.exposures("?limit=1&after=d1/A1", who="t1")
        self.assertEqual([(r["advisory_id"], r["via"]) for r in rows], [("A2", ["app"])])


# --------------------------------------------------------------------------------------
# Plans: rule 3's new sentence, rule 4, and the starting policy
# --------------------------------------------------------------------------------------
class TestPlansRules(Case):
    def setUp(self):
        self.s.reset(deployments=[
            {"deployment_id": "d1", "team_id": "t1", "criticality": 3, "windows": [0, 1, 2, 3, 4, 5, 6]},
            {"deployment_id": "d2", "team_id": "t2", "criticality": 1, "windows": [0, 1, 2, 3, 4, 5, 6]}])

    def plan(self, day, slots):
        st, b = self.s.post("ops", "/plans", {"day": day, "slots": slots})
        self.assertEqual(st, 201, b)
        return sorted((u["deployment_id"], u["package"], u["version"]) for u in b["plan"]["upgrades"])

    def spec_example(self):
        self.rel("libz", "1.0.0")
        self.rel("libz", "1.1.0")
        self.rel("libz", "2.0.0")
        self.rel("api", "1.0.0", [req("libz", None, "1.1.0")])
        self.rel("worker", "1.0.0", [req("libz", None, "1.1.0")])
        self.rel("api", "2.0.0", [req("libz", "1.1.0", None)])
        self.rel("worker", "2.0.0", [req("libz", "1.1.0", "2.0.0")])
        self.adv("A1", "libz", [rng(None, "1.1.0")])
        self.scan("d1", [("libz", "1.0.0"), ("api", "1.0.0"), ("worker", "1.0.0")], 1)

    def test_spec_example_three_slots(self):
        self.spec_example()
        self.assertEqual(self.plan(2, 3), [("d1", "api", "2.0.0"), ("d1", "libz", "1.1.0"),
                                           ("d1", "worker", "2.0.0")])

    def test_spec_example_four_slots_same_plan_never_libz_2(self):
        self.spec_example()
        self.assertEqual(self.plan(2, 9), [("d1", "api", "2.0.0"), ("d1", "libz", "1.1.0"),
                                           ("d1", "worker", "2.0.0")])

    def test_spec_example_two_slots_may_stay_open(self):
        self.spec_example()
        self.assertEqual(self.plan(2, 2), [])

    def test_rule_3_requirement_on_an_upgraded_package(self):
        # libz alone cannot move: worker 1.0.0 needs libz < 1.1.0
        self.rel("libz", "1.0.0")
        self.rel("libz", "1.1.0")
        self.rel("worker", "1.0.0", [req("libz", None, "1.1.0")])
        self.adv("A1", "libz", [rng(None, "1.1.0")])
        self.scan("d1", [("libz", "1.0.0"), ("worker", "1.0.0")], 1)
        self.assertEqual(self.plan(2, 5), [])
        # a worker release that accepts it makes the pair possible
        self.rel("worker", "1.1.0", [req("libz", "1.1.0", None)], day=2)
        self.assertEqual(self.plan(3, 5), [("d1", "libz", "1.1.0"), ("d1", "worker", "1.1.0")])

    def test_rule_3_requirement_of_an_upgraded_package_must_hold(self):
        self.rel("libz", "1.0.0")
        self.rel("app", "1.0.0")
        self.rel("app", "1.1.0", [req("libz", "9.0.0", None)])    # needs a libz that is not there
        self.adv("A1", "app", [rng(None, "1.1.0")])
        self.scan("d1", [("libz", "1.0.0"), ("app", "1.0.0")], 1)
        self.assertEqual(self.plan(2, 5), [])
        self.rel("app", "1.2.0", [req("ghost", None, None)], day=2)  # a package it does not run
        self.assertEqual(self.plan(3, 5), [])

    def test_walk_prefers_a_single_upgrade_and_the_oldest_allowed_version(self):
        for v in ("1.0.0", "1.1.0", "1.2.0"):
            self.rel("libz", v)
        self.adv("A1", "libz", [rng(None, "1.1.0")])
        self.scan("d1", [("libz", "1.0.0")], 1)
        self.assertEqual(self.plan(2, 1), [("d1", "libz", "1.1.0")])

    def test_a_missing_set_is_not_remembered_across_scans_and_releases(self):
        # api 2.0.0 also needs `ghost`, which d1 does not run: no set closes A1 ...
        self.rel("libz", "1.0.0")
        self.rel("libz", "1.1.0")
        self.rel("ghost", "1.0.0")
        self.rel("api", "1.0.0", [req("libz", None, "1.1.0")])
        self.rel("api", "2.0.0", [req("libz", "1.1.0", None), req("ghost", "1.0.0", None)])
        self.adv("A1", "libz", [rng(None, "1.1.0")])
        self.scan("d1", [("libz", "1.0.0"), ("api", "1.0.0")], 1)
        self.assertEqual(self.plan(2, 50), [])
        self.assertEqual(self.plan(3, 50), [])           # (the second plan reuses the first one's answer)
        # ... until a scan shows that d1 runs it
        self.scan("d1", [("libz", "1.0.0"), ("api", "1.0.0"), ("ghost", "1.0.0")], 3)
        self.assertEqual(self.plan(4, 50), [("d1", "api", "2.0.0"), ("d1", "libz", "1.1.0")])

    def test_set_prefers_fewest_upgrades(self):
        # two ways to close A1: {libz 1.1.0, api 2.0.0} or {libz 1.1.0, api 3.0.0, extra 2.0.0}
        for v in ("1.0.0", "1.1.0"):
            self.rel("libz", v)
        self.rel("api", "1.0.0", [req("libz", None, "1.1.0")])
        self.rel("api", "2.0.0", [req("libz", "1.1.0", None)])
        self.adv("A1", "libz", [rng(None, "1.1.0")])
        self.scan("d1", [("libz", "1.0.0"), ("api", "1.0.0")], 1)
        self.assertEqual(self.plan(2, 3), [("d1", "api", "2.0.0"), ("d1", "libz", "1.1.0")])

    def test_frozen_or_out_of_window_deployment_gets_no_set(self):
        self.spec_example()
        st, b = self.s.post("ops", "/freezes", {"deployment_id": "d1", "from": 2, "until": 2, "day": 1})
        self.assertEqual(st, 201, b)
        self.assertEqual(self.plan(2, 9), [])

    def clients_instance(self, n, variants):
        """The reviewer's scale case: libz plus n clients, each of whose installed release
        refuses the fixed libz and each of whose newer releases accepts it."""
        self.rel("libz", "1.0.0")
        self.rel("libz", "1.1.0")
        self.adv("A1", "libz", [rng(None, "1.1.0")])
        names = ["c%02d" % i for i in range(n)]
        for c in names:
            self.rel(c, "1.0.0", [req("libz", None, "1.1.0")])
            for j in range(variants):
                hi = None if j % 2 == 0 else "3.0.0"
                self.rel(c, "2.%d.0" % j, [req("libz", "1.1.0", hi)])
        self.scan("d1", [("libz", "1.0.0")] + [(c, "1.0.0") for c in names], 1)
        return names

    def test_set_search_scales_with_the_number_of_clients(self):
        for n, variants in ((20, 2), (20, 3), (30, 4)):
            self.s.reset(deployments=[
                {"deployment_id": "d1", "team_id": "t1", "criticality": 3, "windows": [0, 1, 2, 3, 4, 5, 6]}])
            names = self.clients_instance(n, variants)
            t0 = time.time()
            got = self.plan(7, 1000)
            took = time.time() - t0
            self.assertEqual(got, sorted([("d1", "libz", "1.1.0")] + [("d1", c, "2.0.0") for c in names]),
                             (n, variants))
            self.assertLess(took, 1.0, (n, variants, took))

    def chain_instance(self, n, variants, depth):
        """libz <- clients <- apps (<- tools): closing libz moves every client, then every
        package above it.  Release variants differ only in upper bounds that no version of
        what they require can reach."""
        self.rel("libz", "1.0.0")
        self.rel("libz", "1.1.0")
        self.adv("A1", "libz", [rng(None, "1.1.0")])
        uppers = ["9.0.0", "8.0.0", "7.0.0"]
        have = [("libz", "1.0.0")]
        expect = [("d1", "libz", "1.1.0")]
        for i in range(n):
            below = "libz"
            for layer in range(depth):
                name = "%s%02d" % (("client", "app", "tool")[layer], i)
                if layer == 0:
                    self.rel(name, "1.0.0", [req(below, None, "1.1.0")])
                    for j in range(variants):
                        self.rel(name, "2.%d.0" % j, [req(below, "1.1.0", uppers[j % 3])])
                else:
                    self.rel(name, "1.0.0", [req(below, None, "2.0.0")])
                    for j in range(variants):
                        self.rel(name, "2.%d.0" % j, [req(below, "2.0.0", uppers[j % 3])])
                have.append((name, "1.0.0"))
                expect.append(("d1", name, "2.0.0"))
                below = name
        self.scan("d1", have, 1)
        return sorted(expect)

    def test_layered_sets_of_equivalent_variants_are_found_fast(self):
        for n, variants, depth in ((5, 3, 2), (12, 3, 2), (12, 2, 2), (5, 3, 3), (8, 2, 3)):
            self.s.reset(deployments=[
                {"deployment_id": "d1", "team_id": "t1", "criticality": 3, "windows": [0, 1, 2, 3, 4, 5, 6]}])
            expect = self.chain_instance(n, variants, depth)
            t0 = time.time()
            got = self.plan(7, 1000)
            took = time.time() - t0
            self.assertEqual(got, expect, (n, variants, depth))
            self.assertLess(took, 1.0, (n, variants, depth, took))

    def test_set_search_with_a_dead_end_client_still_finishes(self):
        # one client has no release that accepts the fixed libz: no set exists, the plan is empty
        self.s.reset(deployments=[
            {"deployment_id": "d1", "team_id": "t1", "criticality": 3, "windows": [0, 1, 2, 3, 4, 5, 6]}])
        names = self.clients_instance(25, 3)
        self.rel("stuck", "1.0.0", [req("libz", None, "1.1.0")], day=1)
        self.scan("d1", [("libz", "1.0.0"), ("stuck", "1.0.0")] + [(c, "1.0.0") for c in names], 2)
        t0 = time.time()
        self.assertEqual(self.plan(7, 1000), [])
        self.assertLess(time.time() - t0, 1.0)

    def test_shared_slots_count_in_sets(self):
        # wren upgrades of one package to one version share a slot, also across deployments
        for v in ("1.0.0", "1.1.0"):
            self.rel("libz", v, eco="wren")
        self.rel("api", "1.0.0", [req("libz", None, "1.1.0")], eco="wren")
        self.rel("api", "2.0.0", [req("libz", "1.1.0", None)], eco="wren")
        self.adv("A1", "libz", [rng(None, "1.1.0")], eco="wren", sev=95)
        for d in ("d1", "d2"):
            self.scan(d, [("libz", "1.0.0"), ("api", "1.0.0")], 1, eco="wren")
        # two slots: {libz 1.1.0, api 2.0.0} for both deployments take two slots
        self.assertEqual(self.plan(2, 2), [("d1", "api", "2.0.0"), ("d1", "libz", "1.1.0"),
                                           ("d2", "api", "2.0.0"), ("d2", "libz", "1.1.0")])


# --------------------------------------------------------------------------------------
# A brute-force oracle for the starting policy, written from the sentences of the spec.
# --------------------------------------------------------------------------------------
class Fleet(object):
    """Small instances: plain packages `pK` (and wren ones `wK`) with integer majors."""

    def __init__(self, rnd, big=False):
        self.rnd = rnd
        pool = ["p%d" % i for i in range(rnd.randint(5, 6) if big else rnd.randint(2, 4))]
        self.wren = {p for p in pool if rnd.random() < 0.4}
        self.pool = pool
        self.releases = {}       # pkg -> {major: {q: (lo, hi)}}
        for p in pool:
            vs = sorted(rnd.sample([1, 2, 3, 4], rnd.randint(2, 4)))
            self.releases[p] = {}
            for v in vs:
                reqs = {}
                same = [x for x in pool if x != p and (x in self.wren) == (p in self.wren)]
                for q in rnd.sample(same, rnd.randint(0, min(2, len(same)))):
                    if rnd.random() < 0.7:
                        lo = rnd.choice([None, 1, 2, 3])
                        hi = rnd.choice([None, 2, 3, 4, 5])
                        if lo is not None and hi is not None and lo >= hi:
                            hi = None
                        reqs[q] = (lo, hi)
                self.releases[p][v] = reqs
        self.yanked = set()
        for p in pool:
            for v in list(self.releases[p]):
                if rnd.random() < 0.1:
                    self.yanked.add((p, v))
        self.deps = {}
        for d in ("d1", "d2", "d3")[:rnd.randint(1, 3)]:
            run = {}
            for p in rnd.sample(pool, rnd.randint(len(pool) - 2, len(pool)) if big else rnd.randint(1, len(pool))):
                run[p] = rnd.choice(sorted(self.releases[p])[:2])
            self.deps[d] = {"crit": rnd.randint(1, 5), "run": run}
        self.advs = []
        for i in range(rnd.randint(2, 6) if big else rnd.randint(1, 4)):
            p = rnd.choice(pool)
            lo = rnd.choice([None, 1, 2])
            hi = rnd.choice([None, 2, 3, 4])
            if lo is not None and hi is not None and lo >= hi:
                hi = None
            self.advs.append({"id": "A%d" % i, "pkg": p, "lo": lo, "hi": hi,
                              "sev": rnd.choice([30, 60, 80, 95])})

    def ver(self, p, v):
        return "%d.0.0" % v

    def in_adv(self, a, v):
        return (a["lo"] is None or v >= a["lo"]) and (a["hi"] is None or v < a["hi"])

    def load(self, case):
        for p in self.pool:
            for v, reqs in sorted(self.releases[p].items()):
                rq = [req(q, None if lo is None else self.ver(q, lo), None if hi is None else self.ver(q, hi))
                      for q, (lo, hi) in sorted(reqs.items())]
                case.rel(p, self.ver(p, v), rq, eco="wren" if p in self.wren else None)
        for p, v in sorted(self.yanked):
            st, b = case.s.post("feed", "/yanks", {"package": p, "version": self.ver(p, v), "day": 0,
                                                   **({"ecosystem": "wren"} if p in self.wren else {})})
            assert st == 200, b
        for a in self.advs:
            case.adv(a["id"], a["pkg"], [rng(None if a["lo"] is None else self.ver(a["pkg"], a["lo"]),
                                             None if a["hi"] is None else self.ver(a["pkg"], a["hi"]))],
                     sev=a["sev"], eco="wren" if a["pkg"] in self.wren else None)
        for d, info in sorted(self.deps.items()):
            body = {"day": 1, "packages": [
                dict({"package": p, "version": self.ver(p, v)}, **({"ecosystem": "wren"} if p in self.wren else {}))
                for p, v in sorted(info["run"].items())]}
            st, b = case.s.post("scanner", "/deployments/%s/scans" % d, body)
            assert st == 200, b

    # -- rule 3, from its sentences -------------------------------------------------
    def requirement_holds(self, after, p, q, lo, hi):
        v = after.get(q)
        return v is not None and (lo is None or v >= lo) and (hi is None or v < hi)

    def allowed_together(self, d, ups):
        """ups: {package: new major}.  After they are carried out together every requirement of
        an upgraded package holds, and so does every requirement on an upgraded package."""
        after = dict(self.deps[d]["run"])
        after.update(ups)
        for p in ups:
            for q, (lo, hi) in self.releases[p][after[p]].items():
                if not self.requirement_holds(after, p, q, lo, hi):
                    return False
        for p, v in after.items():
            for q, (lo, hi) in self.releases[p][v].items():
                if q in ups and not self.requirement_holds(after, p, q, lo, hi):
                    return False
        return True

    def slot_set(self, plan):
        slots = set()
        for d, ups in plan.items():
            for p, v in ups.items():
                slots.add((p, v) if p in self.wren else (p, v, d))
        return slots

    def newer(self, d, p):
        cur = self.deps[d]["run"][p]
        return [v for v in sorted(self.releases[p]) if v > cur and (p, v) not in self.yanked]

    def exposures(self):
        out = []
        for d, info in sorted(self.deps.items()):
            for a in self.advs:
                v = info["run"].get(a["pkg"])
                if v is not None and self.in_adv(a, v):
                    out.append((d, a))
        return out

    # -- the starting policy ----------------------------------------------------------
    def policy(self, slots):
        plan = {d: {} for d in self.deps}
        listing = []
        for d, a in self.exposures():
            if any(not self.in_adv(a, v) for v in self.newer(d, a["pkg"])):
                listing.append((-self.deps[d]["crit"] * a["sev"], d, a["id"], a))
        listing.sort(key=lambda t: t[:3])

        def taken(pl):
            return len(self.slot_set(pl))

        while True:
            added = False
            for _w, d, _aid, a in listing:
                p = a["pkg"]
                if p in plan[d]:
                    continue
                for v in self.newer(d, p):
                    if self.in_adv(a, v):
                        continue
                    trial = {x: dict(u) for x, u in plan.items()}
                    trial[d][p] = v
                    if taken(trial) <= slots and self.allowed_together(d, trial[d]):
                        plan = trial
                        added = True
                        break
                if added:
                    break
            if added:
                continue
            for _w, d, _aid, a in listing:
                p = a["pkg"]
                if p in plan[d]:
                    continue
                best = None
                free = [x for x in sorted(self.deps[d]["run"]) if x not in plan[d]]
                domains = [[None] + self.newer(d, x) for x in free]
                for combo in itertools.product(*domains):
                    s = {x: v for x, v in zip(free, combo) if v is not None}
                    if p not in s or self.in_adv(a, s[p]):
                        continue
                    trial = {x: dict(u) for x, u in plan.items()}
                    trial[d].update(s)
                    if taken(trial) > slots or not self.allowed_together(d, trial[d]):
                        continue
                    key = (len(s), taken(trial) - taken(plan), sorted(s.items()))
                    if best is None or key < best[0]:
                        best = (key, s)
                if best is not None:
                    plan[d].update(best[1])
                    added = True
                    break
            if not added:
                return plan

    def closing_set_exists(self, plan, slots):
        """Rule 4: is there a set of further upgrades of one deployment that rule 3 allows to be
        added to the plan together and that would close an open exposure?"""
        for d, a in self.exposures():
            p = a["pkg"]
            if p in plan[d]:
                continue
            free = [x for x in sorted(self.deps[d]["run"]) if x not in plan[d]]
            domains = [[None] + self.newer(d, x) for x in free]
            for combo in itertools.product(*domains):
                s = {x: v for x, v in zip(free, combo) if v is not None}
                if p not in s or self.in_adv(a, s[p]):
                    continue
                trial = {x: dict(u) for x, u in plan.items()}
                trial[d].update(s)
                if len(self.slot_set(trial)) <= slots and self.allowed_together(d, trial[d]):
                    return True
        return False


class TestPlanOracle(Case):
    def setUp(self):
        self.s.reset(deployments=[
            {"deployment_id": d, "team_id": "t1", "criticality": 3, "windows": [0, 1, 2, 3, 4, 5, 6]}
            for d in ("d1", "d2", "d3")])

    def test_random_small_fleets_against_the_brute_force_policy(self):
        self.run_oracle(False, "ORACLE_N", 80, 20260301)

    def test_random_larger_fleets_against_the_brute_force_policy(self):
        self.run_oracle(True, "ORACLE_BIG_N", 25, 31337)

    def run_oracle(self, big, env_n, default_n, default_seed):
        """Rules 3 and 4 (plan_rules.py) on random fleets with requirements, yanks and shared
        slots. The test names are kept from when the plan was compared with the starting policy;
        the policy (Fleet.policy) now only shows that the fleets call for sets of upgrades."""
        rnd = random.Random(int(os.environ.get("ORACLE_SEED", default_seed)))
        checked = nonempty = sets_used = 0
        for n in range(int(os.environ.get(env_n, default_n))):
            fl = Fleet(rnd, big)
            self.s.reset(deployments=[
                {"deployment_id": d, "team_id": "t1", "criticality": info["crit"],
                 "windows": [0, 1, 2, 3, 4, 5, 6]} for d, info in sorted(fl.deps.items())])
            fl.load(self)
            slots = rnd.randint(0, 6)
            st, b = self.s.post("ops", "/plans", {"day": 2, "slots": slots})
            self.assertEqual(st, 201, b)
            inst = fleet_instance(fl, 2, slots)
            ups = plan_rules.observed(inst, b["plan"]["upgrades"])
            plan_rules.check(self, inst, ups, "n %d slots %d fleet %s" % (n, slots, vars(fl)))
            checked += 1
            nonempty += bool(ups)
            sets_used += any(len(u) > 1 for u in fl.policy(slots).values())
        if env_n not in os.environ:
            self.assertGreater(nonempty, default_n // 6)
            self.assertGreater(sets_used, 1)


def fleet_instance(fl, day, slots):
    """A Fleet on the plan's day as plan_rules sees it: every window open, no freezes."""
    def cmp(eco, a, b):
        x, y = tuple(int(p) for p in a.split(".")), tuple(int(p) for p in b.split("."))
        return (x > y) - (x < y)

    def eco(p):
        return "wren" if p in fl.wren else "plain"

    def bound(q, v):
        return None if v is None else fl.ver(q, v)

    inst = plan_rules.Instance(day, slots, cmp)
    for p in fl.pool:
        for v, reqs in fl.releases[p].items():
            inst.release(eco(p), p, fl.ver(p, v),
                         [(q, rng(bound(q, lo), bound(q, hi))) for q, (lo, hi) in sorted(reqs.items())])
    for p, v in fl.yanked:
        inst.yank(eco(p), p, fl.ver(p, v))
    for d, info in sorted(fl.deps.items()):
        inst.dep(d, True, False, {(eco(p), p): fl.ver(p, v) for p, v in info["run"].items()})
    for d, a in fl.exposures():
        inst.exposure(d, eco(a["pkg"]), a["pkg"],
                      [rng(bound(a["pkg"], a["lo"]), bound(a["pkg"], a["hi"]))], a["id"])
    return inst


# --------------------------------------------------------------------------------------
# as_of
# --------------------------------------------------------------------------------------
class TestAsOf(Case):
    def setUp(self):
        self.s.reset(deployments=[
            {"deployment_id": "d1", "team_id": "t1", "criticality": 3, "windows": [0, 3]},
            {"deployment_id": "d2", "team_id": "t2", "criticality": 1, "windows": [1]}])

    def snapshot(self, d):
        return {"exposures": self.s.get("ops", "/exposures?limit=500"),
                "summary": self.s.get("ops", "/summary"),
                "d1": self.s.get("ops", "/deployments/d1"),
                "d2": self.s.get("ops", "/deployments/d2")}

    def at(self, d):
        return {"exposures": self.s.get("ops", "/exposures?limit=500&as_of=%d" % d),
                "summary": self.s.get("ops", "/summary?as_of=%d" % d),
                "d1": self.s.get("ops", "/deployments/d1?as_of=%d" % d),
                "d2": self.s.get("ops", "/deployments/d2?as_of=%d" % d)}

    def test_validation(self):
        self.rel("a", "1.0.0", day=5)
        for path in ("/exposures", "/summary", "/deployments/d1"):
            for bad in ("-1", "6", "abc", "1.5", "", "1e1", "+1", "%201", "99999999999999999999", "5%205"):
                st, b = self.s.get("ops", "%s?as_of=%s" % (path, bad))
                self.assertEqual((st, b["error"]["code"]), (422, "validation_failed"), (path, bad))
            st, b = self.s.get("ops", path + "?as_of=1&as_of=2")
            self.assertEqual(st, 422, path)
            for ok in ("0", "5", "05"):
                self.assertEqual(self.s.get("ops", "%s?as_of=%s" % (path, ok))[0], 200, (path, ok))
        # checked after limit and after: all of them are 422 anyway, but a bad as_of with a bad
        # deployment_id is the 404 first
        self.assertEqual(self.s.get("ops", "/exposures?deployment_id=nope&as_of=zz")[0], 404)
        self.assertEqual(self.s.get("ops", "/deployments/nope?as_of=zz")[0], 404)
        self.assertEqual(self.s.get("t2", "/deployments/d1?as_of=zz")[0], 404)
        self.assertEqual(self.s.get("t1", "/summary?as_of=1")[0], 403)
        self.assertEqual(self.s.call("GET", "/summary?as_of=1")[0], 401)
        # other parameters still apply
        self.assertEqual(self.s.get("ops", "/exposures?as_of=1&limit=0")[0], 422)
        self.assertEqual(self.s.get("ops", "/exposures?as_of=1&ecosystem=nope")[0], 422)

    def test_scenario_versions_via_weights_and_deployment(self):
        for v in ("1.0.0", "1.1.0", "1.2.0"):
            self.rel("libz", v)
        self.rel("app", "1.0.0", [req("libz")])
        self.adv("A1", "libz", [rng(None, "1.2.0")], sev=95, day=1)          # fix_by = opened + 7
        self.scan("d1", [("libz", "1.0.0")], 2)                              # day 2: opens
        self.scan("d1", [("libz", "1.1.0"), ("app", "1.0.0")], 4)            # day 4: new version + top-level
        self.s.post("feed", "/advisories/A1/exploited", {"day": 5})
        self.s.post("ops", "/deployments/d1/changes", {"day": 6, "criticality": 5, "windows": [1]})
        self.scan("d1", [("libz", "1.2.0")], 8)                              # closes
        self.s.post("ops", "/deployments/d1/changes", {"day": 9, "criticality": 2})
        self.scan("d1", [("libz", "1.0.0")], 12)                             # a new exposure
        # day 3: version 1.0.0, not exploited, crit 3, weight 3*95
        r = self.at(3)
        e = r["exposures"][1]["exposures"]
        self.assertEqual([(x["version"], x["via"], x["exploited"], x["overdue"], x["opened_day"]) for x in e],
                         [("1.0.0", ["libz"], False, False, 2)])
        self.assertEqual(r["summary"][1], {"day": 3, "open_exposures": 1, "overdue": 0,
                                           "exploited_open": 0, "risk": 3 * 95})
        self.assertEqual(r["d1"][1]["deployment"]["packages"],
                         [{"ecosystem": "plain", "package": "libz", "version": "1.0.0"}])
        self.assertEqual((r["d1"][1]["deployment"]["last_scan_day"], r["d1"][1]["deployment"]["criticality"]), (2, 3))
        self.assertEqual(r["d2"][1]["deployment"]["last_scan_day"], None)
        # day 4: 1.1.0 and via app? (app requires libz, so via = [app])
        r = self.at(4)
        self.assertEqual([(x["version"], x["via"]) for x in r["exposures"][1]["exposures"]], [("1.1.0", ["app"])])
        # day 5: exploited from day 5 on; weight x10
        r = self.at(5)
        self.assertEqual(r["summary"][1], {"day": 5, "open_exposures": 1, "overdue": 0,
                                           "exploited_open": 1, "risk": 3 * 95 * 10})
        # day 6 sees the change; opened 2 + 7 = 9, day 6 not overdue
        r = self.at(6)
        self.assertEqual(r["summary"][1]["risk"], 5 * 95 * 10)
        self.assertEqual((r["d1"][1]["deployment"]["criticality"], r["d1"][1]["deployment"]["windows"]), (5, [1]))
        # day 7: still open, day 8 closed
        self.assertEqual(self.at(7)["summary"][1]["open_exposures"], 1)
        self.assertEqual(self.at(8)["exposures"][1]["exposures"], [])
        self.assertEqual(self.at(8)["summary"][1], {"day": 8, "open_exposures": 0, "overdue": 0,
                                                    "exploited_open": 0, "risk": 0})
        # day 10: after change 9, deployment crit 2
        self.assertEqual(self.at(10)["d1"][1]["deployment"]["criticality"], 2)
        self.assertEqual(self.at(10)["d1"][1]["deployment"]["windows"], [1])
        # as_of == highest equals no as_of; the new exposure is overdue only after its fix_by 19
        self.assertEqual(self.at(12), self.snapshot(12))

    def test_same_day_open_and_close_is_invisible_and_close_reopen_is_new(self):
        self.rel("libz", "1.0.0")
        self.rel("libz", "1.2.0")
        self.adv("A1", "libz", [rng(None, "1.2.0")], sev=95, day=0)
        self.scan("d1", [("libz", "1.0.0")], 2)
        self.scan("d1", [("libz", "1.2.0")], 2)           # opened and closed on day 2
        self.scan("d1", [("libz", "1.0.0")], 3)           # a new exposure
        self.scan("d1", [("libz", "1.2.0")], 4)
        self.scan("d1", [("libz", "1.0.0")], 4)           # closed and reopened on day 4
        self.scan("d1", [], 6)
        self.assertEqual(self.at(2)["exposures"][1]["exposures"], [])
        e = self.at(3)["exposures"][1]["exposures"]
        self.assertEqual([x["opened_day"] for x in e], [3])
        e = self.at(4)["exposures"][1]["exposures"]
        self.assertEqual([(x["opened_day"], x["fix_by"]) for x in e], [(4, 11)])
        self.assertEqual(self.at(5)["exposures"][1]["exposures"][0]["opened_day"], 4)
        self.assertEqual(self.at(6)["exposures"][1]["exposures"], [])

    def test_exposure_paging_filters_and_team_apply_with_as_of(self):
        self.rel("libz", "1.0.0")
        self.rel("libz", "2.0.0", day=1)
        for i in range(4):
            self.adv("A%d" % i, "libz", [rng(None, "2.0.0")], day=1)
        self.scan("d1", [("libz", "1.0.0")], 2)
        self.scan("d2", [("libz", "1.0.0")], 2)
        self.scan("d1", [("libz", "2.0.0")], 9)
        one = self.s.get("ops", "/exposures?as_of=3&limit=3")[1]
        self.assertEqual([(x["deployment_id"], x["advisory_id"]) for x in one["exposures"]],
                         [("d1", "A0"), ("d1", "A1"), ("d1", "A2")])
        self.assertTrue(one["has_more"])
        two = self.s.get("ops", "/exposures?as_of=3&limit=3&after=d1/A2")[1]
        self.assertEqual([(x["deployment_id"], x["advisory_id"]) for x in two["exposures"]],
                         [("d1", "A3"), ("d2", "A0"), ("d2", "A1")])
        t2 = self.s.get("t2", "/exposures?as_of=3")[1]["exposures"]
        self.assertEqual({x["deployment_id"] for x in t2}, {"d2"})
        self.assertEqual(len(self.s.get("ops", "/exposures?as_of=3&deployment_id=d1")[1]["exposures"]), 4)
        self.assertEqual(self.s.get("ops", "/exposures?as_of=9&deployment_id=d1")[1]["exposures"], [])
        self.assertEqual(len(self.s.get("ops", "/exposures?as_of=3&ecosystem=wren")[1]["exposures"]), 0)
        self.assertEqual(len(self.s.get("ops", "/exposures?as_of=3&ecosystem=plain")[1]["exposures"]), 8)

    def test_restart_and_export_import_keep_history(self):
        self.rel("libz", "1.0.0")
        self.rel("libz", "1.1.0")
        self.adv("A1", "libz", [rng(None, "1.1.0")], sev=60, day=1)
        self.scan("d1", [("libz", "1.0.0")], 2)
        self.s.post("ops", "/deployments/d1/changes", {"day": 3, "criticality": 4})
        self.scan("d1", [("libz", "1.1.0")], 5)
        before = {d: self.at(d) for d in range(0, 6)}
        self.s.restart()
        self.assertEqual({d: self.at(d) for d in range(0, 6)}, before)
        st, doc = self.s.call("GET", "/_test/export")
        self.assertEqual((doc["format"], doc["version"], doc["as_of_floor"]), ("exposure-stage4-state", 4, 0))
        self.assertEqual(self.s.call("POST", "/_test/import", doc)[0], 204)
        self.assertEqual({d: self.at(d) for d in range(0, 6)}, before)
        self.assertEqual(self.s.call("GET", "/_test/export")[1], doc)
        self.s.restart()
        self.assertEqual({d: self.at(d) for d in range(0, 6)}, before)

    def test_reset_clears_history(self):
        self.rel("a", "1.0.0", day=7)
        self.assertEqual(self.s.get("ops", "/summary?as_of=7")[0], 200)
        self.s.reset()
        self.assertEqual(self.s.get("ops", "/summary?as_of=0")[0], 200)
        self.assertEqual(self.s.get("ops", "/summary?as_of=1")[0], 422)

    def test_random_histories_invariants_i1_i2(self):
        """I1: the live answer at the end of day D equals the answer with as_of=D later.
        I2: as_of=<highest> equals no as_of."""
        rnd = random.Random(777)
        for trial in range(6):
            self.s.reset(deployments=[
                {"deployment_id": "d%d" % i, "team_id": "t1" if i % 2 else "t2", "criticality": rnd.randint(1, 5),
                 "windows": rnd.sample(range(7), rnd.randint(1, 3))} for i in range(1, 5)])
            pool = ["p%d" % i for i in range(5)]
            released = {p: [] for p in pool}
            advs = []
            captured = {}
            day = 0
            n_adv = 0
            for step in range(60):
                if rnd.random() < 0.35:
                    # the day ends: capture the live answers at its end
                    snap = self.snapshot(day)
                    captured[snap["summary"][1]["day"]] = snap
                    day += rnd.choice([0, 1, 1, 2, 5])
                kind = rnd.choice(["rel", "rel", "adv", "scan", "scan", "scan", "change", "exploit"])
                if kind == "rel":
                    p = rnd.choice(pool)
                    v = "%d.0.0" % (len(released[p]) + 1)
                    rq = [req(q, "1.0.0", rnd.choice([None, "3.0.0"])) for q in rnd.sample(pool, rnd.randint(0, 2)) if q != p]
                    st, _ = self.s.post("feed", "/releases", {"package": p, "version": v, "day": day, "requires": rq})
                    if st == 201:
                        released[p].append(v)
                elif kind == "adv":
                    p = rnd.choice(pool)
                    n_adv += 1
                    st, _ = self.s.post("feed", "/advisories", {
                        "advisory_id": "A%d" % n_adv, "package": p, "ranges": [rng(None, rnd.choice(["2.0.0", "3.0.0", None]))],
                        "severity": rnd.choice([10, 50, 75, 95]), "likelihood": 5, "day": day})
                    if st == 201:
                        advs.append("A%d" % n_adv)
                elif kind == "scan":
                    d = "d%d" % rnd.randint(1, 4)
                    pk = []
                    for p in rnd.sample(pool, rnd.randint(0, 4)):
                        if released[p]:
                            pk.append({"package": p, "version": rnd.choice(released[p])})
                    self.s.post("scanner", "/deployments/%s/scans" % d, {"day": day, "packages": pk})
                elif kind == "change":
                    d = "d%d" % rnd.randint(1, 4)
                    body = {"day": day}
                    if rnd.random() < 0.6:
                        body["criticality"] = rnd.randint(1, 5)
                    if rnd.random() < 0.5 or len(body) == 1:
                        body["windows"] = rnd.sample(range(7), rnd.randint(1, 3))
                    self.s.post("ops", "/deployments/%s/changes" % d, body)
                elif advs:
                    self.s.post("feed", "/advisories/%s/exploited" % rnd.choice(advs), {"day": day})
            snap = self.snapshot(day)
            captured[snap["summary"][1]["day"]] = snap
            highest = self.s.get("ops", "/summary")[1]["day"]
            for d, snap in captured.items():
                if d > highest:
                    continue
                if d == highest:
                    # the same answers as the live ones (I2) and as_of equal to highest
                    self.assertEqual(self.at(d), snap, (trial, d))
                else:
                    got = self.at(d)
                    # I1: live answers captured at the end of day d; later same-day requests
                    # (the capture happens when the day moves on) leave them unchanged
                    self.assertEqual(got, snap, (trial, d))
            # as_of paging reproduces the full list
            for d in sorted(captured)[:-1]:
                full = self.s.get("ops", "/exposures?limit=500&as_of=%d" % d)[1]["exposures"]
                paged = []
                after = ""
                while True:
                    st, b = self.s.get("ops", "/exposures?limit=3&as_of=%d%s" % (d, after))
                    paged += b["exposures"]
                    if not b["has_more"]:
                        break
                    after = "&after=%s/%s" % (b["exposures"][-1]["deployment_id"], b["exposures"][-1]["advisory_id"])
                self.assertEqual(paged, full)
            self.s.restart()
            for d, snap in captured.items():
                if d <= highest:
                    self.assertEqual(self.at(d), snap, ("restart", trial, d))


# --------------------------------------------------------------------------------------
# Upgrades: a document from the real stage-2 service
# --------------------------------------------------------------------------------------
class TestStage2Import(Case):
    def setUp(self):
        self.stage2 = os.path.join(os.path.dirname(ROOT), "stage-2")
        if not os.path.isdir(os.path.join(self.stage2, "app")):
            self.skipTest("stage-2 is not next to stage-3")
        self.s2 = None

    def tearDown(self):
        if self.s2 is not None:
            self.s2.stop()

    def start_stage2(self):
        s2 = Svc()
        s2.tmp = tempfile.mkdtemp(prefix="exposure-s2-")
        s2.data_dir = os.path.join(s2.tmp, "data")
        s2.port = free_port()
        env = dict(os.environ, PORT=str(s2.port), DATA_DIR=s2.data_dir)
        s2.proc = subprocess.Popen([sys.executable, "-B", "-m", "app"], cwd=self.stage2, env=env,
                                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        deadline = time.time() + 30
        while time.time() < deadline:
            try:
                if s2.call("GET", "/health")[0] == 200:
                    break
            except OSError:
                time.sleep(0.05)
        self.s2 = s2
        return s2

    def test_import_floor_and_continue(self):
        s2 = self.start_stage2()
        s2.reset()
        raw = {}

        def post(who, path, body, key):
            r = s2.call("POST", path, body, token=TOK.get(who, who), key=key)
            raw[key] = (path, who, body, r)
            return r

        for v in ("1.0", "1.1", "2.0"):
            post("feed", "/releases", {"ecosystem": "heron", "package": "libz", "version": v, "day": 0}, "r" + v)
        post("feed", "/releases", {"package": "app", "version": "1.0.0", "day": 0}, "rapp")
        post("feed", "/advisories", {"advisory_id": "A1", "ecosystem": "heron", "package": "libz",
                                     "ranges": [{"introduced": "1.0", "fixed": "2.0"}],
                                     "severity": 95, "likelihood": 100, "day": 1}, "a1")
        post("feed", "/advisories/A1/exploited", {"day": 2}, "x1")
        post("scanner", "/deployments/d1/scans", {"day": 3, "packages": [
            {"ecosystem": "heron", "package": "libz", "version": "1.0"}, {"package": "app", "version": "1.0.0"}]}, "s1")
        post("ops", "/deployments/d1/changes", {"day": 4, "criticality": 5}, "c1")
        post("feed", "/yanks", {"ecosystem": "heron", "package": "libz", "version": "1.1", "day": 4}, "y1")
        post("ops", "/freezes", {"deployment_id": "d1", "from": 20, "until": 22, "day": 5}, "f1")
        post("ops", "/plans", {"day": 7, "slots": 5}, "p1")
        post("scanner", "/deployments/d1/scans", {"day": 7, "packages": [
            {"ecosystem": "heron", "package": "libz", "version": "1.0"}, {"package": "app", "version": "1.0.0"}]}, "s2")
        post("feed", "/releases", {"package": "app", "version": "1.0.0", "day": 8}, "dup")     # a refusal
        before = {p: s2.call("GET", p, token=TOK["ops"])[1] for p in ("/deployments/d1", "/exposures", "/summary")}
        st, doc = s2.call("GET", "/_test/export")
        self.assertEqual((st, doc["format"]), (200, "exposure-stage2-state"))
        self.assertEqual(self.s.call("POST", "/_test/import", doc)[0], 204)

        after = {p: self.s.get("ops", p)[1] for p in before}
        self.assertEqual(after["/summary"], before["/summary"])
        self.assertEqual(after["/deployments/d1"], before["/deployments/d1"])
        self.assertEqual(len(after["/exposures"]["exposures"]), len(before["/exposures"]["exposures"]))
        for a, b in zip(after["/exposures"]["exposures"], before["/exposures"]["exposures"]):
            self.assertEqual({k: v for k, v in a.items() if k not in ("via", "accepted_until")}, b)
        self.assertEqual(after["/exposures"]["exposures"][0]["via"], ["libz"])    # nothing requires anything
        # every release requires nothing
        for r in self.s.call("GET", "/_test/export")[1]["releases"]:
            self.assertEqual(r["requires"], [])
        # a response completed before the export is repeated exactly as it was
        for key, (path, who, body, r) in raw.items():
            self.assertEqual(self.s.call("POST", path, body, token=TOK.get(who, who), key=key), r, key)
        # as_of: the floor is the highest day of the document
        highest = before["/summary"]["day"]
        self.assertEqual(highest, 7)
        st, b = self.s.get("ops", "/summary?as_of=%d" % (highest - 1))
        self.assertEqual((st, b["error"]["code"]), (422, "validation_failed"))
        self.assertEqual(self.s.get("ops", "/exposures?as_of=0")[0], 422)
        self.assertEqual(self.s.get("ops", "/deployments/d1?as_of=3")[0], 422)
        self.assertEqual(self.s.get("ops", "/summary?as_of=%d" % highest), (200, before["/summary"]))
        # the quarter continues: stale_time, new work, and the floor stays
        self.err(self.s.post("feed", "/releases", {"package": "x", "version": "1.0.0", "day": 6}), 409, "stale_time")
        self.rel("lib2", "1.0.0", day=9)
        self.rel("app2", "1.0.0", [req("lib2", "1.0.0", None)], day=9)
        self.assertEqual(self.s.get("ops", "/summary?as_of=6")[0], 422)
        self.assertEqual(self.s.get("ops", "/summary?as_of=7")[0], 200)
        self.assertEqual(self.s.get("ops", "/summary?as_of=9")[0], 200)
        self.assertEqual(self.s.get("ops", "/summary?as_of=10")[0], 422)
        # a stage-3 export after the floor import keeps the floor, also after a restart
        st, doc3 = self.s.call("GET", "/_test/export")
        self.assertEqual(doc3["as_of_floor"], 7)
        self.assertEqual(self.s.call("POST", "/_test/import", doc3)[0], 204)
        self.assertEqual(self.s.get("ops", "/summary?as_of=6")[0], 422)
        self.s.restart()
        self.assertEqual(self.s.get("ops", "/summary?as_of=6")[0], 422)
        self.assertEqual(self.s.get("ops", "/summary?as_of=7")[0], 200)
        self.assertEqual(self.s.call("GET", "/_test/export")[1]["as_of_floor"], 7)

    def test_stage1_documents_keep_working(self):
        # the stage-1 path is covered by test_stage2.TestStage1Import; here a stage-2 document with
        # a malformed shape changes nothing
        s2 = self.start_stage2()
        s2.reset()
        s2.post("feed", "/releases", {"package": "libz", "version": "1.0.0", "day": 0})
        st, doc = s2.call("GET", "/_test/export")
        self.s.reset()
        self.rel("keep", "1.0.0")
        keep = self.s.call("GET", "/_test/export")[1]
        for mutate in (lambda d: d.pop("freezes"), lambda d: d.update(extra=1),
                       lambda d: d["releases"][0].update(requires=[]),
                       lambda d: d["deployments"][0].update(initial_windows=[1]),
                       lambda d: d.update(version=3), lambda d: d.update(highest_day=-1)):
            bad = json.loads(json.dumps(doc))
            mutate(bad)
            self.assertEqual(self.s.call("POST", "/_test/import", bad)[0], 422)
            self.assertEqual(self.s.call("GET", "/_test/export")[1], keep)


if __name__ == "__main__":
    unittest.main()
