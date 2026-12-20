"""R3/R4 (stage-3 "Top-level packages"): `via` on every exposure. Explicit graphs + randomized graphs vs model3.via.
Test ids VIA*. Env: EXPOSURE_BASE."""
import random
import unittest
from common import *
import model3
import oracle


def wide_reset():
    std_reset(deployments=[{"deployment_id": "d1", "team_id": "t1", "criticality": 3, "windows": [0, 1, 2, 3, 4, 5, 6]},
                           {"deployment_id": "d2", "team_id": "t2", "criticality": 2, "windows": [0, 1, 2, 3, 4, 5, 6]}])


def rel(pkg, ver, requires=None, eco=None, day=0):
    s, j = release(pkg, ver, day, eco=eco, requires=requires)
    assert s == 201, (pkg, ver, j)


def via_of(dep="d1", token=OPS, qs=""):
    """{(ecosystem, package, advisory): via}"""
    j = expos(token, "?limit=500" + qs)
    return {(e["ecosystem"], e["package"], e["advisory_id"]): e["via"] for e in j["exposures"] if e["deployment_id"] == dep}


def adv_all(eco, pkg, aid, day=0):
    s, j = advisory(aid, pkg, [rng(None, None)], day=day, eco=eco)
    assert s == 201, j


class ViaGraphs(unittest.TestCase):
    def setUp(self):
        wide_reset()

    def v(self, eco, pkg, aid):
        return via_of()[(eco, pkg, aid)]

    def test_VIA1_package_without_requirements_is_its_own_via(self):
        rel("a", "1.0.0")
        adv_all("plain", "a", "A1")
        scan("d1", [("a", "1.0.0")], 1)
        e = expos()["exposures"]
        self.assertEqual(len(e), 1)
        self.assertEqual(e[0]["via"], ["a"])
        self.assertEqual(e[0]["ecosystem"], "plain")

    def test_VIA2_chain(self):
        rel("c", "1.0.0")
        rel("b", "1.0.0", [req("c")])
        rel("a", "1.0.0", [req("b")])
        for p in "abc":
            adv_all("plain", p, "A" + p)
        scan("d1", [("a", "1.0.0"), ("b", "1.0.0"), ("c", "1.0.0")], 1)
        r = via_of()
        self.assertEqual([r[("plain", p, "A" + p)] for p in "abc"], [["a"], ["a"], ["a"]])

    def test_VIA3_diamond_and_two_roots_sorted_without_repeats(self):
        rel("libz", "1.0.0")
        rel("mid1", "1.0.0", [req("libz")])
        rel("mid2", "1.0.0", [req("libz")])
        rel("worker", "1.0.0", [req("mid1"), req("mid2"), req("libz")])
        rel("api", "1.0.0", [req("libz")])
        adv_all("plain", "libz", "A1")
        scan("d1", [("libz", "1.0.0"), ("mid1", "1.0.0"), ("mid2", "1.0.0"), ("worker", "1.0.0"), ("api", "1.0.0")], 1)
        self.assertEqual(self.v("plain", "libz", "A1"), ["api", "worker"])

    def test_VIA4_string_order_of_names(self):
        rel("libz", "1.0.0")
        names = ["app2", "app10", "a-x", "ab", "a0", "z"]
        for n in names:
            rel(n, "1.0.0", [req("libz")])
        adv_all("plain", "libz", "A1")
        scan("d1", [("libz", "1.0.0")] + [(n, "1.0.0") for n in names], 1)
        self.assertEqual(self.v("plain", "libz", "A1"), sorted(names))
        self.assertEqual(sorted(names), ["a-x", "a0", "ab", "app10", "app2", "z"])

    def test_VIA5_requirement_that_does_not_hold_is_still_an_edge(self):
        rel("b", "1.0.0")
        rel("a", "1.0.0", [req("b", "2.0.0", "3.0.0")])    # b runs 1.0.0: outside the range
        adv_all("plain", "b", "A1")
        scan("d1", [("a", "1.0.0"), ("b", "1.0.0")], 1)
        self.assertEqual(self.v("plain", "b", "A1"), ["a"])

    def test_VIA6_absent_required_package_is_no_edge(self):
        rel("a", "1.0.0", [req("zzz"), req("also-missing", "1.0.0", None)])
        adv_all("plain", "a", "A1")
        scan("d1", [("a", "1.0.0")], 1)
        self.assertEqual(self.v("plain", "a", "A1"), ["a"])

    def test_VIA7_cycle_nothing_outside_requires_it_means_no_top_level(self):
        rel("b", "1.0.0", [req("a")])
        rel("a", "1.0.0", [req("b")])
        adv_all("plain", "a", "A1")
        adv_all("plain", "b", "A2")
        scan("d1", [("a", "1.0.0"), ("b", "1.0.0")], 1)
        r = via_of()
        self.assertEqual((r[("plain", "a", "A1")], r[("plain", "b", "A2")]), ([], []))

    def test_VIA8_cycle_reached_from_outside(self):
        rel("b", "1.0.0", [req("a")])
        rel("a", "1.0.0", [req("b")])
        rel("c", "1.0.0", [req("a")])
        for p in "abc":
            adv_all("plain", p, "A" + p)
        scan("d1", [("a", "1.0.0"), ("b", "1.0.0"), ("c", "1.0.0")], 1)
        r = via_of()
        self.assertEqual([r[("plain", p, "A" + p)] for p in "abc"], [["c"], ["c"], ["c"]])

    def test_VIA9_version_change_uses_the_new_versions_requires(self):
        rel("b", "1.0.0")
        rel("a", "1.0.0", [req("b")])
        rel("a", "2.0.0", [])
        adv_all("plain", "b", "A1")
        scan("d1", [("a", "1.0.0"), ("b", "1.0.0")], 1)
        self.assertEqual(self.v("plain", "b", "A1"), ["a"])
        scan("d1", [("a", "2.0.0"), ("b", "1.0.0")], 2)
        self.assertEqual(self.v("plain", "b", "A1"), ["b"])
        scan("d1", [("a", "1.0.0"), ("b", "1.0.0")], 3)
        self.assertEqual(self.v("plain", "b", "A1"), ["a"])

    def test_VIA10_scan_replacing_everything(self):
        rel("b", "1.0.0")
        rel("a", "1.0.0", [req("b")])
        rel("n", "1.0.0", [req("b")])
        adv_all("plain", "b", "A1")
        scan("d1", [("a", "1.0.0"), ("b", "1.0.0")], 1)
        self.assertEqual(self.v("plain", "b", "A1"), ["a"])
        scan("d1", [("n", "1.0.0"), ("b", "1.0.0")], 2)
        self.assertEqual(self.v("plain", "b", "A1"), ["n"])
        scan("d1", [("b", "1.0.0")], 3)
        self.assertEqual(self.v("plain", "b", "A1"), ["b"])
        scan("d1", [("a", "1.0.0")], 4)
        self.assertEqual(via_of(), {})            # nothing vulnerable runs any more

    def test_VIA11_via_follows_the_deployment_not_the_fleet(self):
        rel("b", "1.0.0")
        rel("a", "1.0.0", [req("b")])
        adv_all("plain", "b", "A1")
        scan("d1", [("a", "1.0.0"), ("b", "1.0.0")], 1)
        scan("d2", [("b", "1.0.0")], 1)
        self.assertEqual(via_of("d1")[("plain", "b", "A1")], ["a"])
        self.assertEqual(via_of("d2")[("plain", "b", "A1")], ["b"])

    def test_VIA12_edges_stay_inside_an_ecosystem(self):
        rel("libz", "1.0.0", eco=None)                      # plain libz
        rel("libz", "1.0.0", eco="wren")
        rel("app", "1.0.0", [req("libz")], eco="wren")      # requires WREN libz
        adv_all("plain", "libz", "AP")
        adv_all("wren", "libz", "AW")
        scan("d1", [("plain", "libz", "1.0.0"), ("wren", "libz", "1.0.0"), ("wren", "app", "1.0.0")], 1)
        r = via_of()
        self.assertEqual(r[("plain", "libz", "AP")], ["libz"])
        self.assertEqual(r[("wren", "libz", "AW")], ["app"])
        # and with the wren libz not run, plain libz is still unrelated to the wren app
        scan("d1", [("plain", "libz", "1.0.0"), ("wren", "app", "1.0.0")], 2)
        self.assertEqual(via_of()[("plain", "libz", "AP")], ["libz"])

    def test_VIA13_running_version_text_resolves_release_by_same_version_class(self):
        rel("b", "1.0.0", eco="wren")
        rel("a", "1.0.0", [req("b")], eco="wren")
        adv_all("wren", "b", "A1")
        scan("d1", [("wren", "a", "1.0.0+build9"), ("wren", "b", "1.0.0")], 1)
        self.assertEqual(self.v("wren", "b", "A1"), ["a"])
        e = [x for x in expos()["exposures"] if x["package"] == "b"][0]
        self.assertEqual(e["version"], "1.0.0")          # as the scan wrote it

    def test_VIA14_via_is_current_while_the_exposure_stays_open(self):
        rel("b", "1.0.0")
        rel("a", "1.0.0", [req("b")])
        adv_all("plain", "b", "A1")
        scan("d1", [("b", "1.0.0")], 1)
        e0 = expos()["exposures"][0]
        scan("d1", [("b", "1.0.0"), ("a", "1.0.0")], 5)
        e1 = expos()["exposures"][0]
        self.assertEqual((e0["via"], e1["via"]), (["b"], ["a"]))
        for k in ["opened_day", "fix_by", "version"]:
            self.assertEqual(e0[k], e1[k], k)        # same exposure, only via changed

    def test_VIA15_all_read_paths_carry_via(self):
        rel("b", "1.0.0")
        rel("a", "1.0.0", [req("b")])
        adv_all("plain", "b", "A1")
        scan("d1", [("a", "1.0.0"), ("b", "1.0.0")], 1)
        for tok, qs in [(OPS, ""), (T1, ""), (OPS, "&deployment_id=d1"), (OPS, "&ecosystem=plain"), (OPS, "&after=d0/A0")]:
            j = expos(tok, "?limit=100" + qs)
            self.assertEqual([x["via"] for x in j["exposures"]], [["a"]], (tok, qs))
        # the field is a list even when empty
        rel("c", "1.0.0", [req("d")], day=1)
        rel("d", "1.0.0", [req("c")], day=1)
        adv_all("plain", "c", "A2", day=1)
        scan("d1", [("c", "1.0.0"), ("d", "1.0.0")], 2)
        self.assertEqual([x["via"] for x in expos()["exposures"]], [[]])

    def test_VIA16_exposure_key_set_is_stage2_plus_via(self):
        rel("a", "1.0.0")
        adv_all("plain", "a", "A1")
        scan("d1", [("a", "1.0.0")], 1)
        e = expos()["exposures"][0]
        self.assertEqual(set(e), {"deployment_id", "advisory_id", "ecosystem", "package", "version", "via",
                                  "opened_day", "fix_by", "exploited", "overdue"})


class ViaRandom(unittest.TestCase):
    """Random dependency graphs vs the model; each run map and each release's requires drawn at random."""

    def test_VIA20_random_graphs(self):
        for seed in range(1, 31):
            rnd = random.Random(seed)
            wide_reset()
            eco = rnd.choice(["plain", "wren", "heron", "crane"])
            pool = {"plain": ["1.0.0", "1.1.0", "2.0.0"], "wren": ["1.0.0", "1.1.0-rc.1", "2.0.0"],
                    "heron": ["1.0", "1.1", "2.0"], "crane": ["1.0", "1.1", "2.0"]}[eco]
            names = ["p%d" % i for i in range(rnd.randint(3, 7))]
            w = model3.W()
            for n in names:
                vs = rnd.sample(pool, 2)
                w.releases[(eco, n)] = []
                for v in vs:
                    rq = []
                    for q in rnd.sample(names + ["ghost"], rnd.randint(0, 3)):
                        if q == n:
                            continue
                        rq.append(req(q, None, None) if rnd.random() < .5 else req(q, "1.0.0" if eco in ("plain", "wren") else "1.0", None))
                    s, j = release(n, v, 0, eco=eco, requires=rq)
                    self.assertEqual(s, 201, j)
                    w.releases[(eco, n)].append((v, rq))
            for n in names:
                s, j = advisory("A" + n, n, [rng(None, None)], eco=eco)
                self.assertEqual(s, 201)
            run = {}
            for n in rnd.sample(names, rnd.randint(2, len(names))):
                run[(eco, n)] = rnd.choice([t for t, _ in w.releases[(eco, n)]])
            s, j = scan("d1", [(e, p, v) for (e, p), v in run.items()], 1)
            self.assertEqual(s, 200, j)
            exp = w.via(run)
            got = {(e["ecosystem"], e["package"]): e["via"] for e in expos()["exposures"] if e["deployment_id"] == "d1"}
            self.assertEqual(got, exp, "seed %d run %s" % (seed, run))
            # a second scan with other versions: via follows
            run2 = {k: rnd.choice([t for t, _ in w.releases[k]]) for k in run}
            scan("d1", [(e, p, v) for (e, p), v in run2.items()], 2)
            got = {(e["ecosystem"], e["package"]): e["via"] for e in expos()["exposures"] if e["deployment_id"] == "d1"}
            self.assertEqual(got, w.via(run2), "seed %d run2 %s" % (seed, run2))


if __name__ == "__main__":
    unittest.main()
