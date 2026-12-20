"""R6/R7 (stage-3 "Reading the past"): as_of on /exposures, /summary, /deployments/{id}.
Invariant I1 (live answer at end of day D == later as_of=D answer, byte for byte) over randomized histories,
I2 (as_of=highest == no as_of), gap days derived independently, validation table, scenarios.
Test ids AS*. Env: EXPOSURE_BASE."""
import json
import random
import unittest
from common import *

ALL = [0, 1, 2, 3, 4, 5, 6]


def paths(deps):
    """(label, path-without-as_of, token): the read paths captured and compared."""
    out = [("exp", "/exposures?limit=500", OPS), ("exp-d", "/exposures?deployment_id=%s&limit=500" % deps[0], OPS),
           ("exp-wren", "/exposures?ecosystem=wren&limit=500", OPS), ("exp-t1", "/exposures?limit=500", T1),
           ("exp-lim", "/exposures?limit=2", OPS), ("sum", "/summary", OPS)]
    out += [("dep-" + d, "/deployments/" + d, OPS) for d in deps]
    return out


def with_as_of(path, d):
    return path + ("&" if "?" in path else "?") + "as_of=%d" % d


def capture(deps):
    return {lab: raw_get(p, tok) for lab, p, tok in paths(deps)}


class History:
    """Random history over deployments d1,d2 (t1) and d3 (t2). Records live captures at the end of each day with accepted requests."""

    def __init__(self, seed, days=14):
        self.rnd = random.Random(seed)
        self.deps = ["d1", "d2", "d3"]
        std_reset(deployments=[
            {"deployment_id": "d1", "team_id": "t1", "criticality": 3, "windows": ALL},
            {"deployment_id": "d2", "team_id": "t1", "criticality": 2, "windows": [0, 2, 4, 6]},
            {"deployment_id": "d3", "team_id": "t2", "criticality": 5, "windows": ALL}])
        self.rel = {}      # (eco,pkg) -> [versions]
        self.advs = []
        self.live = {}     # day -> capture
        self.highest = 0
        self.days = days
        self.names = ["p%d" % i for i in range(4)]
        self.n_adv = 0
        self.run_days()

    def ok(self, r, day):
        if r[0] in (200, 201):
            self.highest = max(self.highest, day)
            return True
        return False

    def step(self, day):
        rnd = self.rnd
        n = rnd.randint(1, 6)
        for _ in range(n):
            op = rnd.choice(["rel", "rel", "adv", "scan", "scan", "scan", "exp", "chg", "plan", "freeze", "yank"])
            eco = rnd.choice(["plain", "wren"])
            if op == "rel" or not self.rel:
                p = rnd.choice(self.names)
                k = len(self.rel.get((eco, p), []))
                v = "%d.%d.0" % (1 + k // 3, k % 3) if eco == "plain" else "%d.%d.0" % (1 + k // 3, k % 3)
                rq = [req(q, rnd.choice([None, "1.0.0"]), rnd.choice([None, "3.0.0"]))
                      for q in rnd.sample([x for x in self.names if x != p], rnd.choice([0, 0, 1, 2]))]
                r = release(p, v, day, eco=eco, requires=rq)
                if self.ok(r, day):
                    self.rel.setdefault((eco, p), []).append(v)
            elif op == "adv":
                keys = [k for k, v in self.rel.items() if len(v) >= 2]
                if not keys:
                    continue
                e, p = rnd.choice(keys)
                vs = self.rel[(e, p)]
                a, b = sorted(rnd.sample(vs, 2), key=lambda x: tuple(int(c) for c in x.split(".")))
                aid = "A%d" % self.n_adv
                self.n_adv += 1
                r = advisory(aid, p, [rng(rnd.choice([None, a]), b)], sev=rnd.choice([10, 45, 75, 95]), day=day, eco=e)
                if self.ok(r, day):
                    self.advs.append(aid)
            elif op == "scan":
                d = rnd.choice(self.deps)
                pk = []
                for (e, p), vs in rnd.sample(sorted(self.rel.items()), min(len(self.rel), rnd.randint(0, 4))):
                    pk.append((e, p, rnd.choice(vs)))
                self.ok(scan(d, pk, day), day)
            elif op == "exp" and self.advs:
                self.ok(post("/advisories/%s/exploited" % rnd.choice(self.advs), FEED, {"day": day}), day)
            elif op == "chg":
                d = rnd.choice(self.deps)
                b = {"day": day}
                if rnd.random() < .6:
                    b["criticality"] = rnd.randint(1, 5)
                if rnd.random() < .5 or len(b) == 1:
                    b["windows"] = sorted(rnd.sample(range(7), rnd.randint(1, 7)))
                self.ok(post("/deployments/%s/changes" % d, OPS, b), day)
            elif op == "plan":
                self.ok(post("/plans", OPS, {"day": day, "slots": rnd.randint(0, 4)}), day)
            elif op == "freeze":
                d = rnd.choice(self.deps)
                self.ok(post("/freezes", OPS, {"deployment_id": d, "from": day + rnd.randint(0, 3), "until": day + 5, "day": day}), day)
            elif op == "yank" and self.rel:
                (e, p), vs = rnd.choice(sorted(self.rel.items()))
                self.ok(post("/yanks", FEED, {"ecosystem": e, "package": p, "version": rnd.choice(vs), "day": day}), day)

    def run_days(self):
        day = 0
        self.order = []
        while day <= self.days:
            before = self.highest
            self.step(day)
            if self.highest == day:          # something accepted this day (or an earlier same day): the fleet is final for day
                self.live[day] = capture(self.deps)
                self.order.append(day)
            day += self.rnd.choice([1, 1, 2, 3])


class AsOfInvariants(unittest.TestCase):
    def test_AS1_I1_live_answer_equals_later_as_of_answer(self):
        total = 0
        for seed in range(1, 9):
            h = History(seed)
            self.assertGreater(len(h.order), 3, seed)
            for d in h.order:
                for lab, p, tok in paths(h.deps):
                    st, raw = raw_get(with_as_of(p, d), tok)
                    self.assertEqual((st, raw), h.live[d][lab], "seed %d day %d %s" % (seed, d, lab))
                    total += 1
        self.assertGreater(total, 300)

    def test_AS2_I2_as_of_highest_equals_no_as_of(self):
        for seed in range(11, 15):
            h = History(seed)
            top = max(h.order)
            for lab, p, tok in paths(h.deps):
                a = raw_get(p, tok)
                b = raw_get(with_as_of(p, top), tok)
                self.assertEqual(a, b, (seed, lab))
            # also with the highest day advanced by a request that changes nothing visible
            post("/releases", FEED, {"package": "advance", "version": "1.0.0", "day": top + 9})
            for lab, p, tok in paths(h.deps):
                if lab == "sum":
                    continue
                self.assertEqual(raw_get(p, tok), raw_get(with_as_of(p, top + 9), tok), (seed, lab))
            # everything earlier is still reproducible after the fleet moved on
            for d in h.order:
                for lab, p, tok in paths(h.deps):
                    self.assertEqual(raw_get(with_as_of(p, d), tok), h.live[d][lab], (seed, d, lab))

    def test_AS3_gap_days_equal_the_previous_request_day_re_dated(self):
        """as_of on a day nobody made a request: the fleet is that of the last earlier day, with overdue/exploited/risk worked out on as_of."""
        checked = 0
        for seed in range(21, 27):
            h = History(seed, days=20)
            sev = {}
            for aid in h.advs:
                sev[aid] = get("/advisories/" + aid, OPS)[1]["advisory"]
            top = max(h.order)
            for D in range(0, top + 1):
                if D in h.live:
                    continue
                prev = max(x for x in h.order if x < D) if any(x < D for x in h.order) else None
                if prev is None:
                    continue
                base = h.live[prev]
                # exposures
                st, raw = raw_get("/exposures?limit=500&as_of=%d" % D, OPS)
                self.assertEqual(st, 200)
                got = json.loads(raw)
                exp0 = json.loads(base["exp"][1])["exposures"]
                self.assertEqual(len(got["exposures"]), len(exp0), (seed, D))
                crit = {d: json.loads(base["dep-" + d][1])["deployment"]["criticality"] for d in h.deps}
                risk = ov = exo = 0
                for g, b in zip(got["exposures"], exp0):
                    a = sev[g["advisory_id"]]
                    want = dict(b, exploited=a["exploited_day"] is not None and a["exploited_day"] <= D, overdue=D > b["fix_by"])
                    self.assertEqual(g, want, (seed, D))
                    w = crit[g["deployment_id"]] * a["severity"] * (10 if want["exploited"] else 1) * (5 if want["overdue"] else 1)
                    risk += w
                    ov += want["overdue"]
                    exo += want["exploited"]
                st, raw = raw_get("/summary?as_of=%d" % D, OPS)
                self.assertEqual(json.loads(raw), {"day": D, "open_exposures": len(exp0), "overdue": ov, "exploited_open": exo, "risk": risk}, (seed, D))
                for d in h.deps:
                    self.assertEqual(raw_get("/deployments/%s?as_of=%d" % (d, D), OPS), base["dep-" + d], (seed, D, d))
                checked += 1
        self.assertGreater(checked, 10)


class AsOfValidation(unittest.TestCase):
    def setUp(self):
        std_reset()
        release("a", "1.0.0", 5)       # highest accepted day = 5

    def test_AS4_valid_range(self):
        for p in ["/exposures", "/summary", "/deployments/d1"]:
            for d in (0, 1, 5):
                self.assertEqual(get(p + "?as_of=%d" % d, OPS)[0], 200, (p, d))

    def test_AS5_422_table(self):
        bad = ["6", "-1", "abc", "", "1.5", "1e1", "99999999999999999999", " 1", "1 ", "null", "true", "0x1", "5.0"]
        for p in ["/exposures", "/summary", "/deployments/d1"]:
            for b in bad:
                s, j = get(p + "?as_of=" + b.replace(" ", "%20"), OPS)
                self.assertEqual((s, err_code(j)), (422, "validation_failed"), (p, b))
            s, j = get(p + "?as_of=1&as_of=2", OPS)
            self.assertEqual((s, err_code(j)), (422, "validation_failed"), (p, "repeated"))
            s, j = get(p + "?as_of", OPS)
            self.assertEqual((s, err_code(j)), (422, "validation_failed"), (p, "no value"))

    def test_AS6_highest_moves_up_with_accepted_requests_only(self):
        self.assertEqual(get("/summary?as_of=7", OPS)[0], 422)
        release("b", "1.0.0", 9)
        self.assertEqual(get("/summary?as_of=7", OPS)[0], 200)
        self.assertEqual(get("/summary?as_of=9", OPS)[0], 200)
        self.assertEqual(get("/summary?as_of=10", OPS)[0], 422)
        # a refused request (409) does not raise it
        post("/releases", FEED, {"package": "b", "version": "1.0.0", "day": 20})
        self.assertEqual(get("/summary?as_of=10", OPS)[0], 422)
        # a stale request does not raise or lower it
        post("/releases", FEED, {"package": "c", "version": "1.0.0", "day": 2})
        self.assertEqual(get("/summary?as_of=9", OPS)[0], 200)

    def test_AS7_after_reset_only_day_zero(self):
        std_reset()
        self.assertEqual(get("/summary?as_of=0", OPS)[1], {"day": 0, "open_exposures": 0, "overdue": 0, "exploited_open": 0, "risk": 0})
        self.assertEqual(get("/summary?as_of=1", OPS)[0], 422)
        self.assertEqual(get("/exposures?as_of=0", OPS)[1], {"exposures": [], "has_more": False})

    def test_AS8_check_order(self):
        # token / caller first
        self.assertEqual(get("/summary?as_of=bad", None)[0], 401)
        self.assertEqual(get("/summary?as_of=bad", "nope")[0], 401)
        self.assertEqual(get("/summary?as_of=bad", T1)[0], 403)
        self.assertEqual(get("/summary?as_of=1", T1)[0], 403)
        self.assertEqual(get("/exposures?as_of=1", FEED)[0], 403)
        # path id 404 (unknown and other team's) before as_of 422
        self.assertEqual(get("/deployments/nope?as_of=bad", OPS)[0], 404)
        self.assertEqual(get("/deployments/d3?as_of=bad", T1)[0], 404)
        self.assertEqual(get("/deployments/d3?as_of=1", T1)[0], 404)
        self.assertEqual(get("/deployments/d1?as_of=bad", T1)[0], 422)
        self.assertEqual(get("/deployments/d1?as_of=1", T1)[0], 200)
        # limit and after are checked before as_of, all 422 anyway; as_of alone is 422 too
        for q in ["limit=0&as_of=1", "limit=501&as_of=bad", "after=x&as_of=bad", "limit=1&as_of=bad"]:
            s, j = get("/exposures?" + q, OPS)
            self.assertEqual((s, err_code(j)), (422, "validation_failed"), q)
        # valid limit/after, valid as_of
        self.assertEqual(get("/exposures?limit=1&after=d1/A&as_of=1", OPS)[0], 200)
        # unknown deployment_id filter is still 404 with a valid as_of
        self.assertEqual(get("/exposures?deployment_id=nope&as_of=1", OPS)[0], 404)
        # team may use as_of on its own data
        self.assertEqual(get("/exposures?as_of=1", T1)[0], 200)


def mk():
    std_reset(deployments=[{"deployment_id": "d1", "team_id": "t1", "criticality": 3, "windows": ALL},
                           {"deployment_id": "d2", "team_id": "t2", "criticality": 2, "windows": [0, 3]}])


class AsOfScenarios(unittest.TestCase):
    def setUp(self):
        mk()

    def exps(self, as_of, qs="", tok=OPS):
        s, j = get("/exposures?limit=500&as_of=%d%s" % (as_of, qs), tok)
        self.assertEqual(s, 200, j)
        return j["exposures"]

    def summ(self, as_of):
        s, j = get("/summary?as_of=%d" % as_of, OPS)
        self.assertEqual(s, 200, j)
        return j

    def test_AS10_exposure_open_between_scans_only(self):
        release("a", "1.0.0", 0); release("a", "2.0.0", 0)
        advisory("A1", "a", [rng(None, "2.0.0")], sev=75, day=1)
        scan("d1", [("a", "1.0.0")], 3)        # opens day 3
        scan("d1", [("a", "2.0.0")], 6)        # closes day 6
        release("z", "1.0.0", 9)
        self.assertEqual(self.exps(2), [])
        e3 = self.exps(3)
        self.assertEqual([(x["advisory_id"], x["opened_day"], x["fix_by"], x["version"]) for x in e3], [("A1", 3, 33, "1.0.0")])
        self.assertEqual(len(self.exps(5)), 1)
        self.assertEqual(self.exps(6), [])
        self.assertEqual(self.exps(9), [])
        self.assertEqual(self.summ(4), {"day": 4, "open_exposures": 1, "overdue": 0, "exploited_open": 0, "risk": 3 * 75})
        self.assertEqual(self.summ(6), {"day": 6, "open_exposures": 0, "overdue": 0, "exploited_open": 0, "risk": 0})
        self.assertEqual(get("/summary", OPS)[1]["day"], 9)

    def test_AS11_same_day_open_and_close_is_never_seen(self):
        release("a", "1.0.0", 0); release("a", "2.0.0", 0)
        advisory("A1", "a", [rng(None, "2.0.0")], sev=75, day=0)
        scan("d1", [("a", "1.0.0")], 4)
        scan("d1", [("a", "2.0.0")], 4)
        release("z", "1.0.0", 6)
        for d in range(0, 7):
            self.assertEqual(self.exps(d), [], d)
            self.assertEqual(self.summ(d)["open_exposures"], 0)

    def test_AS12_close_and_reopen_is_a_new_exposure(self):
        release("a", "1.0.0", 0); release("a", "2.0.0", 0)
        advisory("A1", "a", [rng(None, "2.0.0")], sev=75, day=0)
        scan("d1", [("a", "1.0.0")], 2)
        scan("d1", [("a", "2.0.0")], 5)
        scan("d1", [("a", "1.0.0")], 8)
        release("z", "1.0.0", 10)
        self.assertEqual([(x["opened_day"], x["fix_by"]) for x in self.exps(3)], [(2, 32)])
        self.assertEqual(self.exps(6), [])
        self.assertEqual([(x["opened_day"], x["fix_by"]) for x in self.exps(8)], [(8, 38)])
        self.assertEqual([(x["opened_day"], x["fix_by"]) for x in self.exps(10)], [(8, 38)])

    def test_AS13_advisory_publication_opens_exposure_as_of_its_day(self):
        release("a", "1.0.0", 0)
        scan("d1", [("a", "1.0.0")], 1)
        advisory("A1", "a", [rng(None, "2.0.0")], sev=95, day=4)
        release("z", "1.0.0", 7)
        self.assertEqual(self.exps(3), [])
        e = self.exps(4)
        self.assertEqual([(x["opened_day"], x["fix_by"]) for x in e], [(4, 11)])

    def test_AS14_overdue_and_weight_boundary_at_fix_by(self):
        release("a", "1.0.0", 0)
        advisory("A1", "a", [rng(None, "2.0.0")], sev=75, day=0)    # +30
        scan("d1", [("a", "1.0.0")], 1)                             # fix_by 31
        release("z", "1.0.0", 40)
        for d, od, w in [(30, False, 225), (31, False, 225), (32, True, 1125), (40, True, 1125)]:
            e = self.exps(d)
            self.assertEqual((e[0]["overdue"], d), (od, d))
            s = self.summ(d)
            self.assertEqual((s["overdue"], s["risk"], s["day"]), (int(od), w, d), d)

    def test_AS15_exploited_flag_is_as_of_its_day(self):
        release("a", "1.0.0", 0)
        advisory("A1", "a", [rng(None, "2.0.0")], sev=50, day=0)
        scan("d1", [("a", "1.0.0")], 1)
        post("/advisories/A1/exploited", FEED, {"day": 6})
        release("z", "1.0.0", 9)
        self.assertEqual(self.exps(5)[0]["exploited"], False)
        self.assertEqual(self.exps(6)[0]["exploited"], True)
        self.assertEqual(self.summ(5), {"day": 5, "open_exposures": 1, "overdue": 0, "exploited_open": 0, "risk": 150})
        self.assertEqual(self.summ(6), {"day": 6, "open_exposures": 1, "overdue": 0, "exploited_open": 1, "risk": 1500})
        # live equals as_of=highest
        self.assertEqual(get("/summary", OPS)[1], dict(self.summ(9)))

    def test_AS16_criticality_and_windows_as_of(self):
        release("a", "1.0.0", 0)
        advisory("A1", "a", [rng(None, "2.0.0")], sev=40, day=0)
        scan("d1", [("a", "1.0.0")], 1)
        post("/deployments/d1/changes", OPS, {"day": 5, "criticality": 5, "windows": [2]})
        release("z", "1.0.0", 8)
        self.assertEqual(self.summ(4)["risk"], 3 * 40)
        self.assertEqual(self.summ(5)["risk"], 5 * 40)
        dep4 = get("/deployments/d1?as_of=4", OPS)[1]["deployment"]
        dep5 = get("/deployments/d1?as_of=5", OPS)[1]["deployment"]
        self.assertEqual((dep4["criticality"], dep4["windows"]), (3, ALL))
        self.assertEqual((dep5["criticality"], dep5["windows"]), (5, [2]))
        # a change does not move fix-by
        self.assertEqual(self.exps(5)[0]["fix_by"], 91)

    def test_AS17_deployment_scan_as_of(self):
        release("a", "1.0.0", 0); release("a", "1.1.0", 0); release("b", "1.0.0", 0)
        scan("d1", [("a", "1.0.0")], 2)
        scan("d1", [("a", "1.1.0"), ("b", "1.0.0")], 5)
        release("z", "1.0.0", 7)
        d1 = get("/deployments/d1?as_of=1", OPS)[1]["deployment"]
        self.assertEqual((d1["packages"], d1["last_scan_day"]), ([], None))
        d2 = get("/deployments/d1?as_of=4", OPS)[1]["deployment"]
        self.assertEqual((d2["packages"], d2["last_scan_day"]), ([{"ecosystem": "plain", "package": "a", "version": "1.0.0"}], 2))
        d3 = get("/deployments/d1?as_of=5", OPS)[1]["deployment"]
        self.assertEqual((len(d3["packages"]), d3["last_scan_day"]), (2, 5))
        self.assertEqual(set(d3), {"deployment_id", "team_id", "criticality", "windows", "packages", "last_scan_day"})
        self.assertEqual(get("/deployments/d1?as_of=7", OPS)[1], get("/deployments/d1", OPS)[1])
        # a deployment never scanned
        self.assertEqual(get("/deployments/d2?as_of=7", OPS)[1]["deployment"]["last_scan_day"], None)

    def test_AS18_via_and_version_as_they_were(self):
        release("b", "1.0.0", 0)
        release("a", "1.0.0", 0, requires=[req("b")])
        release("a", "2.0.0", 0, requires=[])
        advisory("A1", "b", [rng(None, None)], sev=50, day=0)
        scan("d1", [("a", "1.0.0"), ("b", "1.0.0")], 2)
        scan("d1", [("a", "2.0.0"), ("b", "1.0.0")], 4)
        release("z", "1.0.0", 6)
        self.assertEqual(self.exps(2)[0]["via"], ["a"])
        self.assertEqual(self.exps(3)[0]["via"], ["a"])
        self.assertEqual(self.exps(4)[0]["via"], ["b"])
        self.assertEqual(self.exps(6)[0]["via"], ["b"])

    def test_AS19_version_text_as_the_scan_wrote_it_then(self):
        release("a", "1.0.0", 0, eco="wren"); release("a", "1.1.0", 0, eco="wren")
        advisory("A1", "a", [rng(None, "2.0.0")], sev=50, day=0, eco="wren")
        scan("d1", [("wren", "a", "1.0.0+one")], 1)
        scan("d1", [("wren", "a", "1.1.0+two")], 3)
        release("z", "1.0.0", 5)
        self.assertEqual(self.exps(2)[0]["version"], "1.0.0+one")
        self.assertEqual(self.exps(3)[0]["version"], "1.1.0+two")
        # same exposure (same advisory, still open): opened_day kept
        self.assertEqual(self.exps(3)[0]["opened_day"], 1)

    def test_AS20_other_query_parameters_apply(self):
        release("a", "1.0.0", 0); release("w", "1.0.0", 0, eco="wren")
        for i in range(1, 4):
            advisory("A%d" % i, "a", [rng(None, "2.0.0")], sev=50, day=0)
        advisory("W1", "w", [rng(None, "2.0.0")], sev=50, day=0, eco="wren")
        scan("d1", [("a", "1.0.0"), ("wren", "w", "1.0.0")], 1)
        scan("d2", [("a", "1.0.0")], 1)
        release("z", "1.0.0", 3)
        self.assertEqual(len(self.exps(2)), 8)
        self.assertEqual([x["advisory_id"] for x in self.exps(2, "&deployment_id=d2")], ["A1", "A2", "A3"])
        self.assertEqual([x["advisory_id"] for x in self.exps(2, "&ecosystem=wren")], ["W1"])
        s, j = get("/exposures?as_of=2&limit=3", OPS)
        self.assertEqual((len(j["exposures"]), j["has_more"]), (3, True))
        s, j2 = get("/exposures?as_of=2&limit=3&after=d1/A3", OPS)
        self.assertEqual(j2["exposures"][0]["advisory_id"], "W1")
        self.assertEqual([x["deployment_id"] for x in self.exps(2, "", T1)], ["d1"] * 4)
        self.assertEqual([x["deployment_id"] for x in self.exps(2, "", T2)], ["d2"] * 3)
        self.assertEqual(get("/exposures?as_of=2&deployment_id=d2", T1)[0], 404)

    def test_AS21_exposures_and_summary_agree_at_every_as_of(self):
        release("a", "1.0.0", 0); release("a", "2.0.0", 0)
        advisory("A1", "a", [rng(None, "2.0.0")], sev=95, day=0)
        advisory("A2", "a", [rng("1.0.0", "2.0.0")], sev=20, day=3)
        scan("d1", [("a", "1.0.0")], 2)
        scan("d2", [("a", "1.0.0")], 4)
        post("/advisories/A1/exploited", FEED, {"day": 5})
        post("/deployments/d2/changes", OPS, {"day": 6, "criticality": 4})
        scan("d1", [("a", "2.0.0")], 9)
        release("z", "1.0.0", 12)
        crit = {"d1": lambda d: 3, "d2": lambda d: 4 if d >= 6 else 2}
        sev = {"A1": 95, "A2": 20}
        for D in range(0, 13):
            es = self.exps(D)
            s = self.summ(D)
            risk = 0
            for e in es:
                w = crit[e["deployment_id"]](D) * sev[e["advisory_id"]]
                if e["advisory_id"] == "A1" and D >= 5:
                    w *= 10
                if D > e["fix_by"]:
                    w *= 5
                risk += w
            self.assertEqual(s, {"day": D, "open_exposures": len(es), "overdue": sum(e["overdue"] for e in es),
                                 "exploited_open": sum(e["exploited"] for e in es), "risk": risk}, D)
            for e in es:
                self.assertEqual(e["exploited"], e["advisory_id"] == "A1" and D >= 5, (D, e))
                self.assertEqual(e["overdue"], D > e["fix_by"], (D, e))

    def test_AS22_requests_refused_or_stale_leave_no_trace(self):
        release("a", "1.0.0", 5)
        before = [raw_get("/summary?as_of=5", OPS), raw_get("/exposures?as_of=5", OPS)]
        post("/releases", FEED, {"package": "a", "version": "1.0.0", "day": 7})      # 409 already_released
        post("/releases", FEED, {"package": "q", "version": "1.0.0", "day": 2})      # stale
        post("/releases", FEED, {"package": "q", "version": "bad", "day": 8})        # 422
        self.assertEqual(get("/summary?as_of=7", OPS)[0], 422)
        self.assertEqual([raw_get("/summary?as_of=5", OPS), raw_get("/exposures?as_of=5", OPS)], before)


if __name__ == "__main__":
    unittest.main()
