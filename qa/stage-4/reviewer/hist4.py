"""Random history driver for Exposure Stage 4 (reviewer): applies random valid and invalid requests to the service under test
and, in lockstep, to the independent Model4, asserting on every status; then compares reads for (as_of, known) pairs.
Written from the specification only.
"""
import contextlib
import random
import urllib.parse

import lib
from lib import *
from model4 import Model4

R = lambda a, b: {"introduced": a, "fixed": b}
PLAIN_V = ["1.0.0", "1.1.0", "1.2.0", "1.3.0"]
WREN_V = ["1.0.0-rc.1", "1.0.0", "1.1.0", "2.0.0"]
POOL = {("plain", "libz"): PLAIN_V, ("plain", "app"): ["1.0.0", "2.0.0"], ("wren", "w"): WREN_V}
APP_REQ = {"1.0.0": [req("libz", "1.0.0", "1.2.0")], "2.0.0": [req("libz", "1.2.0", None)]}


@contextlib.contextmanager
def use_base(url):
    u = urllib.parse.urlparse(url)
    old = (lib.HOST, lib.PORT)
    lib.HOST, lib.PORT = u.hostname, u.port or 80
    try:
        yield
    finally:
        lib.HOST, lib.PORT = old


def rand_range(rnd, eco, pkg):
    vs = POOL[(eco, pkg)]
    while True:
        a = rnd.choice([None] + vs)
        b = rnd.choice([None] + vs)
        if a is None or b is None or cmp(eco, a, b) < 0:
            return R(a, b)


class History:
    def __init__(self, seed, ndeps=3, accept_prob=0.12, late_prob=0.3):
        self.rnd = random.Random(seed)
        self.seed = seed
        self.deps = [{"deployment_id": f"d{i}", "team_id": "t1" if i % 2 else "t2", "criticality": self.rnd.randint(1, 5),
                      "windows": sorted(self.rnd.sample(range(7), self.rnd.randint(2, 7)))} for i in range(1, ndeps + 1)]
        reset(base_reset(deployments=self.deps))
        self.m = Model4(self.deps)
        self.nadv = 0
        self.ntick = 0
        self.accept_prob, self.late_prob = accept_prob, late_prob
        self.refused = 0
        for (eco, pkg), vs in POOL.items():
            for v in vs:
                rq = APP_REQ.get(v, []) if pkg == "app" else []
                r = release(pkg, v, 0, eco=eco if eco != "plain" else None, requires=rq)
                assert r.status == 201, r
                self.m.release(eco, pkg, v, 0, rq)
        self.log = []          # (what, status) for debugging

    # --------------------------------------------------------------- helpers
    def day(self, kind="other"):
        h = self.m.highest
        if kind == "scan" and self.rnd.random() < self.late_prob and h > 0:
            return self.rnd.randint(max(0, h - 14), h)
        return h + self.rnd.choice([0, 0, 1, 1, 2, 3])

    def expect(self, r, status, code=None, what=""):
        self.log.append((what, r.status, r.raw[:200]))
        assert r.status == status and (code is None or r.code == code), (self.seed, what, status, code, r)

    # --------------------------------------------------------------- operations
    def op_scan(self):
        dep = self.rnd.choice(self.deps)["deployment_id"]
        keys = self.rnd.sample(sorted(POOL), self.rnd.randint(0, 3))
        pk = [(e, p, self.rnd.choice(POOL[(e, p)])) for (e, p) in keys]
        day = self.day("scan")
        r = scan(dep, day, pk)
        self.expect(r, 200, what=("scan", dep, day, pk))
        self.m.scan(dep, day, pk)
        # the deployment answer: last scan in moment order is the current one
        d = self.m.live().deployment(dep)
        got = r.body["deployment"]
        assert got == d, (self.seed, "scan response", got, d)

    def op_stale_scan(self):
        h = self.m.highest
        if h < 16:
            return
        dep = self.rnd.choice(self.deps)["deployment_id"]
        day = h - 15
        r = scan(dep, day, [])
        self.expect(r, 409, "stale_time", ("stale scan", dep, day))
        self.refused += 1

    def op_stale_other(self):
        h = self.m.highest
        if h < 1:
            return
        r = self.rnd.choice([lambda: release("libz", "9.0.0", h - 1), lambda: change("d1", h - 1, criticality=2),
                             lambda: advisory("ZZ", "libz", [R(None, None)], 5, h - 1)])()
        self.expect(r, 409, "stale_time", "stale other")
        self.refused += 1

    def op_advisory(self):
        if self.nadv >= 8:
            return
        eco, pkg = self.rnd.choice([k for k in POOL if k[1] != "app"] + [("plain", "app")])
        self.nadv += 1
        aid = f"A{self.nadv}"
        ranges = [rand_range(self.rnd, eco, pkg) for _ in range(self.rnd.randint(1, 2))]
        sev = self.rnd.choice([5, 39, 40, 69, 70, 89, 90, 100])
        day = self.day()
        r = advisory(aid, pkg, ranges, sev, day, eco=eco if eco != "plain" else None)
        self.expect(r, 201, what=("advisory", aid))
        self.m.advisory(aid, eco, pkg, ranges, sev, day)

    def live_advs(self, **flt):
        v = self.m.live()
        return [a for a in sorted(v.advs.values(), key=lambda x: x["aid"])
                if (a["withdrawn"] is None) and all(f(a, v) for f in flt.values())]

    def op_amend(self):
        advs = self.live_advs()
        if not advs:
            return
        a = self.rnd.choice(advs)
        eco, pkg = a["eco"], a["pkg"]
        kw, mk = {}, {}
        if self.rnd.random() < 0.7:
            kw["ranges"] = mk["ranges"] = [rand_range(self.rnd, eco, pkg) for _ in range(self.rnd.randint(1, 2))]
        if self.rnd.random() < 0.7 or not kw:
            kw["severity"] = mk["sev"] = self.rnd.choice([5, 39, 40, 69, 70, 89, 90, 100])
        day = self.day()
        r = amend(a["aid"], day, **kw)
        self.expect(r, 200, what=("amend", a["aid"], day, kw))
        self.m.amend(a["aid"], day, **mk)
        assert r.body["advisory"] == self.m.live().advisory_record(a["aid"]), (self.seed, r.body, "amend record")

    def op_withdraw(self):
        advs = self.live_advs()
        if not advs:
            return
        a = self.rnd.choice(advs)
        day = self.day()
        r = withdraw(a["aid"], day)
        self.expect(r, 200, what=("withdraw", a["aid"], day))
        self.m.withdraw(a["aid"], day)
        assert r.body["advisory"] == self.m.live().advisory_record(a["aid"]), (self.seed, "withdraw record")
        # withdrawn: further requests are 409 withdrawn
        k = self.rnd.choice([lambda: amend(a["aid"], self.m.highest, severity=1),
                             lambda: withdraw(a["aid"], self.m.highest),
                             lambda: flag(a["aid"], self.m.highest)])
        self.expect(k(), 409, "withdrawn", "after withdrawal")
        self.refused += 1

    def op_flag(self):
        v = self.m.live()
        advs = [a for a in self.live_advs() if a["aid"] not in v.exploited_day]
        if not advs:
            return
        a = self.rnd.choice(advs)
        day = self.day()
        if self.rnd.random() < 0.6:
            since = self.rnd.randint(a["published"], day)
            r = flag(a["aid"], day, since=since)
            self.expect(r, 200, what=("flag", a["aid"], day, since))
            self.m.flag(a["aid"], day, since)
            assert r.body["advisory"]["exploited_day"] == since
        else:
            r = flag(a["aid"], day)
            self.expect(r, 200, what=("flag", a["aid"], day))
            self.m.flag(a["aid"], day)
        assert r.body["advisory"] == self.m.live().advisory_record(a["aid"]), (self.seed, "flag record")

    def op_flag_before_publication(self):
        v = self.m.live()
        advs = [a for a in self.live_advs() if a["aid"] not in v.exploited_day and a["published"] > 0]
        if not advs:
            return
        a = self.rnd.choice(advs)
        r = flag(a["aid"], self.m.highest, since=a["published"] - 1)
        self.expect(r, 409, "before_publication", ("flag before pub", a["aid"]))
        self.refused += 1

    def op_change(self):
        dep = self.rnd.choice(self.deps)["deployment_id"]
        kw = {}
        if self.rnd.random() < 0.7:
            kw["criticality"] = self.rnd.randint(1, 5)
        if self.rnd.random() < 0.4 or not kw:
            kw["windows"] = sorted(self.rnd.sample(range(7), self.rnd.randint(1, 7)))
        day = self.day()
        r = change(dep, day, **kw)
        self.expect(r, 200, what=("change", dep, day, kw))
        self.m.change(dep, day, crit=kw.get("criticality"), windows=kw.get("windows"))

    def op_tick(self):
        self.ntick += 1
        day = self.m.highest + self.rnd.choice([1, 1, 2, 4])
        r = release("tick", f"1.{self.ntick}.0", day)
        self.expect(r, 201, what=("tick", day))
        self.m.release("plain", "tick", f"1.{self.ntick}.0", day)

    def op_accept(self):
        v = self.m.live()
        pairs = sorted(v.open)
        if self.rnd.random() < 0.8 and pairs:
            dep, aid = self.rnd.choice(pairs)
            day = self.day()
            until = day + self.rnd.choice([0, 1, 3, 8, 20])
            r = accept(dep, aid, until, day)
            self.expect(r, 201, what=("accept", dep, aid, until, day))
            assert r.body == {"acceptance": {"deployment_id": dep, "advisory_id": aid, "from": day, "until": until}}, r
            self.m.accept(dep, aid, until, day)
        else:
            dep = self.rnd.choice(self.deps)["deployment_id"]
            aid = self.rnd.choice(["NOPE"] + [a["aid"] for a in v.advs.values()])
            if (dep, aid) in v.open:
                return
            day = self.m.highest + 1
            r = accept(dep, aid, day + 3, day)
            self.expect(r, 409, "not_exposed", ("accept refused", dep, aid))
            self.refused += 1

    def op_plan(self):
        day = self.m.highest + self.rnd.choice([0, 1])
        if day in self.m.plans:
            return
        r = plan(day, self.rnd.choice([0, 1, 2, 5, 12]))
        self.expect(r, 201, what=("plan", day))
        self.m.plan_made(day)

    def op_yank(self):
        v = self.m.live()
        cands = [(e, p, t) for (e, p), lst in sorted(v.releases.items()) if p != "tick" for t, _ in lst
                 if (e, p, t) not in v.yanked]
        if not cands:
            return
        e, p, t = self.rnd.choice(cands)
        day = self.day()
        r = yank(p, t, day, eco=e if e != "plain" else None)
        self.expect(r, 200, what=("yank", e, p, t, day))
        self.m.yank(e, p, t, day)

    def op_freeze(self):
        dep = self.rnd.choice(self.deps)["deployment_id"]
        day = self.day()
        frm = day + self.rnd.randint(0, 6)
        until = frm + self.rnd.randint(0, 3)
        r = freeze(dep, frm, until, day)
        self.expect(r, 201, what=("freeze", dep, frm, until, day))
        self.m.freeze(dep, frm, until, day)

    STEPS = [("op_yank", 2), ("op_freeze", 3), ("op_scan", 30), ("op_advisory", 8), ("op_amend", 9), ("op_withdraw", 3), ("op_flag", 5), ("op_change", 4),
           ("op_tick", 5), ("op_accept", 9), ("op_stale_scan", 2), ("op_stale_other", 2), ("op_flag_before_publication", 1),
           ("op_plan", 3)]

    def step(self):
        names, weights = zip(*self.STEPS)
        getattr(self, self.rnd.choices(names, weights)[0])()

    def run(self, n):
        for _ in range(n):
            self.step()
        return self

    # --------------------------------------------------------------- comparisons
    def pairs(self, limit=None):
        h = self.m.highest
        allp = [(a, k) for a in range(h + 1) for k in range(a, h + 1)]
        if limit and len(allp) > limit:
            sel = self.rnd.sample(allp, limit)
            sel += [(a, h) for a in range(h + 1)] + [(h, h)]
            return sorted(set(sel))
        return allp

    def compare(self, a=None, k=None, token=OPS):
        v = self.m.view(a, k)
        want = v.exposures()
        got = view_exposures(a, k, token=token)
        assert got == want, (self.seed, "exposures", a, k, "\n got ", got, "\n want", want)
        sm = summary(q(as_of=a, known=k))
        assert sm.status == 200, sm
        assert sm.body == v.summary(), (self.seed, "summary", a, k, sm.body, v.summary())

    def compare_all(self, limit=150):
        self.compare()
        for a in range(self.m.highest + 1):
            self.compare(a)
        for a, k in self.pairs(limit):
            self.compare(a, k)
        # deployments
        for d in self.deps:
            dep = d["deployment_id"]
            for a in sorted({0, self.m.highest, *self.rnd.sample(range(self.m.highest + 1), min(4, self.m.highest + 1))}):
                r = deployment(dep, qs=q(as_of=a))
                assert r.status == 200, r
                assert r.body == {"deployment": self.m.view(a).deployment(dep)}, (self.seed, "deployment", dep, a, r.body)
            r = deployment(dep)
            assert r.body == {"deployment": self.m.live().deployment(dep)}, (self.seed, "deployment live", dep)
        for aid in sorted(self.m.live().advs):
            r = get_adv(aid)
            assert r.body == {"advisory": self.m.live().advisory_record(aid)}, (self.seed, "advisory", aid, r.body)
        # teams see only their own
        for tok, team in ((T1, "t1"), (T2, "t2")):
            want = [e for e in self.m.live().exposures() if self.m.deps0[e["deployment_id"]]["team_id"] == team]
            assert view_exposures(None, None, token=tok) == want, (self.seed, "team view", team)

    def snapshot(self, pairs):
        return {(a, k): (view_exposures(a, k), summary(q(as_of=a, known=k)).body) for a, k in pairs}

    def raw_snapshot(self, pairs):
        out = {}
        for a, k in pairs:
            out[(a, k)] = (call("GET", "/exposures" + q(as_of=a, known=k, limit=500), token=OPS).raw,
                           call("GET", "/summary" + q(as_of=a, known=k), token=OPS).raw)
        return out
