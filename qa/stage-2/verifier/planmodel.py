"""Plan oracle + invariant checker for Stage 2 (slots, yanks, freezes, windows), written from stage-2.md/stage-1.md."""
import random
import oracle
from common import *

POOL = {
    "plain": ["1.0.0", "1.1.0", "1.2.0", "2.0.0", "2.1.0", "3.0.0"],
    "wren": ["1.0.0-rc.1", "1.0.0", "1.1.0-beta", "1.1.0", "1.2.0+b", "2.0.0"],
    "heron": ["1.0", "1.1", "1.2rc1", "1.2", "1.2.post1", "2.0"],
    "crane": ["1.0", "1.1~rc1", "1.1", "1.1-2", "1.2", "2:0.1"],
}
ECOS = ["plain", "wren", "heron", "crane"]


def alias(eco, v):
    if eco == "wren":
        return v + ("+x" if "+" not in v else "")
    if eco == "heron" and v.replace(".", "").isdigit() and "!" not in v:
        return v + ".0"
    if eco == "crane" and "-" not in v:
        return v + "-0"
    return v


class World:
    def __init__(self):
        self.releases = {}   # (eco,pkg) -> [text]
        self.yanked = {}     # (eco,pkg) -> [text]
        self.adv = {}        # id -> dict(eco,pkg,ranges,sev,exploited_day)
        self.run = {}        # dep -> {(eco,pkg): text}
        self.dep = {}        # dep -> dict(crit, windows)
        self.freezes = {}    # dep -> [(from,until)]
        self.plan_days = []

    def cmp(self, eco, a, b):
        return oracle.cmp(eco, a, b)

    def released_ok(self, eco, pkg):
        ys = self.yanked.get((eco, pkg), [])
        return [v for v in self.releases.get((eco, pkg), []) if not any(self.cmp(eco, v, y) == 0 for y in ys)]

    def inside(self, eco, v, ranges):
        for r in ranges:
            lo, hi = r["introduced"], r["fixed"]
            if (lo is None or self.cmp(eco, v, lo) >= 0) and (hi is None or self.cmp(eco, v, hi) < 0):
                return True
        return False

    def frozen(self, d, day):
        return any(a <= day <= b for a, b in self.freezes.get(d, []))

    def eligible_dep(self, d, day):
        return (day % 7) in self.dep[d]["windows"] and not self.frozen(d, day)

    def open_exposures(self):
        out = []
        for d, pk in self.run.items():
            for (eco, pkg), v in pk.items():
                for aid, a in self.adv.items():
                    if a["eco"] == eco and a["pkg"] == pkg and self.inside(eco, v, a["ranges"]):
                        out.append((d, aid, eco, pkg, v))
        return out

    # ---- weights (no changes of criticality after setup in these scenarios)
    def weight(self, d, aid, day, opened):
        a = self.adv[aid]
        sev = a["sev"]
        fb = opened + (7 if sev >= 90 else 30 if sev >= 70 else 90 if sev >= 40 else 180)
        w = self.dep[d]["crit"] * sev
        if a["exploited_day"] is not None and a["exploited_day"] <= day:
            w *= 10
        if day > fb:
            w *= 5
        return w

    def slot_key(self, eco, pkg, ver, i):
        if eco == "plain":
            return ("plain", d_unique(i))
        # canonical class: find released rep
        for r in self.releases[(eco, pkg)]:
            if self.cmp(eco, r, ver) == 0:
                return (eco, pkg, r)
        return (eco, pkg, ver)

    def slots_used(self, ups):
        keys = set()
        for i, u in enumerate(ups):
            keys.add(self.slot_key(u["ecosystem"], u["package"], u["version"], i))
        return len(keys)


def d_unique(i):
    return ("plain-upgrade", i)


def check_plan(w, plan, opened, day, slots):
    """Return list of violations (empty = plan satisfies rules 1-5 as amended)."""
    bad = []
    ups = plan["upgrades"]
    seen = set()
    for u in ups:
        k = (u["deployment_id"], u["ecosystem"], u["package"])
        if k in seen:
            bad.append("two upgrades for %s" % (k,))
        seen.add(k)
        d, eco, pkg, ver = k[0], k[1], k[2], u["version"]
        if d not in w.dep:
            bad.append("unknown dep %s" % d); continue
        if (day % 7) not in w.dep[d]["windows"]:
            bad.append("%s upgraded outside windows on day %d" % (d, day))
        if w.frozen(d, day):
            bad.append("%s upgraded while frozen on day %d" % (d, day))
        if (eco, pkg) not in w.run[d]:
            bad.append("%s does not run %s %s" % (d, eco, pkg)); continue
        if not any(w.cmp(eco, ver, r) == 0 for r in w.released_ok(eco, pkg)):
            bad.append("upgrade %s to unreleased/yanked %s" % (k, ver))
        if w.cmp(eco, ver, w.run[d][(eco, pkg)]) <= 0:
            bad.append("upgrade %s to %s not newer than %s" % (k, ver, w.run[d][(eco, pkg)]))
    used = w.slots_used(ups)
    if used > slots:
        bad.append("plan takes %d slots > %d" % (used, slots))
    if used < slots:
        for (d, aid, eco, pkg, v) in w.open_exposures():
            if (d, eco, pkg) in seen or not w.eligible_dep(d, day):
                continue
            for c in w.released_ok(eco, pkg):
                if w.cmp(eco, c, v) > 0 and not w.inside(eco, c, w.adv[aid]["ranges"]):
                    bad.append("rule 4: plan uses %d<%d slots but %s %s %s could be upgraded to %s closing %s" % (used, slots, d, eco, pkg, c, aid))
                    break
    return bad


def policy_plan(w, day, slots, opened):
    """Amended starting policy (S2): returns set of (d,eco,pkg,version)."""
    rows = []
    for (d, aid, eco, pkg, v) in w.open_exposures():
        if not w.eligible_dep(d, day):
            continue
        closers = [c for c in w.released_ok(eco, pkg) if w.cmp(eco, c, v) > 0 and not w.inside(eco, c, w.adv[aid]["ranges"])]
        if not closers:
            continue
        rows.append((-w.weight(d, aid, day, opened[(d, aid)]), d, aid, eco, pkg, v))
    rows.sort()
    plan = {}
    keys = []

    def used():
        return len(set(keys))
    n = 0
    for (_, d, aid, eco, pkg, v) in rows:
        if (d, eco, pkg) in plan:
            continue
        cands = [c for c in w.released_ok(eco, pkg) if w.cmp(eco, c, v) > 0 and not w.inside(eco, c, w.adv[aid]["ranges"])]
        cands.sort(key=lambda c: __import__("functools").cmp_to_key(lambda a, b: w.cmp(eco, a, b))(c))
        for c in cands:
            if eco == "plain":
                k = ("p", n)
            else:
                k = (eco, pkg, next(r for r in w.releases[(eco, pkg)] if w.cmp(eco, r, c) == 0))
            if len(set(keys) | {k}) <= slots:
                keys.append(k)
                plan[(d, eco, pkg)] = c
                n += 1
                break
    return plan


def build_scenario(seed):
    """Create state through the API and mirror it in a World. Returns (world, opened{(d,aid):day})."""
    rnd = random.Random(seed)
    w = World()
    nd = 8
    deps = []
    for i in range(nd):
        wins = sorted(rnd.sample(range(7), rnd.choice([3, 5, 7])))
        deps.append({"deployment_id": "d%02d" % i, "team_id": "t1" if i % 2 else "t2", "criticality": rnd.randint(1, 5), "windows": wins})
        w.dep["d%02d" % i] = {"crit": deps[-1]["criticality"], "windows": wins}
        w.run["d%02d" % i] = {}
    std_reset(deployments=deps)
    pkgs = []
    for e in ECOS:
        for p in ["alpha", "beta", "libz"][: rnd.choice([2, 3])]:
            pkgs.append((e, p))
    for (e, p) in pkgs:
        vs = sorted(rnd.sample(POOL[e], rnd.randint(3, len(POOL[e]))), key=lambda v: __import__("functools").cmp_to_key(lambda a, b: oracle.cmp(e, a, b))(v))
        w.releases[(e, p)] = vs
        for v in vs:
            s, j = release(p, v, 0, eco=e)
            assert s == 201, (e, p, v, j)
    opened = {}
    for d in w.run:
        chosen = rnd.sample(pkgs, rnd.randint(2, min(7, len(pkgs))))
        run = {}
        for (e, p) in chosen:
            v = rnd.choice(w.releases[(e, p)][:3])
            run[(e, p)] = alias(e, v) if rnd.random() < 0.3 else v
        w.run[d] = run
    n_adv = rnd.randint(5, 12)
    for i in range(n_adv):
        e, p = rnd.choice(pkgs)
        vs = w.releases[(e, p)]
        a, b = sorted(rnd.sample(vs, 2), key=lambda v: __import__("functools").cmp_to_key(lambda x, y: oracle.cmp(e, x, y))(v))
        ranges = [{"introduced": rnd.choice([None, a]), "fixed": b}]
        sev = rnd.choice([10, 45, 75, 95, 60])
        aid = "A%02d" % i
        s, j = advisory(aid, p, ranges, sev=sev, lik=100, day=0, eco=e)
        assert s == 201, j
        w.adv[aid] = {"eco": e, "pkg": p, "ranges": ranges, "sev": sev, "exploited_day": None}
    for d, run in w.run.items():
        s, j = scan(d, [(e, p, v) for (e, p), v in run.items()], 1)
        assert s == 200, j
    for aid in rnd.sample(sorted(w.adv), min(2, len(w.adv))):
        s, j = post("/advisories/%s/exploited" % aid, FEED, {"day": 2})
        assert s == 200, j
        w.adv[aid]["exploited_day"] = 2
    # yanks
    for (e, p) in rnd.sample(pkgs, min(5, len(pkgs))):
        v = rnd.choice(w.releases[(e, p)])
        body = {"package": p, "version": alias(e, v) if rnd.random() < 0.5 else v, "day": 3, "ecosystem": e}
        s, j = post("/yanks", FEED, body)
        assert s == 200, (body, j)
        assert j["yank"] == {"ecosystem": e, "package": p, "version": v, "day": 3}, j
        w.yanked.setdefault((e, p), []).append(v)
    # freezes
    for d in rnd.sample(sorted(w.run), 3):
        f = rnd.randint(7, 12)
        u = f + rnd.randint(0, 3)
        s, j = post("/freezes", OPS, {"deployment_id": d, "from": f, "until": u, "day": 4})
        assert s == 201, j
        w.freezes.setdefault(d, []).append((f, u))
    for e in expos(OPS, "?limit=500")["exposures"]:
        opened[(e["deployment_id"], e["advisory_id"])] = e["opened_day"]
    return w, opened
