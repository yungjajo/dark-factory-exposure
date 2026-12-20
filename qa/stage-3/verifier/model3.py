"""Independent Stage-3 reference model, written from stage-3.md / stage-2.md / stage-1.md only.

 * via(): top-level packages / reachability (stage-3 "Top-level packages")
 * d6_ok(): rule 3 (third sentence) for one deployment's upgrade set
 * check_plan(): rules 1-3 and 5 plus an exhaustive rule 4 (no cut-offs)
 * policy_plan(): the amended starting policy, walk + minimal-set step
Nothing here reads any candidate source.
"""
import itertools
from functools import cmp_to_key
import oracle


class W:
    def __init__(self):
        self.releases = {}   # (eco,pkg) -> [(text, requires)]   requires = [{"package":..,"range":{..}}]
        self.yanked = {}     # (eco,pkg) -> [text]
        self.adv = {}        # id -> dict(eco,pkg,ranges,sev,exploited_day)
        self.run = {}        # dep -> {(eco,pkg): text}
        self.dep = {}        # dep -> dict(crit, windows)
        self.freezes = {}    # dep -> [(from,until)]

    # ----- versions
    def cmp(self, eco, a, b):
        return oracle.cmp(eco, a, b)

    def inside_range(self, eco, v, r):
        lo, hi = r["introduced"], r["fixed"]
        return (lo is None or self.cmp(eco, v, lo) >= 0) and (hi is None or self.cmp(eco, v, hi) < 0)

    def inside(self, eco, v, ranges):
        return any(self.inside_range(eco, v, r) for r in ranges)

    def release_of(self, eco, pkg, ver):
        for (t, rq) in self.releases.get((eco, pkg), []):
            if self.cmp(eco, t, ver) == 0:
                return t, rq
        return None

    def requires_of(self, eco, pkg, ver):
        r = self.release_of(eco, pkg, ver)
        return r[1] if r else []

    def released_ok(self, eco, pkg):
        ys = self.yanked.get((eco, pkg), [])
        return [t for (t, _) in self.releases.get((eco, pkg), []) if not any(self.cmp(eco, t, y) == 0 for y in ys)]

    # ----- dependency graph of a deployment's run map
    def edges(self, run):
        """{(eco,pkg): set of (eco,pkg)} : requirement edges between packages the deployment runs (holding or not)."""
        out = {k: set() for k in run}
        for (eco, pkg), v in run.items():
            for rq in self.requires_of(eco, pkg, v):
                q = (eco, rq["package"])
                if q in run and q != (eco, pkg):
                    out[(eco, pkg)].add(q)
        return out

    def via(self, run):
        """{(eco,pkg): [top-level package names sorted]}"""
        ed = self.edges(run)
        required = set()
        for p, qs in ed.items():
            for q in qs:
                required.add(q)
        tops = [p for p in run if p not in required]
        res = {p: set() for p in run}
        for t in tops:
            seen, st = {t}, [t]
            while st:
                x = st.pop()
                for y in ed[x]:
                    if y not in seen:
                        seen.add(y)
                        st.append(y)
            for x in seen:
                res[x].add(t[1])
        return {p: sorted(s) for p, s in res.items()}

    # ----- weights
    def eligible_dep(self, d, day):
        fr = any(a <= day <= b for a, b in self.freezes.get(d, []))
        return (day % 7) in self.dep[d]["windows"] and not fr

    def open_exposures(self):
        out = []
        for d, pk in self.run.items():
            for (eco, pkg), v in pk.items():
                for aid, a in self.adv.items():
                    if a["eco"] == eco and a["pkg"] == pkg and self.inside(eco, v, a["ranges"]):
                        out.append((d, aid, eco, pkg, v))
        return out

    def weight(self, d, aid, day, fix_by):
        a = self.adv[aid]
        w = self.dep[d]["crit"] * a["sev"]
        if a["exploited_day"] is not None and a["exploited_day"] <= day:
            w *= 10
        if day > fix_by:
            w *= 5
        return w

    # ----- rule 3
    def d6_ok(self, run, E):
        """run: {(eco,pkg):ver}; E: {(eco,pkg):newver} (all upgrades of ONE deployment on the day)."""
        R2 = dict(run)
        R2.update(E)
        for (eco, p), v in R2.items():
            for rq in self.requires_of(eco, p, v):
                q = (eco, rq["package"])
                if (eco, p) in E or q in E:
                    if q not in R2 or not self.inside_range(eco, R2[q], rq["range"]):
                        return False
        return True

    def slot_keys(self, ups):
        """ups: iterable of (d,eco,pkg,ver)"""
        keys = set()
        for i, (d, eco, pkg, ver) in enumerate(sorted(ups)):
            if eco == "plain":
                keys.add(("plain", d, pkg))
            else:
                r = self.release_of(eco, pkg, ver)
                keys.add((eco, pkg, r[0] if r else ver))
        return keys

    def cands(self, d, eco, pkg):
        cur = self.run[d][(eco, pkg)]
        cs = [c for c in self.released_ok(eco, pkg) if self.cmp(eco, c, cur) > 0]
        return sorted(cs, key=cmp_to_key(lambda a, b: self.cmp(eco, a, b)))

    def closes(self, d, eco, pkg, newv, aid):
        a = self.adv[aid]
        return not self.inside(eco, newv, a["ranges"])

    def sets_for(self, d, E, plan_ups, slots, day):
        """All nonempty S (dict (eco,pkg)->ver) over packages of d not in E such that E+S satisfies rule 3 incl. slots.
        plan_ups: all (d,eco,pkg,ver) of the plan so far (incl. d's E)."""
        if not self.eligible_dep(d, day):
            return
        run = self.run[d]
        free = [k for k in sorted(run) if k not in E]
        choices = [[None] + self.cands(d, k[0], k[1]) for k in free]
        for combo in itertools.product(*choices):
            S = {k: v for k, v in zip(free, combo) if v is not None}
            if not S:
                continue
            E2 = dict(E)
            E2.update(S)
            if not self.d6_ok(run, E2):
                continue
            ups = set(plan_ups) | {(d, k[0], k[1], v) for k, v in S.items()}
            if len(self.slot_keys(ups)) > slots:
                continue
            yield S

    def set_closes(self, d, S):
        """exposure (aid,eco,pkg) of d closed by S, or []"""
        out = []
        for (dd, aid, eco, pkg, v) in self.open_exposures():
            if dd == d and (eco, pkg) in S and self.closes(d, eco, pkg, S[(eco, pkg)], aid):
                out.append((aid, eco, pkg))
        return out


def plan_by_dep(plan):
    by = {}
    for u in plan["upgrades"]:
        by.setdefault(u["deployment_id"], {})[(u["ecosystem"], u["package"])] = u["version"]
    return by


def check_plan(w, plan, day, slots):
    """Violations of rules 1-3, 5 (as amended) and the exhaustive rule 4. [] = valid."""
    bad = []
    ups = plan["upgrades"]
    seen = set()
    tuples = []
    for u in ups:
        k = (u["deployment_id"], u["ecosystem"], u["package"])
        if k in seen:
            bad.append("two upgrades for %s" % (k,))
        seen.add(k)
        d, eco, pkg, ver = k[0], k[1], k[2], u["version"]
        tuples.append((d, eco, pkg, ver))
        if d not in w.dep:
            bad.append("unknown dep %s" % d)
            continue
        if (day % 7) not in w.dep[d]["windows"]:
            bad.append("%s outside windows on day %d" % (d, day))
        if any(a <= day <= b for a, b in w.freezes.get(d, [])):
            bad.append("%s frozen on day %d" % (d, day))
        if (eco, pkg) not in w.run[d]:
            bad.append("%s does not run %s %s" % (d, eco, pkg))
            continue
        if not any(w.cmp(eco, ver, r) == 0 for r in w.released_ok(eco, pkg)):
            bad.append("upgrade %s to unreleased/yanked %s" % (k, ver))
        elif w.release_of(eco, pkg, ver) and w.release_of(eco, pkg, ver)[0] != ver:
            bad.append("upgrade %s to %s must be named as released (%s)" % (k, ver, w.release_of(eco, pkg, ver)[0]))
        if w.cmp(eco, ver, w.run[d][(eco, pkg)]) <= 0:
            bad.append("upgrade %s to %s not newer than %s" % (k, ver, w.run[d][(eco, pkg)]))
    if bad:
        return bad
    used = len(w.slot_keys(tuples))
    if used > slots:
        bad.append("plan takes %d slots > %d" % (used, slots))
    by = plan_by_dep(plan)
    for d, E in by.items():
        if not w.d6_ok(w.run[d], E):
            bad.append("rule 3 (requirements) broken on %s by %s" % (d, E))
    if bad:
        return bad
    if used < slots:
        for d in sorted(w.dep):
            E = by.get(d, {})
            for S in w.sets_for(d, E, tuples, slots, day):
                cl = w.set_closes(d, S)
                if cl:
                    bad.append("rule 4: plan takes %d<%d slots but %s could add %s closing %s" % (used, slots, d, S, cl))
                    break
    return bad


def policy_plan(w, day, slots, fix_by):
    """Amended starting policy. fix_by: {(d,aid): int}. Returns (plan{(d,eco,pkg):ver}, ambiguous: bool)."""
    rows = []
    for (d, aid, eco, pkg, v) in w.open_exposures():
        if not w.eligible_dep(d, day):
            continue
        if not any(w.closes(d, eco, pkg, c, aid) for c in w.cands(d, eco, pkg)):
            continue
        rows.append((-w.weight(d, aid, day, fix_by[(d, aid)]), d, aid, eco, pkg, v))
    rows.sort()
    plan = {}
    ambiguous = False

    def ups():
        return {(d, e, p, v) for (d, e, p), v in plan.items()}

    while True:
        added = False
        for (_, d, aid, eco, pkg, v) in rows:
            if (d, eco, pkg) in plan:
                continue
            E = {(e, p): vv for (dd, e, p), vv in plan.items() if dd == d}
            for c in w.cands(d, eco, pkg):
                if not w.closes(d, eco, pkg, c, aid):
                    continue
                E2 = dict(E)
                E2[(eco, pkg)] = c
                if not w.d6_ok(w.run[d], E2):
                    continue
                if len(w.slot_keys(ups() | {(d, eco, pkg, c)})) > slots:
                    continue
                plan[(d, eco, pkg)] = c
                added = True
                break
            if added:
                break
        if added:
            continue
        # no single upgrade: smallest set closing the first closable exposure
        picked = None
        for (_, d, aid, eco, pkg, v) in rows:
            E = {(e, p): vv for (dd, e, p), vv in plan.items() if dd == d}
            best = []
            for S in w.sets_for(d, E, ups(), slots, day):
                if (eco, pkg) in S and w.closes(d, eco, pkg, S[(eco, pkg)], aid):
                    best.append(S)
            if best:
                m = min(len(s) for s in best)
                mins = [s for s in best if len(s) == m]
                if len(mins) > 1:
                    # tie-break is free in the spec; flag unless all minimal sets are the same set
                    ambiguous = True
                picked = (d, mins[0])
                break
        if not picked:
            break
        d, S = picked
        for (e, p), vv in S.items():
            plan[(d, e, p)] = vv
    return plan, ambiguous
