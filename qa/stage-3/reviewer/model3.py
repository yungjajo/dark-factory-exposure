"""Independent model of Exposure Stage 3 (reviewer, written from stage-1/2/3 specs only).

World: releases (with requires), advisories, scans, changes, yanks, freezes; history snapshots per day (as_of);
exposures with opened_day/fix_by; via; summary/deployment views; rule 3/4 (D6/D7) brute-force plan oracle and the
D8 starting-policy oracle.  Versions use lib.cmp (stage-2 oracle).
"""
import copy
import itertools

from lib import cmp, in_ranges, vcmp_key, parse


def fix_off(sev):
    return 7 if sev >= 90 else 30 if sev >= 70 else 90 if sev >= 40 else 180


class World:
    def __init__(self, deps):
        self.deps0 = {d["deployment_id"]: d for d in deps}
        self.crit = {d["deployment_id"]: d["criticality"] for d in deps}
        self.win = {d["deployment_id"]: list(d["windows"]) for d in deps}
        self.rel = {}        # (eco,pkg) -> [(text, requires)]
        self.yanked = set()  # (eco,pkg,text)
        self.advs = {}       # id -> dict(ecosystem, package, ranges, severity, exploited_day)
        self.run = {}        # dep -> {(eco,pkg): text}
        self.last_scan = {}  # dep -> day
        self.open = {}       # (dep,aid) -> opened_day
        self.freezes = {}    # dep -> [(from, until)]
        self.hist = {}       # day -> snapshot (state at end of that day), filled by end_day()
        self.highest = 0

    # ---- lookups
    def find_release(self, eco, pkg, v):
        for t, rq in self.rel.get((eco, pkg), []):
            if cmp(eco, t, v) == 0:
                return t, rq
        return None

    def requires_of(self, eco, pkg, v):
        r = self.find_release(eco, pkg, v)
        return r[1] if r else []

    def frozen(self, dep, day):
        return any(a <= day <= b for a, b in self.freezes.get(dep, []))

    # ---- holds
    def holds(self):
        out = set()
        for dep, run in self.run.items():
            for (eco, pkg), v in run.items():
                for aid, a in self.advs.items():
                    if (a["ecosystem"], a["package"]) == (eco, pkg) and in_ranges(eco, v, a["ranges"]):
                        out.add((dep, aid))
        return out

    def _sync(self, day):
        h = self.holds()
        for k in list(self.open):
            if k not in h:
                del self.open[k]
        for k in h:
            if k not in self.open:
                self.open[k] = day

    # ---- events
    def release(self, eco, pkg, ver, day, requires=None):
        self.rel.setdefault((eco, pkg), []).append((ver, requires or []))
        self.highest = max(self.highest, day)

    def advisory(self, aid, eco, pkg, ranges, sev, day):
        self.advs[aid] = {"ecosystem": eco, "package": pkg, "ranges": ranges, "severity": sev, "exploited_day": None}
        self.highest = max(self.highest, day)
        self._sync(day)

    def exploit(self, aid, day):
        self.advs[aid]["exploited_day"] = day
        self.highest = max(self.highest, day)

    def scan(self, dep, day, pkgs):
        self.run[dep] = {(e, p): v for e, p, v in pkgs}
        self.last_scan[dep] = day
        self.highest = max(self.highest, day)
        self._sync(day)

    def change(self, dep, day, crit=None, windows=None):
        if crit is not None:
            self.crit[dep] = crit
        if windows is not None:
            self.win[dep] = list(windows)
        self.highest = max(self.highest, day)

    def yank(self, eco, pkg, ver):
        t, _ = self.find_release(eco, pkg, ver)
        self.yanked.add((eco, pkg, t))

    def touch(self, day):
        self.highest = max(self.highest, day)

    def end_day(self, day):
        """Snapshot the state after every request of `day` (call when no more requests of `day` follow)."""
        snap = copy.deepcopy({k: v for k, v in self.__dict__.items() if k != "hist"})
        self.hist[day] = snap

    def at(self, day):
        """Snapshot as a World view as of `day` (end of that day)."""
        days = [d for d in self.hist if d <= day]
        if not days:
            w = World(list(self.deps0.values()))
            return w
        w = World(list(self.deps0.values()))
        w.__dict__.update(copy.deepcopy(self.hist[max(days)]))
        w.hist = {}
        return w

    # ---- derived views (for the state held in `self`, evaluated on `day`)
    def via(self, dep, eco, pkg):
        run = self.run.get(dep, {})
        edges = {}
        for (e, p), v in run.items():
            edges[(e, p)] = [(e, rq["package"]) for rq in self.requires_of(e, p, v) if (e, rq["package"]) in run]
        incoming = set()
        for a, bs in edges.items():
            for b in bs:
                if b != a:
                    incoming.add(b)
        tops = [k for k in run if k not in incoming]
        res = set()
        for t in tops:
            seen, st = {t}, [t]
            while st:
                x = st.pop()
                for y in edges[x]:
                    if y not in seen:
                        seen.add(y)
                        st.append(y)
            if (eco, pkg) in seen:
                res.add(t[1])
        return sorted(res)

    def exposures(self, day):
        out = []
        for (dep, aid), od in sorted(self.open.items()):
            a = self.advs[aid]
            eco, pkg = a["ecosystem"], a["package"]
            fb = od + fix_off(a["severity"])
            ed = a["exploited_day"]
            out.append({"deployment_id": dep, "advisory_id": aid, "ecosystem": eco, "package": pkg,
                        "version": self.run[dep][(eco, pkg)], "opened_day": od, "fix_by": fb,
                        "exploited": ed is not None and ed <= day, "overdue": day > fb,
                        "via": self.via(dep, eco, pkg)})
        return out

    def weight(self, dep, aid, day):
        a = self.advs[aid]
        fb = self.open[(dep, aid)] + fix_off(a["severity"])
        ed = a["exploited_day"]
        return self.crit[dep] * a["severity"] * (10 if ed is not None and ed <= day else 1) * (5 if day > fb else 1)

    def summary(self, day):
        ex = self.exposures(day)
        return {"day": day, "open_exposures": len(ex), "overdue": sum(e["overdue"] for e in ex),
                "exploited_open": sum(e["exploited"] for e in ex),
                "risk": sum(self.weight(e["deployment_id"], e["advisory_id"], day) for e in ex)}

    def deployment(self, dep):
        d = self.deps0[dep]
        run = self.run.get(dep, {})
        pk = [{"ecosystem": e, "package": p, "version": v} for (e, p), v in sorted(run.items())]
        return {"deployment_id": dep, "team_id": d["team_id"], "criticality": self.crit[dep],
                "windows": sorted(self.win[dep]), "packages": pk, "last_scan_day": self.last_scan.get(dep)}


# --------------------------------------------------------------------------------------------
# Rule 3 / rule 4 oracle (D6, D7)
# --------------------------------------------------------------------------------------------
def slot_key(w, dep, eco, pkg, ver):
    if eco == "plain":
        return ("plain", dep, pkg)
    return (eco, pkg, repr(parse(eco, ver)))


def d6_deployment(w, dep, E):
    """E: {(eco,pkg): newtext}. Requirements part of rule 3 for one deployment (D6 a, b)."""
    R = dict(w.run[dep])
    R2 = dict(R)
    R2.update(E)
    for (e, p), nv in E.items():
        if (e, p) not in R:
            return False
        rl = w.find_release(e, p, nv)
        if rl is None or (e, p, rl[0]) in w.yanked or cmp(e, nv, R[(e, p)]) <= 0:
            return False
    for (e, p), v in R2.items():
        rq = w.requires_of(e, p, v)
        for r in rq:
            q = (e, r["package"])
            if (e, p) in E:   # (a)
                if q not in R2 or not in_ranges(e, R2[q], [r["range"]]):
                    return False
            if q in E:        # (b)
                if not in_ranges(e, R2[q], [r["range"]]):
                    return False
    return True


def plan_slots(w, plan):
    return {slot_key(w, dep, e, p, v) for dep, E in plan.items() for (e, p), v in E.items()}


def d6_plan(w, plan, day, slots):
    """plan: {dep: {(eco,pkg): text}}"""
    for dep, E in plan.items():
        if not E:
            continue
        if day % 7 not in w.win[dep] or w.frozen(dep, day):
            return False
        if not d6_deployment(w, dep, E):
            return False
    return len(plan_slots(w, plan)) <= slots


def candidates(w, dep, eco, pkg):
    """released, non-yanked versions newer than what dep runs (texts as released)."""
    run = w.run[dep][(eco, pkg)]
    return sorted([t for t, _ in w.rel.get((eco, pkg), [])
                   if (eco, pkg, t) not in w.yanked and cmp(eco, t, run) > 0], key=vcmp_key(eco))


def closes(w, dep, aid, newv):
    a = w.advs[aid]
    return not in_ranges(a["ecosystem"], newv, a["ranges"])


def exists_closing_set(w, plan, day, slots, only=None):
    """D7: does a nonempty set S of further upgrades of ONE deployment exist with plan+S satisfying D6 that closes an
    open exposure whose package is in S (and, with `only`=(dep,aid), that exact exposure)?  Returns the set or None."""
    best = None
    for dep in sorted(w.run):
        if day % 7 not in w.win[dep] or w.frozen(dep, day):
            continue
        E = plan.get(dep, {})
        free = [(e, p) for (e, p) in sorted(w.run[dep]) if (e, p) not in E]
        opts = [[None] + candidates(w, dep, e, p) for (e, p) in free]
        for combo in itertools.product(*opts):
            S = {k: v for k, v in zip(free, combo) if v is not None}
            if not S:
                continue
            E2 = dict(E)
            E2.update(S)
            p2 = dict(plan)
            p2[dep] = E2
            if not d6_plan(w, p2, day, slots):
                continue
            ok = False
            for (d, aid) in w.open:
                if d != dep:
                    continue
                a = w.advs[aid]
                k = (a["ecosystem"], a["package"])
                if k in S and closes(w, dep, aid, S[k]):
                    if only is None or only == (d, aid):
                        ok = True
            if ok:
                cand = (dep, S)
                if best is None:
                    best = cand
                if only is None:
                    return cand
        # continue to other deployments
    return best


def rule4_violation(w, plan, day, slots):
    """None when rule 4 holds, else a closing set that could have been added."""
    if len(plan_slots(w, plan)) >= slots:
        return None
    return exists_closing_set(w, plan, day, slots)


# --------------------------------------------------------------------------------------------
# D8 policy oracle. Returns (plan, used_set_step)
# --------------------------------------------------------------------------------------------
def policy(w, day, slots):
    plan = {}
    used_set = False
    lst = []
    for (dep, aid) in w.open:
        if day % 7 not in w.win[dep] or w.frozen(dep, day):
            continue
        a = w.advs[aid]
        k = (a["ecosystem"], a["package"])
        if not any(closes(w, dep, aid, t) for t in candidates(w, dep, *k)):
            continue
        lst.append((-w.weight(dep, aid, day), dep, aid))
    lst.sort()
    while True:
        added = False
        for _, dep, aid in lst:
            a = w.advs[aid]
            k = (a["ecosystem"], a["package"])
            if (w.advs[aid] and k in plan.get(dep, {})):
                continue
            if (dep, aid) not in w.open:
                continue
            for t in candidates(w, dep, *k):
                if not closes(w, dep, aid, t):
                    continue
                p2 = {d: dict(e) for d, e in plan.items()}
                p2.setdefault(dep, {})[k] = t
                if d6_plan(w, p2, day, slots):
                    plan = p2
                    added = True
                    break
            if added:
                break
        if added:
            continue
        # phase 3
        for _, dep, aid in lst:
            r = exists_closing_set(w, plan, day, slots, only=(dep, aid))
            if r:
                used_set = True
                dep_, S = r
                plan = {d: dict(e) for d, e in plan.items()}
                plan.setdefault(dep_, {}).update(S)
                added = True
                break
        if not added:
            return plan, used_set
