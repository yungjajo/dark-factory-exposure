"""Patch-plan selection (stage-1 sections 1, 10, 14 as amended by stages 2 and 3).

The policy is the stage-3 "starting policy":

* every package is in its ecosystem, versions compare in that ecosystem's order, upgrades of
  one non-``plain`` package to the same version share one slot, a ``plain`` upgrade takes a
  slot of its own, no frozen deployment and no yanked release is used;
* the upgrades of one deployment in a plan are carried out together, so (rule 3) after them
  every requirement of an upgraded package holds, and so does every requirement *on* an
  upgraded package (``Plan.valid``);
* walk the list of exposures (weight on the plan day, then deployment id, then advisory id);
  add a single upgrade when rule 3 allows it, to the oldest version that closes the exposure
  and that rule 3 allows; after each addition walk again;
* when a walk adds nothing, take the first exposure on the list that a *set* of upgrades of
  its deployment would close (rule 3 allowing the set together), add such a set with the
  fewest upgrades (then the fewest new slots, then the oldest versions in package order) and
  walk again; stop when there is none.

That stop condition is rule 4.  The set search is complete (iterative deepening over the
number of upgraded packages; versions of a package that no requirement can tell apart are
tried once); it only gives up when a plan takes ~``TIME_BUDGET`` seconds (RUN.md, "Planner
limits"), returning the plan built so far, which satisfies rules 1-3 and 5.
"""
import bisect
import heapq
import time

from .state import weight

TIME_BUDGET = float(__import__("os").environ.get("PLAN_BUDGET", "0.6"))        # seconds for one plan, then the plan so far is returned
IMPROVE_NODES = 3000     # nodes a set search keeps looking for a better tie-break once it has a set


class _Stop(Exception):
    pass


class _Enough(Exception):
    pass


STATS = {"plans": 0, "valve": 0, "sets": 0, "set_searches": 0, "search_nodes_gave_up": 0}


def safe_versions(st, adv):
    """Released, non-yanked versions of the advisory's package that lie outside every range,
    sorted oldest first."""
    pkg = adv.package
    gen = st.rel_gen.get(pkg, 0)
    c = st.safe_cache.get(adv.id)
    if c is not None and c[0] == gen:
        return c[1]
    yanked = st.yanked
    vs = [v for v in st.rel_sorted.get(pkg, ())
          if not adv.contains(v) and (pkg, v) not in yanked]
    st.safe_cache[adv.id] = (gen, vs)
    return vs


def _closing_candidates(st, day):
    """Yield (dep, adv, ex, safe_list, first_index) for every open exposure on a deployment
    whose windows include `day` (and which is not frozen on it) that some newer released,
    non-yanked version closes."""
    dow = day % 7
    for dep_id in st.dep_order:
        dep = st.deployments[dep_id]
        if dow not in dep.wset or dep.frozen(day):
            continue
        exps = st.exp[dep_id]
        if not exps:
            continue
        for aid in st.exp_ids[dep_id]:
            adv = st.advisories[aid]
            cur = dep.packages[adv.package][0]
            safe = safe_versions(st, adv)
            i = bisect.bisect_right(safe, cur)
            if i < len(safe):
                yield dep, adv, exps[aid], safe, i


def _in_range(v, lo, hi):
    return (lo is None or v >= lo) and (hi is None or v < hi)


class DepCtx(object):
    """What a deployment runs (R) and which running package requires which (`rev`)."""
    __slots__ = ("R", "rev", "simple", "set_ver", "cands", "bounds", "dom", "sig")

    def __init__(self, st, dep):
        self.R = {p: k for p, (k, _t) in dep.packages.items()}
        self.rev = {}
        rr = st.rel_req
        for p, k in self.R.items():
            for (q, lo, hi) in rr.get((p, k), ()):
                self.rev.setdefault(q, []).append((p, lo, hi))
        # no release of any package it runs requires anything: rule 3's new sentence is vacuous
        self.simple = not any(p in st.req_pkgs for p in self.R)
        self.set_ver = None
        self.cands = None
        self.bounds = None
        self.dom = None
        self.sig = {}


class Plan(object):
    def __init__(self, st, day, slots, deadline):
        self.st = st
        self.day = day
        self.slots = slots
        self.deadline = deadline
        self.E = {}             # deployment id -> {package: version key} the plan upgrades
        self.dver = {}          # deployment id -> number of upgrades added (cache key)
        self.shared = set()     # (package, version key) of the non-plain slots taken
        self.plain_taken = 0
        self.dctx = {}
        self.invalid = set()    # (dep id, dver, package, version): rule 3 refuses it
        self.shared_by_pkg = {}  # package -> versions of it that have a slot
        self.ups = []
        self.new_shared = []

    # ------------------------------------------------------------------ slots
    def taken(self):
        return self.plain_taken + len(self.shared)

    def cost(self, pkg, v):
        return 0 if (pkg[0] != "plain" and (pkg, v) in self.shared) else 1

    def ctx(self, dep_id):
        c = self.dctx.get(dep_id)
        if c is None:
            c = self.dctx[dep_id] = DepCtx(self.st, self.st.deployments[dep_id])
        return c

    def add(self, dep_id, pkg, v):
        self.E.setdefault(dep_id, {})[pkg] = v
        self.dver[dep_id] = self.dver.get(dep_id, 0) + 1
        if pkg[0] == "plain":
            self.plain_taken += 1
        else:
            if (pkg, v) not in self.shared:
                self.shared.add((pkg, v))
                self.shared_by_pkg.setdefault(pkg, set()).add(v)
                self.new_shared.append(pkg)
        self.ups.append({"deployment_id": dep_id, "ecosystem": pkg[0], "package": pkg[1],
                         "version": self.st.rel_text[pkg][v]})

    def check_time(self):
        if time.monotonic() > self.deadline:
            raise _Stop()

    # ------------------------------------------------------------------ rule 3
    def valid(self, dc, X):
        """Rule 3's new sentence for the upgrades X (package -> version key) of one deployment:
        after they are carried out together every requirement of an upgraded package holds
        and so does every requirement on an upgraded package."""
        rr = self.st.rel_req
        R = dc.R
        for p, kp in X.items():
            for (q, lo, hi) in rr.get((p, kp), ()):
                vq = X.get(q)
                if vq is None:
                    vq = R.get(q)
                    if vq is None:
                        return False
                if not _in_range(vq, lo, hi):
                    return False
        rev = dc.rev
        for q, kq in X.items():
            for (p, lo, hi) in rev.get(q, ()):
                if p not in X and not _in_range(kq, lo, hi):
                    return False
        return True

    # ----------------------------------------------------------- single upgrade
    def attempt(self, c):
        """The version the walk moves the exposure's package to, or None (passed over)."""
        dep_id, pkg, safe, i = c[1], c[3], c[4], c[5]
        E = self.E.get(dep_id)
        if E is not None and pkg in E:
            return None
        dc = self.ctx(dep_id)
        taken = self.taken()
        slots = self.slots
        nonplain = pkg[0] != "plain"
        shared = self.shared
        dv = self.dver.get(dep_id, 0)
        for j in range(i, len(safe)):
            v = safe[j]
            if taken >= slots and not (nonplain and (pkg, v) in shared):
                continue
            if dc.simple:
                return v
            if (dep_id, dv, pkg, v) in self.invalid:
                continue
            X = dict(E) if E else {}
            X[pkg] = v
            if self.valid(dc, X):
                return v
            self.invalid.add((dep_id, dv, pkg, v))
        return None

    # ------------------------------------------------------------------- sets
    def _set_context(self, dep_id, dc):
        """Per deployment: candidate versions of every package it runs and the ranges that
        requirements of its packages (every version they could move to) set on each package
        (neither depends on the plan's upgrades)."""
        if dc.set_ver is not None:
            return
        st = self.st
        rr = st.rel_req
        yanked = st.yanked
        req_pkgs = st.req_pkgs
        cands = {}
        reqs_on = {}
        for p, k in dc.R.items():
            vs = st.rel_sorted.get(p, ())
            cs = [v for v in vs[bisect.bisect_right(vs, k):] if (p, v) not in yanked]
            cands[p] = cs
            if p in req_pkgs:
                for key in [k] + cs:
                    for (q, lo, hi) in rr.get((p, key), ()):
                        lst = reqs_on.get(q)
                        if lst is None:
                            lst = reqs_on[q] = []
                        lst.append(lo)
                        lst.append(hi)
        dc.cands = cands
        dc.bounds = reqs_on          # package -> bounds (None among them), sorted on first use
        # the versions each running package can have in the end: what it runs or a newer one
        dc.dom = {p: [dc.R[p]] + cs for p, cs in cands.items()}
        dc.set_ver = True

    def find_set(self, c):
        """The best set of further upgrades of the exposure's deployment that closes the
        exposure and that rule 3 allows together with the plan's upgrades (and the slots),
        as {package: version key}; None when there is none; False when the search was
        given up.  The second result is the set of non-plain packages whose getting a slot
        (making an upgrade of them free) could change a None."""
        dep_id, adv, pkg, safe = c[1], c[2], c[3], c[4]
        dc = self.ctx(dep_id)
        E = self.E.get(dep_id) or {}
        blockers = set()
        if pkg in E:
            return None, blockers
        budget = self.slots - self.taken()
        if budget <= 0:
            # only upgrades that join slots already taken fit
            if pkg[0] == "plain" or pkg not in self.shared_by_pkg:
                return None, ({pkg} if pkg[0] != "plain" else blockers)
        self._set_context(dep_id, dc)
        st = self.st
        rr = st.rel_req
        R = dc.R
        cands = dc.cands
        bounds = dc.bounds
        shared = self.shared
        req_in_R = [p for p in R if p in st.req_pkgs]

        dom = dc.dom
        rev = dc.rev

        def signature(p, v, reqs):
            """What a release asks of the packages that can still be chosen: for every
            requirement, which of the package's possible versions meet it."""
            k = (p, v)
            sg = dc.sig.get(k)
            if sg is None:
                out = []
                for (q, lo, hi) in reqs:
                    d = dom.get(q)
                    if d is None:
                        out.append((q, -1))
                        continue
                    m = 0
                    for i, x in enumerate(d):
                        if _in_range(x, lo, hi):
                            m |= 1 << i
                    out.append((q, m))
                sg = dc.sig[k] = tuple(sorted(out))
            return sg

        # versions of a package that nothing can tell apart are one choice (the oldest)
        reps_cache = {}

        def reps(p):
            r = reps_cache.get(p)
            if r is not None:
                return r
            seen = set()
            r = []
            b = bounds.get(p, ())
            if type(b) is list:
                b = bounds[p] = tuple(sorted(set(x for x in b if x is not None)))
            for v in cands[p]:
                reqs = rr.get((p, v), ())
                ok = True
                for (q, lo, hi) in reqs:
                    qv = E.get(q)
                    if q not in R or (qv is not None and not _in_range(qv, lo, hi)):
                        ok = False
                        break
                if not ok:
                    continue
                is_safe = None
                if p == pkg:
                    is_safe = not adv.contains(v)
                key = (bisect.bisect_right(b, v), signature(p, v, reqs) if reqs else (),
                       v if (p[0] != "plain" and (p, v) in shared) else None, is_safe)
                if key in seen:
                    continue
                seen.add(key)
                r.append((v, reqs, 0 if key[2] is not None else 1))
            reps_cache[p] = r
            return r

        def violations(X):
            out = []
            for p in req_in_R:
                kp = X.get(p)
                pc = kp is not None
                if kp is None:
                    kp = R[p]
                for (q, lo, hi) in rr.get((p, kp), ()):
                    qv = X.get(q)
                    if qv is None:
                        if not pc:
                            continue
                        qv = R.get(q)
                        if qv is None:
                            out.append((p, q, lo, hi))
                            continue
                        if not _in_range(qv, lo, hi):
                            out.append((p, q, lo, hi))
                    elif not _in_range(qv, lo, hi):
                        out.append((p, q, lo, hi))
            return out

        nodes = [0]
        after = [0]
        free = [p for p in R if p not in E]
        best = [None]
        hit = [False]

        def search(k):
            seen_sets = set()

            def rec(assign, newslots):
                nodes[0] += 1
                if (nodes[0] & 15) == 0 and time.monotonic() > self.deadline:
                    raise _Stop()
                if best[0] is not None:
                    after[0] += 1
                    if after[0] > IMPROVE_NODES:
                        raise _Enough()
                ident = frozenset(assign.items())
                if ident in seen_sets:
                    return
                seen_sets.add(ident)
                X = dict(E)
                X.update(assign)
                viol = violations(X)
                if not viol:
                    key = (newslots, tuple(sorted(assign.items())))
                    if best[0] is None or key < best[0][0]:
                        best[0] = (key, dict(assign))
                    return
                if len(assign) >= k:
                    hit[0] = True
                    return
                # Every violation is repaired by changing one of its two packages, to a version
                # that no requirement refuses.  Violations whose possible repairs share no
                # package need a change each: that bounds what is still to come, and a
                # requirement that leaves one way out is followed without branching.
                choice = None
                used = set()
                more = 0
                forced = set()
                for (p, q, lo, hi) in sorted(viol, key=lambda t: t[:2]):
                    opts = []
                    if q in R and q not in E and q not in assign:
                        for (v, _reqs, cst) in reps(q):
                            if _in_range(v, lo, hi):
                                opts.append((q, v, cst))
                    if p not in E and p not in assign:
                        for (v, _reqs, cst) in reps(p):
                            opts.append((p, v, cst))
                    if not opts:
                        return
                    who = {o[0] for o in opts}
                    if len(who) == 1:
                        forced |= who
                    if used.isdisjoint(who):
                        used |= who
                        more += 1
                    if choice is None or len(opts) < len(choice):
                        choice = opts
                # What a move forces: a package that has to change leaves its unchanged
                # dependants whose requirement none of its remaining versions meets with
                # a violation to come, and a package whose every remaining version refuses
                # what another package runs now drags that one along.
                stack = list(forced)
                while stack:
                    cpk = stack.pop()
                    rc = reps(cpk)
                    if not rc:
                        return
                    for (dp, lo, hi) in rev.get(cpk, ()):
                        if dp in forced or dp in assign or dp in E:
                            continue
                        if not any(_in_range(v, lo, hi) for (v, _r, _c) in rc):
                            forced.add(dp)
                            stack.append(dp)
                    common = None
                    for (_v, reqs, _c) in rc:
                        bad = set()
                        for (q, lo, hi) in reqs:
                            qv = X.get(q)
                            if qv is None:
                                qv = R.get(q)
                            if qv is None or not _in_range(qv, lo, hi):
                                bad.add(q)
                        common = bad if common is None else common & bad
                        if not common:
                            break
                    for q in common or ():
                        if q not in forced and q not in assign and q not in E and q in R:
                            forced.add(q)
                            stack.append(q)
                if len(assign) + max(more, len(forced)) > k:
                    hit[0] = True
                    return
                choice.sort(key=lambda o: (o[2], o[0], o[1]))
                for (p, v, cst) in choice:
                    if newslots + cst > budget:
                        if p[0] != "plain":
                            blockers.add(p)
                        continue
                    assign[p] = v
                    try:
                        rec(assign, newslots + cst)
                    finally:
                        del assign[p]

            for (v, _reqs, cst) in reps(pkg):
                if adv.contains(v):
                    continue
                if cst > budget:
                    if pkg[0] != "plain":
                        blockers.add(pkg)
                    continue
                rec({pkg: v}, cst)

        # the exposure's package must have at least one version that closes it
        if pkg not in R or not any(not adv.contains(v) for v in cands[pkg]):
            return None, blockers
        try:
            for k in range(1, len(free) + 1):
                hit[0] = False
                search(k)
                if best[0] is not None:
                    return best[0][1], blockers
                if not hit[0]:
                    return None, blockers
        except _Enough:
            return best[0][1], blockers
        except _Stop:
            return False, blockers
        return None, blockers

    # -------------------------------------------------------------------- run
    def run(self, cands):
        n = len(cands)
        by_dep = {}
        for idx, c in enumerate(cands):
            by_dep.setdefault(c[1], []).append(idx)
        # The walk takes the first exposure of the list that can be added now, adds it and walks
        # again.  Exposures before it stay passed over: the slots only fill up and only a
        # deployment's own upgrades change what rule 3 allows it, so after an addition only the
        # deployment's own exposures are looked at again.
        frontier = 0            # every exposure before it has been looked at since it last changed
        pending = []            # (heap) earlier exposures to look at again
        queued = set()
        sfront = 0              # the same for the search for sets
        spend = []
        squeued = set()
        blocked_by = {}         # package -> exposures whose set search could not afford it
        while True:
            while True:
                self.check_time()
                if pending and pending[0] < frontier:
                    i = heapq.heappop(pending)
                    queued.discard(i)
                elif frontier < n:
                    i = frontier
                    frontier += 1
                else:
                    break
                c = cands[i]
                v = self.attempt(c)
                if v is None:
                    continue
                dep_id = c[1]
                self.add(dep_id, c[3], v)
                for j in by_dep[dep_id]:
                    if j < frontier and j != i and j not in queued:
                        queued.add(j)
                        heapq.heappush(pending, j)
            # a full walk adds nothing: the first exposure that a set of upgrades would close.
            # What was found out about an earlier exposure stays true until a deployment's own
            # upgrades change, or a package that a failed search could not afford gets a slot.
            found_any = False
            while True:
                self.check_time()
                if spend and spend[0] < sfront:
                    i = heapq.heappop(spend)
                    squeued.discard(i)
                elif sfront < n:
                    i = sfront
                    sfront += 1
                else:
                    break
                c = cands[i]
                dep_id, pkg = c[1], c[3]
                E = self.E.get(dep_id)
                if E is not None and pkg in E:
                    continue
                if self.ctx(dep_id).simple:
                    continue            # a set can only be one upgrade: the walk tried it
                if self.plain_taken + len(self.shared) >= self.slots and (
                        pkg[0] == "plain" or pkg not in self.shared_by_pkg):
                    # no slot left and nothing to join for this package: it may get one later
                    if pkg[0] != "plain":
                        blocked_by.setdefault(pkg, set()).add(i)
                    continue
                STATS["set_searches"] += 1
                found, blockers = self.find_set(c)
                if found is None:
                    for p in blockers:
                        blocked_by.setdefault(p, set()).add(i)
                    continue
                if found is False:
                    STATS["search_nodes_gave_up"] += 1
                    continue
                STATS["sets"] += 1
                del self.new_shared[:]
                for p, v in sorted(found.items()):
                    self.add(dep_id, p, v)
                for j in by_dep[dep_id]:
                    # the walk and the search look at the deployment's exposures again
                    if j < frontier and j not in queued:
                        queued.add(j)
                        heapq.heappush(pending, j)
                    if j < sfront and j not in squeued:
                        squeued.add(j)
                        heapq.heappush(spend, j)
                for p in self.new_shared:
                    for j in blocked_by.pop(p, ()):
                        if j < sfront and j not in squeued:
                            squeued.add(j)
                            heapq.heappush(spend, j)
                found_any = True
                break
            if not found_any:
                return


def make_plan(st, day, slots):
    deadline = time.monotonic() + TIME_BUDGET
    cands = []
    for dep, adv, ex, safe, i in _closing_candidates(st, day):
        cands.append((-weight(dep.criticality, adv, ex.fix_by, day), dep.id, adv, adv.package,
                      safe, i))
    cands.sort(key=lambda c: (c[0], c[1], c[2].id))
    plan = Plan(st, day, slots, deadline)
    STATS["plans"] += 1
    try:
        plan.run(cands)
    except _Stop:
        STATS["valve"] += 1
    ups = plan.ups
    ups.sort(key=lambda u: (u["deployment_id"], u["ecosystem"], u["package"]))
    return ups
