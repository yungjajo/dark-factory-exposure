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
limits"), returning the plan built so far, which satisfies rules 1-3 and 5.  A single set search
may use only about its share of the time left, so that the exposures after it are searched too.
"""
import bisect
import heapq
import time

from .state import weight
from .validate import severity_sla

TIME_BUDGET = float(__import__("os").environ.get("PLAN_BUDGET", "0.6"))        # seconds for one plan, then the plan so far is returned
SLICE_K = float(__import__("os").environ.get("PLAN_SLICE_K", "1.0"))            # a set search may take this many times its fair share of the time left ...
MIN_SLICE = float(__import__("os").environ.get("PLAN_MIN_SLICE", "0.01"))        # ... but never less than this many seconds
CHECK = bool(__import__("os").environ.get("PLAN_CHECK"))   # tests: compare the shortcuts with the plain rule
IMPROVE_NODES = 3000     # nodes a set search keeps looking for a better tie-break once it has a set


class _Stop(Exception):
    pass


class _Slice(Exception):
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


HORIZON_CAP = 14         # days: how far ahead the next window is looked for


def next_chance(dep, day):
    """Days from `day` to the deployment's next window on which it is not frozen, as known now
    (windows and freezes the service has been told; at most HORIZON_CAP)."""
    wset = dep.wset
    for g in range(1, HORIZON_CAP + 1):
        d = day + g
        if d % 7 in wset and not dep.frozen(d):
            return g
    return HORIZON_CAP


def loss_until(crit, sev, exploited, fix_by, day, gap):
    """The weights (spec section 11) an exposure adds on days `day` .. `day + gap - 1` if it stays
    open until the next chance: weight on `day` for each day, five times on the days past
    `fix_by`.  Criticality, severity and the exploit flag are taken as they are now."""
    w = weight(crit, sev, exploited, day, day)          # never overdue on its own day here
    over = max(0, min(gap, day + gap - 1 - fix_by))
    return w * (gap + 4 * over)


def net_gain(st, dep, pkg, v, day):
    """The loss until the deployment's next chance (`loss_until`) of its open exposures on
    `pkg` that moving the package to version `v` closes, less that of the exposures that `v`
    would open (advisories
    on `pkg` that cover `v` but not what the deployment runs).  Accepted exposures weigh 0
    (an acceptance of a pair also covers a later exposure of it); a new exposure's fix-by is
    `day` plus its severity's days, so it is not overdue."""
    held = st.exp[dep.id]
    cur = dep.packages[pkg][0]
    crit = dep.criticality
    gap = next_chance(dep, day)
    gain = 0
    for aid in st.adv_by_pkg.get(pkg, ()):
        adv = st.advisories[aid]
        if adv.withdrawn is not None:
            continue
        if aid in held:
            if adv.contains(v) or st.accepted_on(dep.id, aid, day):
                continue
            exploited = adv.exploited_day is not None and adv.exploited_day <= day
            gain += loss_until(crit, adv.severity, exploited,
                               held[aid] + severity_sla(adv.severity), day, gap)
        elif adv.contains(v) and not adv.contains(cur):
            if st.accepted_on(dep.id, aid, day):
                continue
            exploited = adv.exploited_day is not None and adv.exploited_day <= day
            gain -= loss_until(crit, adv.severity, exploited, day + severity_sla(adv.severity),
                               day, gap)
    return gain


class Gains(object):
    """`net_gain` for one plan, worked out once per set of advisories.  The gain of moving a
    package depends on the version only through which advisories cover it, so versions with the
    same cover share one sum; at the maximum volume the plain sum over every version took longer
    than the whole `TIME_BUDGET`, and the plan came back empty."""

    def __init__(self, st, day):
        self.st = st
        self.day = day
        self.gaps = {}          # dep id -> next_chance
        self.advs = {}          # package -> [(bit, advisory, exploited on the day)], not withdrawn
        self.covers = {}        # (package, version key) -> bits of the advisories that cover it
        self.terms = {}         # (dep id, package) -> (closes, opens, {cover bits: gain})

    def gap(self, dep):
        g = self.gaps.get(dep.id)
        if g is None:
            g = self.gaps[dep.id] = next_chance(dep, self.day)
        return g

    def _advs(self, pkg):
        lst = self.advs.get(pkg)
        if lst is None:
            advs = (self.st.advisories[aid] for aid in self.st.adv_by_pkg.get(pkg, ()))
            lst = self.advs[pkg] = [
                (1 << n, adv, adv.exploited_day is not None and adv.exploited_day <= self.day)
                for n, adv in enumerate(a for a in advs if a.withdrawn is None)]
        return lst

    def _cover(self, pkg, v):
        k = (pkg, v)
        bits = self.covers.get(k)
        if bits is None:
            bits = 0
            for bit, adv, _exploited in self._advs(pkg):
                if adv.contains(v):
                    bits |= bit
            self.covers[k] = bits
        return bits

    def _terms(self, dep, pkg):
        """What closing each open exposure on the package gains and what opening each new one
        costs, as [(bit, loss)]."""
        st, day = self.st, self.day
        held = st.exp[dep.id]
        cur = self._cover(pkg, dep.packages[pkg][0])
        gap = self.gap(dep)
        closes, opens = [], []
        for bit, adv, exploited in self._advs(pkg):
            opened = held.get(adv.id)
            if (opened is None and cur & bit) or st.accepted_on(dep.id, adv.id, day):
                continue
            fix_by = (day if opened is None else opened) + severity_sla(adv.severity)
            loss = loss_until(dep.criticality, adv.severity, exploited, fix_by, day, gap)
            (opens if opened is None else closes).append((bit, loss))
        return closes, opens, {}

    def gain(self, dep, pkg, v):
        k = (dep.id, pkg)
        t = self.terms.get(k)
        if t is None:
            t = self.terms[k] = self._terms(dep, pkg)
        closes, opens, known = t
        bits = self._cover(pkg, v)
        g = known.get(bits)
        if g is None:
            g = known[bits] = (sum(loss for bit, loss in closes if not bits & bit)
                               - sum(loss for bit, loss in opens if bits & bit))
        if CHECK:
            assert g == net_gain(self.st, dep, pkg, v, self.day), ("Gains differs", k, v)
        return g


def _closing_candidates(st, day):
    """Yield (dep, adv, opened_day, safe_list, first_index) for every open exposure on a
    deployment whose windows include `day` (and which is not frozen on it, and which is not
    accepted on it) that some newer released, non-yanked version closes."""
    dow = day % 7
    accepting = bool(st.accept)
    for dep_id in st.dep_order:
        dep = st.deployments[dep_id]
        if dow not in dep.wset or dep.frozen(day):
            continue
        exps = st.exp[dep_id]
        if not exps:
            continue
        for aid in st.exp_ids[dep_id]:
            if accepting and st.accepted_on(dep_id, aid, day):
                continue        # accepted on the plan's day: left off the list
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
    def __init__(self, st, day, slots, deadline, gains=None):
        self.st = st
        self.day = day
        self.slots = slots
        self.deadline = deadline
        self.slice_deadline = deadline   # the time the set search under way may use up to
        self.E = {}             # deployment id -> {package: version key} the plan upgrades
        self.dver = {}          # deployment id -> number of upgrades added (cache key)
        self.shared = set()     # (package, version key) of the non-plain slots taken
        self.plain_taken = 0
        self.dctx = {}
        self.bad = {}           # (dep id, package, version) -> package whose upgrade could change it
        self.er = {}            # dep id -> {package: [(lo, hi)]}: what the plan's upgrades require
        self.wait = ()          # packages whose upgrade could change the last failed attempt
        self.waiting = {}       # (dep id, package) -> exposures to look at again when it is upgraded
        self.shared_by_pkg = {}  # package -> versions of it that have a slot
        self.ups = []
        self.new_shared = []
        self.gains = gains or Gains(st, day)

    # ------------------------------------------------------------------ slots
    def taken(self):
        return self.plain_taken + len(self.shared)

    def cost(self, pkg, v):
        return 0 if (pkg[0] != "plain" and (pkg, v) in self.shared) else 1

    def ctx(self, dep_id):
        c = self.dctx.get(dep_id)
        if c is None:
            # what a deployment runs and the releases there are decide this, not the plan:
            # it is kept from plan to plan until a scan or a release changes either
            st = self.st
            dep = st.deployments[dep_id]
            snap = dep.snap()
            ent = st.dctx_cache.get(dep_id)
            if ent is not None and ent[0] == st.rel_epoch and ent[1] is snap:
                c = ent[2]
            else:
                c = DepCtx(st, dep)
                st.dctx_cache[dep_id] = (st.rel_epoch, snap, c)
            self.dctx[dep_id] = c
        return c

    def add(self, dep_id, pkg, v):
        self.E.setdefault(dep_id, {})[pkg] = v
        self.dver[dep_id] = self.dver.get(dep_id, 0) + 1
        reqs = self.st.rel_req.get((pkg, v))
        if reqs:
            er = self.er.setdefault(dep_id, {})
            for (q, lo, hi) in reqs:
                lst = er.get(q)
                if lst is None:
                    er[q] = [(lo, hi)]
                else:
                    lst.append((lo, hi))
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
        and so does every requirement on an upgraded package.  (The walk uses `can_add`, which
        checks only what adding one more upgrade to a valid set changes; this is the plain
        statement of the rule.)"""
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

    def can_add(self, dc, dep_id, E, pkg, v):
        """Is E + {pkg: v} valid, given that E is?  (None: yes.)  Otherwise the package
        whose being upgraded could change the answer, or False when nothing can."""
        R = dc.R
        for (q, lo, hi) in self.st.rel_req.get((pkg, v), ()):
            vq = E.get(q) if E else None
            if vq is None:
                vq = R.get(q)
                if vq is None:
                    return False
                if not _in_range(vq, lo, hi):
                    return q
            elif not _in_range(vq, lo, hi):
                return False
        er = self.er.get(dep_id)
        if er:
            for (lo, hi) in er.get(pkg, ()):
                if not _in_range(v, lo, hi):
                    return False
        for (p, lo, hi) in dc.rev.get(pkg, ()):
            if (E is None or p not in E) and not _in_range(v, lo, hi):
                return p
        return None

    # ----------------------------------------------------------- single upgrade
    def attempt(self, c):
        """The version the walk moves the exposure's package to, or None (passed over; then
        `self.wait` holds the packages whose upgrade could make a later attempt succeed)."""
        dep_id, pkg, safe, i = c[1], c[3], c[4], c[5]
        E = self.E.get(dep_id)
        self.wait = ()
        if E is not None and pkg in E:
            return None
        dc = self.ctx(dep_id)
        taken = self.taken()
        slots = self.slots
        nonplain = pkg[0] != "plain"
        shared = self.shared
        bad = self.bad
        wait = None
        best = None             # (net gain, version): the most risk closed, oldest on a tie
        for j in range(i, len(safe)):
            v = safe[j]
            if taken >= slots and not (nonplain and (pkg, v) in shared):
                continue
            if dc.simple:
                best = self._better(best, dep_id, pkg, v)
                continue
            k = (dep_id, pkg, v)
            w = bad.get(k, None)
            if w is not None:
                # refused before: still so unless the package it hinged on is upgraded now
                if w is False or E is None or w not in E:
                    if CHECK:
                        X = dict(E) if E else {}
                        X[pkg] = v
                        assert not self.valid(dc, X), ("stale refusal", k)
                    if w is not False:
                        if wait is None:
                            wait = set()
                        wait.add(w)
                    continue
            w = self.can_add(dc, dep_id, E, pkg, v)
            if CHECK:
                X = dict(E) if E else {}
                X[pkg] = v
                assert (w is None) == self.valid(dc, X), ("can_add differs from rule 3", k, w)
            if w is None:
                best = self._better(best, dep_id, pkg, v)
                continue
            bad[k] = w
            if w is not False:
                if wait is None:
                    wait = set()
                wait.add(w)
        if best is not None:
            return best[1]
        if wait:
            self.wait = wait
        return None

    def _better(self, best, dep_id, pkg, v):
        """`best` or (gain, v), whichever closes more net risk; the older one on a tie
        (versions come oldest first)."""
        g = self.gains.gain(self.st.deployments[dep_id], pkg, v)
        if best is None or g > best[0]:
            return (g, v)
        return best

    # ------------------------------------------------------------------- sets
    def _set_context(self, dep_id, dc):
        """Per deployment: candidate versions of every package it runs (neither this nor
        what is derived from it depends on the plan's upgrades)."""
        if dc.set_ver is not None:
            return
        st = self.st
        yanked = st.yanked
        cands = {}
        for p, k in dc.R.items():
            vs = st.rel_sorted.get(p, ())
            cands[p] = [v for v in vs[bisect.bisect_right(vs, k):] if (p, v) not in yanked]
        dc.cands = cands
        dc.bounds = {}               # package -> sorted bounds of the ranges set on it (lazy)
        # the versions each running package can have in the end: what it runs or a newer one
        dc.dom = {p: [dc.R[p]] + cs for p, cs in cands.items()}
        dc.set_ver = True

    def _bounds(self, dc, q):
        """The ends of the ranges that releases set on `q`: versions of `q` between two
        neighbouring ends are alike for every requirement.  (Kept for the state's releases,
        not per deployment.)"""
        st = self.st
        ent = st.bounds_cache.get(q)
        if ent is None or ent[0] != st.rel_epoch:
            out = set()
            for (_p, _key, lo, hi) in st.req_on.get(q, ()):
                if lo is not None:
                    out.add(lo)
                if hi is not None:
                    out.add(hi)
            ent = st.bounds_cache[q] = (st.rel_epoch, tuple(sorted(out)))
        dc.bounds[q] = ent[1]
        return ent[1]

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
            b = bounds.get(p)
            if b is None:
                b = self._bounds(dc, p)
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
                if (nodes[0] & 15) == 0:
                    now = time.monotonic()
                    if now > self.slice_deadline:
                        raise _Stop() if now > self.deadline else _Slice()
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
                    if not E and not blockers and budget >= len(free):
                        # no set of upgrades closes it even with nothing upgraded yet and
                        # slots to spare; with upgrades already in the plan there is none
                        # either (they would be part of a set that closes it), so no later
                        # plan looks again while the deployment's scan and the releases stay
                        st.noset[(dep_id, adv.id, pkg)] = (st.rel_epoch, st.deployments[dep_id].snap())
                    return None, blockers
        except _Enough:
            return best[0][1], blockers
        except (_Stop, _Slice):
            # out of time: a set found so far is as good a plan step as any (it is valid)
            return (best[0][1] if best[0] is not None else False), blockers
        return None, blockers

    def _search_suffix(self, cands):
        out = [0] * (len(cands) + 1)
        for i in range(len(cands) - 1, -1, -1):
            out[i] = out[i + 1] + (0 if self.ctx(cands[i][1]).simple else 1)
        return out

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
        waiting = self.waiting  # (deployment, package) -> exposures refused for want of its upgrade
        suffix = None           # suffix[i]: exposures from i on whose deployment a set search can help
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
                dep_id = c[1]
                if v is None:
                    for w in self.wait:
                        lst = waiting.get((dep_id, w))
                        if lst is None:
                            waiting[(dep_id, w)] = [i]
                        else:
                            lst.append(i)
                    continue
                self.add(dep_id, c[3], v)
                # only an exposure that was refused for want of this package is looked at again
                for j in waiting.pop((dep_id, c[3]), ()):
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
                ent = self.st.noset.get((dep_id, c[2].id, pkg))
                if ent is not None and ent[0] == self.st.rel_epoch and ent[1] is self.st.deployments[dep_id].snap():
                    continue
                STATS["set_searches"] += 1
                if suffix is None:
                    suffix = self._search_suffix(cands)
                # each search may use a few times its share of the time that is left, so
                # that one hard exposure cannot use up the time the later deployments need
                now = time.monotonic()
                left = suffix[sfront] + len(spend) + 1
                self.slice_deadline = min(self.deadline, now + max(
                    MIN_SLICE, SLICE_K * (self.deadline - now) / left))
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
                for p in found:
                    for j in waiting.pop((dep_id, p), ()):
                        if j < frontier and j not in queued:
                            queued.add(j)
                            heapq.heappush(pending, j)
                for j in by_dep[dep_id]:
                    # the search looks at the deployment's exposures again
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


def slot_order(st, cands, gains):
    """Sort the walk's list by gain per slot.  For every (deployment, package) on the list the
    target is the version, among the newer non-yanked ones that close the exposure, with the
    most net gain (`net_gain`, oldest on a tie).  A non-plain package moved to one version takes
    one slot on however many deployments, so its exposures rank by the sum of the gains of every
    deployment with that target; a plain upgrade takes a slot of its own and ranks by its own
    gain.  A slot's exposures stay together, by weight; then deployment id, then advisory id.
    Rules 3 and 4 do not depend on the order: the walk and the set search still decide."""
    target = {}             # (dep id, package) -> (gain, version key)
    for c in cands:
        dep_id, pkg, safe, i = c[1], c[3], c[4], c[5]
        k = (dep_id, pkg)
        if k in target:
            continue
        dep = st.deployments[dep_id]
        best = None
        for v in safe[i:]:
            g = gains.gain(dep, pkg, v)
            if best is None or g > best[0]:
                best = (g, v)
        target[k] = best
    group = {}              # slot -> summed gain
    for (dep_id, pkg), (g, v) in target.items():
        sk = (pkg, v, "") if pkg[0] != "plain" else (pkg, v, dep_id)
        group[sk] = group.get(sk, 0) + max(g, 0)

    def key(c):
        dep_id, pkg = c[1], c[3]
        v = target[(dep_id, pkg)][1]
        sk = (pkg, v, "") if pkg[0] != "plain" else (pkg, v, dep_id)
        return (-group[sk], sk, c[0], dep_id, c[2].id)

    cands.sort(key=key)


def make_plan(st, day, slots):
    deadline = time.monotonic() + TIME_BUDGET
    gains = Gains(st, day)
    cands = []
    for dep, adv, opened, safe, i in _closing_candidates(st, day):
        # severity, exploited_day and the criticality are the current ones: every request that
        # changed them has a day at most the plan's
        exploited = adv.exploited_day is not None and adv.exploited_day <= day
        fix_by = opened + severity_sla(adv.severity)
        cands.append((-loss_until(dep.criticality, adv.severity, exploited, fix_by, day,
                                  gains.gap(dep)), dep.id, adv, adv.package, safe, i))
    slot_order(st, cands, gains)
    plan = Plan(st, day, slots, deadline, gains)
    STATS["plans"] += 1
    try:
        plan.run(cands)
    except _Stop:
        STATS["valve"] += 1
    ups = plan.ups
    ups.sort(key=lambda u: (u["deployment_id"], u["ecosystem"], u["package"]))
    return ups
