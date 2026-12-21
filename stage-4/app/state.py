"""In-memory domain state plus the (deterministic) application of committed entries.

Every state change is an *entry* (a small dict).  ``State.apply(entry)`` is the only
mutation path; the service journals an entry durably first and then applies it, and
start-up replays journaled entries through the very same function.

Stage 4 model.  Every accepted state-changing request gets a ``seq`` (acceptance order); its
*moment* is the pair ``(day, seq)``.  What a deployment runs, and what an advisory covers, at a
moment follows from the scans / advisory events up to that moment in moment order.  An exposure
of one deployment to one advisory is a maximal run of moments at which rule 2 holds; for every
(deployment, advisory) pair the list of its runs, as ``[opened_day, closed_day or None]``, is
recomputed from scratch from the two timelines whenever one of them changes (``_recompute``).
Everything else (``fix_by``, weights, ``overdue``, acceptances, ``exploited``) is worked out at
read time for the day that is read.

``known`` (stage 4, "Reading what was known") drops, from the plain "as it is known now" view,
only what was accepted after the first request with a day above ``known``.  Of the requests with
a day at most ``known`` that can only be a *late scan* (a scan whose day is below the highest
accepted day at the moment it was accepted); every other request has a day not below that
highest day.  Each scan therefore remembers ``hw``, the highest accepted day before it, and a
late scan belongs to the view of ``known`` exactly when ``hw <= known``.  The same holds for the
``exploited`` flag (it belongs to the view when its request day is at most ``known``).
"""
import bisect
import collections
import hashlib
import json

from .validate import (
    Invalid, check_fields, fail, parse_ranges, parse_requires, parse_version, req_criticality,
    req_day, req_ecosystem_value, req_id, req_int, req_package, req_str, req_token, req_windows,
    severity_sla, idem_key_valid,
)

# This service's own export document (stage 4).
DOC_FORMAT = "exposure-stage4-state"
DOC_VERSION = 4
# A document exported by the stage-3 service.
V3_FORMAT = "exposure-stage3-state"
V3_VERSION = 3
# A document exported by the stage-2 service: its releases require nothing.
V2_FORMAT = "exposure-stage2-state"
V2_VERSION = 2
V2_KEYS = (
    "format", "version", "highest_day", "ops_token", "feed_token", "scanner_token",
    "teams", "deployments", "held_tokens", "token_changes", "releases", "yanks", "freezes",
    "advisories", "scans", "changes", "exposures", "plans", "idempotency",
)
V3_KEYS = V2_KEYS + ("as_of_floor",)
DOC_KEYS = tuple(k for k in V3_KEYS if k != "exposures") + ("nseq", "acceptances", "scan_floor")
# A document exported by the stage-1 service (every package in it is in "plain").
S1_FORMAT = "exposure-stage1-state"
S1_VERSION = 1
S1_KEYS = tuple(k for k in V2_KEYS if k not in ("yanks", "freezes"))

LATE_DAYS = 14          # a scan may be this many days below the highest accepted day


def pkg_out(pkg):
    return {"ecosystem": pkg[0], "package": pkg[1]}


class Snap(object):
    """What a deployment ran after one scan.  `packages` is never mutated; `via` is the lazily
    built map package -> top-level package names that reach it.  `seq` is the acceptance order,
    `hw` the highest accepted day before the scan was accepted (the scan is *late* when `day`
    is below it)."""
    __slots__ = ("day", "seq", "hw", "packages", "via", "dep")

    def __init__(self, day, packages, seq=0, hw=0, dep=None):
        self.day = day
        self.seq = seq
        self.hw = hw
        self.packages = packages   # (ecosystem, package) -> (version key, version text)
        self.via = None
        self.dep = dep


EMPTY_SNAP = Snap(None, {})


def build_segs(snaps, pkg):
    """The moments at which the version of `pkg` that a deployment runs changes: [(day, seq,
    version key or None)], from its scans in moment order."""
    out = []
    last = None
    for s in snaps:
        e = s.packages.get(pkg)
        k = e[0] if e is not None else None
        if k != last:
            out.append((s.day, s.seq, k))
            last = k
    return out


def pair_intervals(segs, cover):
    """The exposures of one deployment to one advisory: [[opened_day, closed_day or None]] in
    order.  `segs` is what the deployment runs of the advisory's package and `cover` what the
    advisory covers, each by moment.  A run that opens and closes on one day is never visible
    at the end of a day and is dropped; a close followed by a reopen splits the run."""
    out = []
    si = ci = 0
    ns = len(segs)
    nc = len(cover)
    cv = None
    cr = None
    opened = None
    while si < ns or ci < nc:
        if ci >= nc or (si < ns and (segs[si][0], segs[si][1]) < (cover[ci][0], cover[ci][1])):
            d = segs[si][0]
            cv = segs[si][2]
            si += 1
        else:
            d = cover[ci][0]
            cr = cover[ci][2]
            ci += 1
        h = False
        if cv is not None and cr is not None:
            for lo, hi in cr:
                if (lo is None or cv >= lo) and (hi is None or cv < hi):
                    h = True
                    break
        if h:
            if opened is None:
                opened = d
        elif opened is not None:
            if d > opened:
                out.append([opened, d])
            opened = None
    if opened is not None:
        out.append([opened, None])
    return out


class Dep(object):
    __slots__ = ("id", "team", "criticality", "windows", "wset", "packages", "last_scan_day",
                 "freezes", "snaps", "snap_days", "h_days", "h_crit", "h_win", "segs", "gen")

    def __init__(self, dep_id, team, criticality, windows):
        self.id = dep_id
        self.team = team
        self.criticality = criticality
        self.windows = list(windows)
        self.wset = frozenset(windows)
        self.packages = {}  # (ecosystem, package) -> (version key, version text as scanned)
        self.last_scan_day = None
        self.freezes = []   # [(from, until)]
        self.snaps = []     # every scan, in moment order (day, then acceptance order)
        self.snap_days = []
        self.h_days = [-1]  # criticality / windows history: values from that day on
        self.h_crit = [criticality]
        self.h_win = [tuple(windows)]
        self.segs = {}      # package -> build_segs(snaps, package), kept while the scans allow it
        self.gen = 0        # bumps on every scan of the deployment

    def snap_at(self, day, excl=None):
        """What the latest scan up to the end of `day` reported (EMPTY_SNAP when none); scans
        whose seq is in `excl` are left out."""
        i = bisect.bisect_right(self.snap_days, day)
        if excl:
            snaps = self.snaps
            while i and snaps[i - 1].seq in excl:
                i -= 1
        return self.snaps[i - 1] if i else EMPTY_SNAP

    def snap(self):
        return self.snaps[-1] if self.snaps else EMPTY_SNAP

    def values_at(self, day):
        i = bisect.bisect_right(self.h_days, day) - 1
        return self.h_crit[i], self.h_win[i]

    def frozen(self, day):
        for lo, hi in self.freezes:
            if lo <= day <= hi:
                return True
        return False

    def segs_for(self, pkg):
        s = self.segs.get(pkg)
        if s is None:
            s = self.segs[pkg] = build_segs(self.snaps, pkg)
        return s


class Adv(object):
    __slots__ = ("id", "package", "ranges_out", "ranges", "severity", "likelihood",
                 "published_day", "pub_seq", "exploited_day", "flag_day",
                 "pub_ranges_out", "pub_severity", "amends", "withdrawn", "amended_day",
                 "cover", "sev_days", "sev_vals", "ix")

    def __init__(self, adv_id, package, ranges_out, ranges, severity, likelihood, published_day,
                 pub_seq, exploited_day=None, flag_day=None):
        self.id = adv_id
        self.package = package
        self.ranges_out = ranges_out
        self.ranges = ranges
        self.severity = severity
        self.likelihood = likelihood
        self.published_day = published_day
        self.pub_seq = pub_seq
        self.exploited_day = exploited_day
        self.flag_day = flag_day          # the day of the flag request (exploited_day = since)
        self.pub_ranges_out = ranges_out
        self.pub_severity = severity
        self.amends = []                  # [(day, seq, ranges_out or None, severity or None)]
        self.withdrawn = None             # (day, seq)
        self.amended_day = None
        self.cover = [(published_day, pub_seq, ranges)]   # what it covers, by moment
        self.sev_days = [published_day]
        self.sev_vals = [severity]
        self.ix = -1                      # position in State.adv_obj (the exposure index uses it)

    def amend(self, day, seq, ranges_out, ranges, severity):
        self.amends.append((day, seq, ranges_out, severity))
        self.amended_day = day
        if ranges is not None:
            self.ranges_out = ranges_out
            self.ranges = ranges
            self.cover.append((day, seq, ranges))
        if severity is not None:
            self.severity = severity
            self.sev_days.append(day)
            self.sev_vals.append(severity)

    def withdraw(self, day, seq):
        self.withdrawn = (day, seq)
        self.cover.append((day, seq, None))

    def sev_at(self, day):
        i = bisect.bisect_right(self.sev_days, day) - 1
        return self.sev_vals[i if i > 0 else 0]

    def contains(self, v):
        for lo, hi in self.ranges:
            if (lo is None or v >= lo) and (hi is None or v < hi):
                return True
        return False

    def view(self):
        return {
            "advisory_id": self.id,
            "ecosystem": self.package[0],
            "package": self.package[1],
            "ranges": [dict(r) for r in self.ranges_out],
            "severity": self.severity,
            "likelihood": self.likelihood,
            "published_day": self.published_day,
            "exploited_day": self.exploited_day,
            "amended_day": self.amended_day,
            "withdrawn_day": None if self.withdrawn is None else self.withdrawn[0],
        }


# The exposure index.  Every deployment keeps its exposure intervals as one sorted list of
# events, each an integer ((day * 2 + kind) << EV_BITS) | advisory index, kind 0 = an exposure
# closed on that day, kind 1 = an exposure opened (a close sorts before an open of the same day).
# The open set at the end of day D is the replay of the events up to D; every EV_STEP events a
# checkpoint holds the open set so a replay is short.  A read of any past day costs a few
# checkpoint copies per deployment instead of a walk over every interval ever recorded.
EV_BITS = 24
EV_MASK = (1 << EV_BITS) - 1
EV_STEP = 128


def weight(crit, sev, exploited, fix_by, day):
    w = crit * sev
    if exploited:
        w *= 10
    if day > fix_by:
        w *= 5
    return w


def fingerprint(method, path, body):
    canon = json.dumps(body, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256((method + " " + path + "\n" + canon).encode("utf-8")).hexdigest()


class State(object):
    def __init__(self):
        self.highest = 0
        self.nseq = 0              # acceptance order of the state-changing requests so far
        self.ops_token = None
        self.feed_token = None
        self.scanner_token = None
        self.teams = {}            # team_id -> token
        self.deployments = {}      # id -> Dep
        self.dep_order = []        # sorted deployment ids
        self.team_deps = {}        # team_id -> sorted deployment ids
        self.token_owner = {}      # token -> "ops" | "feed" | "scanner" | "team:<id>"
        self.held = set()
        self.token_log = []
        self.releases_log = []
        self.yanks_log = []
        self.freezes_log = []
        self.rel_sorted = {}       # (eco, package) -> sorted version keys
        self.rel_text = {}         # (eco, package) -> {version key: text as released}
        self.rel_gen = {}          # (eco, package) -> int, bumps on release and on yank
        self.req_on = {}           # (eco, package) -> [(package, version key, lo, hi)] who requires it
        self.bounds_cache = {}     # (eco, package) -> (rel_epoch, sorted ends of ranges set on it)
        self.noset = {}            # (deployment, advisory, package) -> (rel_epoch, snap): no set can close it
        self.rel_epoch = 0         # bumps on every release, yank and amendment (planner caches)
        self.dctx_cache = {}       # deployment id -> (rel_epoch, snap, planner context)
        self.rel_req = {}          # ((eco, package), version key) -> ((pkg, lo, hi), ...)
        self.req_pkgs = set()      # packages with at least one release that requires something
        self.yanked = set()        # ((eco, package), version key)
        self.safe_cache = {}       # advisory_id -> (gen, [versions outside every range])
        self.advisories = {}
        self.adv_by_pkg = {}       # (eco, package) -> [advisory ids] in publication order
        self.ever = {}             # (eco, package) -> set of deployment ids that were scanned running it
        self.adv_gen = 0           # bumps on every advisory publication, amendment and withdrawal
        self.exp = {}              # deployment id -> {advisory id -> opened_day}: holds now
        self.exp_ids = {}          # deployment id -> sorted advisory ids that hold now
        self.hist = {}             # deployment id -> {advisory id -> [[opened, closed or None], ...]}
        self.hist_ids = {}         # deployment id -> sorted advisory ids that ever had an exposure
        self.accept = {}           # (deployment id, advisory id) -> [(from, until)]
        self.late = []             # late scans (Snap) in acceptance order; their hw never decreases
        self.late_hw = []
        self._excl = {}            # first late scan left out -> {deployment id: frozenset of seqs}
        self.pkg_gen = {}          # (eco, package) -> bumps on a publication, amendment, withdrawal
        self.floor = 0             # lowest accepted as_of (set by importing an older export)
        self.scan_floor = 0        # lowest accepted scan day and `known` (set by importing an export)
        self.adv_obj = []          # advisory index -> Adv (an index is small and never reused)
        self.ev = {}               # deployment id -> sorted exposure events (see EV_*)
        self.cps = {}              # deployment id -> checkpoints: open sets after every EV_STEP events
        self._chg = []             # (deployment, advisory, old, new) intervals not yet in `ev`
        self._bulk = False
        self.live = False          # a late scan prepares the view without itself once serving
        self.accept_deps = set()   # deployments with at least one acceptance
        self._kthr = None          # sorted values that tell two `known` values apart
        self._sum_cache = {}                           # (day, excluded, known) -> summary (past days only)
        self._alt = {}             # (deployment id, excluded seqs) -> (dep gen, adv gen, hist, ids)
        self.plans = {}            # day -> plan dict
        self.scans_log = []        # not used for state; kept for the export order
        self._vint = {}            # (eco, package, text) -> (package, (version key, text), triple)
        self.changes_log = []
        self.idem = {}             # (scope, key) -> (fingerprint, status, body_text)
        self.acc_log = []          # acceptance records in acceptance order

    # ------------------------------------------------------------------ reset
    @classmethod
    def from_reset(cls, body):
        check_fields(body, ("teams", "deployments", "feed_token", "scanner_token", "ops_token"),
                     what="reset body")
        st = cls()
        used = set()

        def take_token(value, name):
            req_token(value, name)
            if value in used:
                fail("tokens must be unique")
            used.add(value)
            return value

        if type(body["teams"]) is not list or type(body["deployments"]) is not list:
            fail("teams and deployments must be lists")
        for t in body["teams"]:
            check_fields(t, ("team_id", "token"), what="team")
            tid = req_id(t["team_id"], "team_id")
            if tid in st.teams:
                fail("duplicate team_id")
            tok = take_token(t["token"], "team token")
            st.teams[tid] = tok
            st.token_owner[tok] = "team:" + tid
        for d in body["deployments"]:
            check_fields(d, ("deployment_id", "team_id", "criticality", "windows"),
                         what="deployment")
            did = req_id(d["deployment_id"], "deployment_id")
            if did in st.deployments:
                fail("duplicate deployment_id")
            tid = req_id(d["team_id"], "team_id")
            if tid not in st.teams:
                fail("deployment references an unlisted team")
            st.deployments[did] = Dep(did, tid, req_criticality(d["criticality"]),
                                      req_windows(d["windows"]))
        st.feed_token = take_token(body["feed_token"], "feed_token")
        st.scanner_token = take_token(body["scanner_token"], "scanner_token")
        st.ops_token = take_token(body["ops_token"], "ops_token")
        st.token_owner[st.feed_token] = "feed"
        st.token_owner[st.scanner_token] = "scanner"
        st.token_owner[st.ops_token] = "ops"
        st.held = set(st.token_owner)
        st._finish_deployments()
        return st

    def _finish_deployments(self):
        self.dep_order = sorted(self.deployments)
        self.team_deps = {}
        for did in self.dep_order:
            self.team_deps.setdefault(self.deployments[did].team, []).append(did)
            self.exp[did] = {}
            self.exp_ids[did] = []
            self.hist[did] = {}
            self.hist_ids[did] = []
            self.ev[did] = []
            self.cps[did] = []

    # -------------------------------------------------------------- exposures
    def _set_hist(self, dep_id, aid, ivs):
        """Replace the exposures of one deployment to one advisory."""
        h = self.hist[dep_id]
        old = h.get(aid)
        if not self._bulk and (old or ivs) and old != ivs:
            self._chg.append((dep_id, aid, old, ivs))
        if ivs:
            if old is None:
                bisect.insort(self.hist_ids[dep_id], aid)
            h[aid] = ivs
        elif old is not None:
            del h[aid]
            ids = self.hist_ids[dep_id]
            del ids[bisect.bisect_left(ids, aid)]
        cur = self.exp[dep_id]
        if ivs and ivs[-1][1] is None:
            if aid not in cur:
                bisect.insort(self.exp_ids[dep_id], aid)
            cur[aid] = ivs[-1][0]
        elif aid in cur:
            del cur[aid]
            ids = self.exp_ids[dep_id]
            del ids[bisect.bisect_left(ids, aid)]

    def _recompute(self, dep, adv):
        self._set_hist(dep.id, adv.id, pair_intervals(dep.segs_for(adv.package), adv.cover))

    def reg_adv(self, adv):
        adv.ix = len(self.adv_obj)
        self.adv_obj.append(adv)
        self.advisories[adv.id] = adv

    def _events(self, ix, ivs, start):
        out = []
        for o, c in ivs[start:]:
            out.append((((o << 1) | 1) << EV_BITS) | ix)
            if c is not None:
                out.append(((c << 1) << EV_BITS) | ix)
        return out

    def _ix_rebuild(self, dep_id):
        ev = []
        for aid, ivs in self.hist[dep_id].items():
            ev.extend(self._events(self.advisories[aid].ix, ivs, 0))
        ev.sort()
        old = self.ev[dep_id]
        keep = 0                   # checkpoints that cover only events that did not change
        n = min(len(ev), len(old)) // EV_STEP
        while keep < n and ev[keep * EV_STEP:(keep + 1) * EV_STEP] == old[keep * EV_STEP:(keep + 1) * EV_STEP]:
            keep += 1
        self.ev[dep_id] = ev
        del self.cps[dep_id][keep:]

    def _flush(self):
        """Bring the event lists up to date with the intervals that changed."""
        chg = self._chg
        self._chg = []
        by = {}
        for d, aid, old, new in chg:
            by.setdefault(d, []).append((aid, old, new))
        for d, lst in by.items():
            if len(lst) > 6:
                self._ix_rebuild(d)
                continue
            ev = self.ev[d]
            low = len(ev)
            for aid, old, new in lst:
                ix = self.advisories[aid].ix
                k = 0
                if old and new:
                    m = min(len(old), len(new))
                    while k < m and old[k] == new[k]:
                        k += 1
                if old:
                    for e in self._events(ix, old, k):
                        i = bisect.bisect_left(ev, e)
                        del ev[i]
                        if i < low:
                            low = i
                if new:
                    for e in self._events(ix, new, k):
                        i = bisect.bisect_left(ev, e)
                        ev.insert(i, e)
                        if i < low:
                            low = i
            del self.cps[d][low // EV_STEP:]
        if self.live:
            for d in by:           # the checkpoints are ready before the next read needs them
                self.open_dep(d, self.highest)

    def open_dep(self, dep_id, day, excl=None):
        """{advisory index: opened day} of the exposures of a deployment open at the end of
        `day`; `excl`: late scans (seqs) left out."""
        ev = self.ev[dep_id]
        n = bisect.bisect_right(ev, (((day << 1) | 1) << EV_BITS) | EV_MASK)
        j = n // EV_STEP
        cps = self.cps[dep_id]
        while len(cps) < j:
            cur = cps[-1].copy() if cps else {}
            s = len(cps) * EV_STEP
            for e in ev[s:s + EV_STEP]:
                if (e >> EV_BITS) & 1:
                    cur[e & EV_MASK] = e >> (EV_BITS + 1)
                else:
                    cur.pop(e & EV_MASK, None)
            cps.append(cur)
        cur = cps[j - 1].copy() if j else {}
        for e in ev[j * EV_STEP:n]:
            if (e >> EV_BITS) & 1:
                cur[e & EV_MASK] = e >> (EV_BITS + 1)
            else:
                cur.pop(e & EV_MASK, None)
        if excl:
            ent = self.alt_hist(self.deployments[dep_id], excl)
            if ent[3] <= day:      # scans of later days change nothing about this day
                flat = ent[4]
                if flat is None:
                    flat = ent[4] = [t for pc in ent[2].values() for t in pc[1]]
                bis = bisect.bisect_right
                for ix, ivs, starts in flat:
                    i = bis(starts, day) - 1
                    if i >= 0 and (ivs[i][1] is None or ivs[i][1] > day):
                        cur[ix] = starts[i]
                    else:
                        cur.pop(ix, None)
        return cur

    def warm(self):
        """Build every checkpoint now, so that the first read of the past is not the one that
        pays for them."""
        for dep_id in self.dep_order:
            self.open_dep(dep_id, self.highest)

    def kclass(self, known):
        """`known` reduced to what tells it apart from the others: the same answer for the
        same class (None: everything that was ever accepted is known)."""
        if known is None:
            return None
        t = self._kthr
        if t is None:
            v = set(self.late_hw)
            for a in self.advisories.values():
                if a.flag_day is not None:
                    v.add(a.flag_day)
            t = self._kthr = sorted(v)
        if not t or known >= t[-1]:
            return None
        i = bisect.bisect_right(t, known)
        return t[i - 1] if i else -1

    def rebuild_all(self):
        """Derive every exposure from the scans and advisories (import)."""
        self._bulk = True
        try:
            self._rebuild_all()
        finally:
            self._bulk = False
        self._chg = []
        for dep_id in self.dep_order:
            self._ix_rebuild(dep_id)

    def _rebuild_all(self):
        for dep in self.deployments.values():
            pkgs = set()
            for s in dep.snaps:
                pkgs.update(s.packages)
            for pkg in pkgs:
                self.ever.setdefault(pkg, set()).add(dep.id)
            for pkg in pkgs:
                advs = self.adv_by_pkg.get(pkg)
                if not advs:
                    continue
                for aid in advs:
                    self._recompute(dep, self.advisories[aid])

    # --------------------------------------------------------------- releases
    def _add_release(self, pkg, key, text, day, req_out=(), req_in=()):
        bisect.insort(self.rel_sorted.setdefault(pkg, []), key)
        self.rel_text.setdefault(pkg, {})[key] = text
        self.rel_gen[pkg] = self.rel_gen.get(pkg, 0) + 1
        self.rel_epoch += 1
        if req_in:
            self.rel_req[(pkg, key)] = req_in
            self.req_pkgs.add(pkg)
            for (q, lo, hi) in req_in:
                self.req_on.setdefault(q, []).append((pkg, key, lo, hi))
        self.releases_log.append({"ecosystem": pkg[0], "package": pkg[1], "version": text,
                                  "day": day, "requires": [dict(r) for r in req_out]})

    def is_released(self, pkg, key):
        return key in self.rel_text.get(pkg, ())

    def _add_yank(self, pkg, key, day):
        self.yanked.add((pkg, key))
        self.rel_gen[pkg] = self.rel_gen.get(pkg, 0) + 1
        self.rel_epoch += 1
        self.yanks_log.append({"ecosystem": pkg[0], "package": pkg[1],
                               "version": self.rel_text[pkg][key], "day": day})

    # ----------------------------------------------------------- application
    def apply(self, e):
        t = e["t"]
        if t != "idem":
            self.nseq += 1
        getattr(self, "_a_" + t)(e)
        if self._chg:
            self._flush()
        i = e.get("i")
        if i:
            self.idem[(i[0], i[1])] = (i[2], i[3], i[4])
        hd = e.get("hd")
        if hd is not None and hd > self.highest:
            self.highest = hd

    def _a_idem(self, e):
        pass

    def _a_release(self, e):
        pkg = (e["eco"], e["package"])
        req_out, req_in = parse_requires(e["eco"], e["package"], e.get("requires", []))
        self._add_release(pkg, parse_version(e["eco"], e["version"]), e["version"], e["day"],
                          req_out, req_in)

    def _a_yank(self, e):
        pkg = (e["eco"], e["package"])
        self._add_yank(pkg, parse_version(e["eco"], e["version"]), e["day"])

    def _a_freeze(self, e):
        dep = self.deployments[e["dep"]]
        dep.freezes.append((e["from"], e["until"]))
        self.freezes_log.append({"deployment_id": dep.id, "from": e["from"], "until": e["until"],
                                 "day": e["day"]})

    def _a_advisory(self, e):
        a = e["adv"]
        eco = a["ecosystem"]
        ranges_out, ranges = parse_ranges(eco, a["ranges"])
        adv = Adv(a["advisory_id"], (eco, a["package"]), ranges_out, ranges, a["severity"],
                  a["likelihood"], e["day"], self.nseq)
        self.reg_adv(adv)
        self.adv_by_pkg.setdefault(adv.package, []).append(adv.id)
        self.adv_gen += 1
        self.pkg_gen[adv.package] = self.pkg_gen.get(adv.package, 0) + 1
        for dep_id in sorted(self.ever.get(adv.package, ())):
            self._recompute(self.deployments[dep_id], adv)
        self._refresh_alt(adv.package)

    def _a_amend(self, e):
        adv = self.advisories[e["id"]]
        ranges_out = ranges = None
        if e.get("ranges") is not None:
            ranges_out, ranges = parse_ranges(adv.package[0], e["ranges"])
        adv.amend(e["day"], self.nseq, ranges_out, ranges, e.get("severity"))
        self.safe_cache.pop(adv.id, None)
        self.rel_epoch += 1
        self.adv_gen += 1
        if ranges is not None:
            self.pkg_gen[adv.package] = self.pkg_gen.get(adv.package, 0) + 1
            for dep_id in sorted(self.ever.get(adv.package, ())):
                self._recompute(self.deployments[dep_id], adv)
            self._refresh_alt(adv.package)

    def _a_withdraw(self, e):
        adv = self.advisories[e["id"]]
        adv.withdraw(e["day"], self.nseq)
        self.safe_cache.pop(adv.id, None)
        self.rel_epoch += 1
        self.adv_gen += 1
        self.pkg_gen[adv.package] = self.pkg_gen.get(adv.package, 0) + 1
        for dep_id in sorted(self.ever.get(adv.package, ())):
            self._recompute(self.deployments[dep_id], adv)
        self._refresh_alt(adv.package)

    def _a_exploited(self, e):
        adv = self.advisories[e["id"]]
        since = e.get("since")
        adv.exploited_day = e["day"] if since is None else since
        adv.flag_day = e["day"]
        self._kthr = None
        self._sum_cache.clear()      # a flag can say that a past day was exploited already

    def _a_accept(self, e):
        self.accept.setdefault((e["dep"], e["adv"]), []).append((e["day"], e["until"]))
        self.accept_deps.add(e["dep"])
        self.acc_log.append({"deployment_id": e["dep"], "advisory_id": e["adv"],
                             "day": e["day"], "until": e["until"], "seq": self.nseq})

    def vint(self, eco, name, text):
        """One shared object per distinct (package, version text) a scan ever reported: a long
        history of scans would otherwise hold a copy of every entry."""
        t = self._vint.get((eco, name, text))
        if t is None:
            t = ((eco, name), (parse_version(eco, text), text), (eco, name, text))
            self._vint[(eco, name, text)] = t
        return t

    def _a_scan(self, e):
        dep = self.deployments[e["dep"]]
        day = e["day"]
        new = {}
        for eco, name, text in e["packages"]:
            t = self.vint(eco, name, text)
            new[t[0]] = t[1]
        snap = Snap(day, new, self.nseq, self.highest, dep.id)
        self._insert_scan(dep, snap)
        if day < snap.hw:
            self.late.append(snap)
            self.late_hw.append(snap.hw)
            # the past (days from the scan's day on) may read differently now
            self._kthr = None
            self._excl = {}
            self._sum_cache.clear()
            if self.live:
                self._prepare_alt(dep)

    def _insert_scan(self, dep, snap):
        """Put a scan in moment order, derive the exposures that it changes."""
        i = bisect.bisect_right(dep.snap_days, snap.day)
        prev = dep.snaps[i - 1] if i else EMPTY_SNAP
        last = i == len(dep.snaps)
        dep.snaps.insert(i, snap)
        dep.snap_days.insert(i, snap.day)
        dep.gen += 1
        new = snap.packages
        before = prev.packages
        changed = [p for p in before if p not in new or new[p][0] != before[p][0]]
        changed.extend(p for p in new if p not in before)
        for pkg in new:
            s = self.ever.get(pkg)
            if s is None:
                self.ever[pkg] = {dep.id}
            else:
                s.add(dep.id)
        if last:
            dep.packages = new
            dep.last_scan_day = snap.day
            for pkg in changed:
                segs = dep.segs.get(pkg)
                if segs is not None:
                    e = new.get(pkg)
                    k = e[0] if e is not None else None
                    if (segs[-1][2] if segs else None) != k:
                        segs.append((snap.day, snap.seq, k))
        else:
            for pkg in changed:
                dep.segs.pop(pkg, None)
        for pkg in changed:
            for aid in self.adv_by_pkg.get(pkg, ()):
                self._recompute(dep, self.advisories[aid])

    def _a_change(self, e):
        dep = self.deployments[e["dep"]]
        rec = {"deployment_id": dep.id, "day": e["day"]}
        if "criticality" in e:
            dep.criticality = e["criticality"]
            rec["criticality"] = e["criticality"]
        if "windows" in e:
            dep.windows = list(e["windows"])
            dep.wset = frozenset(e["windows"])
            rec["windows"] = list(e["windows"])
        self.changes_log.append(rec)
        dep.h_days.append(e["day"])
        dep.h_crit.append(dep.criticality)
        dep.h_win.append(tuple(dep.windows))

    def _a_token(self, e):
        kind, tok = e["kind"], e["token"]
        if kind == "team":
            old = self.teams[e["team_id"]]
            self.teams[e["team_id"]] = tok
            owner = "team:" + e["team_id"]
        elif kind == "feed":
            old, self.feed_token, owner = self.feed_token, tok, "feed"
        else:
            old, self.scanner_token, owner = self.scanner_token, tok, "scanner"
        self.token_owner.pop(old, None)
        self.token_owner[tok] = owner
        self.held.add(tok)
        self.token_log.append({"kind": kind, "team_id": e.get("team_id"), "token": tok,
                               "day": e["day"]})

    def _a_plan(self, e):
        self.plans[e["day"]] = {"day": e["day"], "slots": e["slots"], "upgrades": e["upgrades"]}

    # ---------------------------------------------------------------- views
    def dep_view(self, dep):
        return {
            "deployment_id": dep.id,
            "team_id": dep.team,
            "criticality": dep.criticality,
            "windows": list(dep.windows),
            "packages": [{"ecosystem": p[0], "package": p[1], "version": t}
                         for p, (_k, t) in sorted(dep.packages.items())],
            "last_scan_day": dep.last_scan_day,
        }

    def dep_view_at(self, dep, day):
        """The deployment as it stood at the end of `day` (day < highest), as it is known now."""
        crit, windows = dep.values_at(day)
        snap = dep.snap_at(day)
        return {
            "deployment_id": dep.id,
            "team_id": dep.team,
            "criticality": crit,
            "windows": list(windows),
            "packages": [{"ecosystem": p[0], "package": p[1], "version": t}
                         for p, (_k, t) in sorted(snap.packages.items())],
            "last_scan_day": snap.day,
        }

    # -- requirements between the packages a deployment runs ----------------
    def via_map(self, snap):
        """package -> tuple of the top-level package names that reach it (itself included)."""
        m = snap.via
        if m is not None:
            return m
        pk = snap.packages
        rr = self.rel_req
        edges = {}
        required = set()
        for p, (k, _t) in pk.items():
            tgt = [q for (q, _lo, _hi) in rr.get((p, k), ()) if q in pk]
            edges[p] = tgt
            required.update(tgt)
        out = {p: [] for p in pk}
        for t in sorted(p for p in pk if p not in required):
            seen = {t}
            stack = [t]
            while stack:
                x = stack.pop()
                out[x].append(t[1])
                for y in edges[x]:
                    if y not in seen:
                        seen.add(y)
                        stack.append(y)
        m = {p: tuple(v) for p, v in out.items()}
        snap.via = m
        return m

    # -- one exposure on a day read ------------------------------------------
    def calc(self, adv, dep_id, opened, day, known):
        """(severity, fix_by, exploited, accepted_until, overdue) of an exposure on `day`
        in the view of `known` (None: as it is known now)."""
        sev = adv.sev_at(day)
        fix_by = opened + severity_sla(sev)
        ed = adv.exploited_day
        exploited = ed is not None and ed <= day and (known is None or adv.flag_day <= known)
        au = None
        if self.accept:
            lst = self.accept.get((dep_id, adv.id))
            if lst:
                for f, u in lst:
                    if f <= day <= u and (au is None or u > au):
                        au = u
        return sev, fix_by, exploited, au, au is None and day > fix_by

    def accepted_on(self, dep_id, adv_id, day):
        lst = self.accept.get((dep_id, adv_id)) if self.accept else None
        if lst:
            for f, u in lst:
                if f <= day <= u:
                    return True
        return False

    def expo_row(self, dep, adv, opened, snap, day, known):
        pkg = adv.package
        _sev, fix_by, exploited, au, overdue = self.calc(adv, dep.id, opened, day, known)
        return {
            "deployment_id": dep.id,
            "advisory_id": adv.id,
            "ecosystem": pkg[0],
            "package": pkg[1],
            "version": snap.packages[pkg][1],
            "via": list(self.via_map(snap)[pkg]),
            "opened_day": opened,
            "fix_by": fix_by,
            "exploited": exploited,
            "overdue": overdue,
            "accepted_until": au,
        }

    def _summarize(self, items, day, known):
        n = overdue = expl = risk = 0
        cur = None
        crit = 0
        for dep_id, aid, opened in items:
            if dep_id != cur:
                cur = dep_id
                crit = self.deployments[dep_id].values_at(day)[0]
            adv = self.advisories[aid]
            sev, fix_by, exploited, au, over = self.calc(adv, dep_id, opened, day, known)
            n += 1
            if over:
                overdue += 1
            if exploited:
                expl += 1
            if au is None:
                risk += weight(crit, sev, exploited, fix_by, day)
        return {"day": day, "open_exposures": n, "overdue": overdue,
                "exploited_open": expl, "risk": risk}

    def summary(self):
        return self._sum_all(self.highest, None, {})

    def list_exposures(self, team, dep_filter, limit, after, eco=None):
        if dep_filter is not None:
            order = [dep_filter]
        elif team is not None:
            order = self.team_deps.get(team, [])
        else:
            order = self.dep_order
        start = 0
        after_adv = None
        if after is not None:
            start = bisect.bisect_left(order, after[0])
            after_adv = after[1]
        rows = []
        more = False
        day = self.highest
        for idx in range(start, len(order)):
            dep_id = order[idx]
            ids = self.exp_ids[dep_id]
            if not ids:
                continue
            lo = 0
            if after_adv is not None and dep_id == after[0]:
                lo = bisect.bisect_right(ids, after_adv)
            dep = self.deployments[dep_id]
            exps = self.exp[dep_id]
            snap = dep.snap()
            for j in range(lo, len(ids)):
                aid = ids[j]
                adv = self.advisories[aid]
                if eco is not None and adv.package[0] != eco:
                    continue
                if len(rows) >= limit:
                    more = True
                    break
                rows.append(self.expo_row(dep, adv, exps[aid], snap, day, None))
            if more:
                break
        return rows, more

    # -- the past (as_of < highest) and what was known (known < highest) ----------------
    def excluded(self, known):
        """{deployment id: frozenset of scan seqs} left out of the view of `known`: the late
        scans accepted after the first request with a day above `known`.  A scan of a day after
        the day read changes nothing about that day, so the day read does not matter."""
        if known is None or not self.late:
            return {}
        i = bisect.bisect_right(self.late_hw, known)
        if i >= len(self.late):
            return {}
        c = self._excl.get(i)
        if c is None:
            out = {}
            for x in self.late[i:]:
                out.setdefault(x.dep, set()).add(x.seq)
            c = self._excl[i] = {d: frozenset(v) for d, v in out.items()}
        return c

    def _prepare_alt(self, dep):
        """A late scan was accepted: derive the views of this deployment without the late
        scans, for every `known` that tells the late scans apart, so that a read finds them."""
        hw = self.late_hw
        firsts = [0] + [j for j in range(1, len(hw)) if hw[j - 1] < hw[j]]
        if len(firsts) > 6:
            return
        for i in firsts:
            ex = frozenset(x.seq for x in self.late[i:] if x.dep == dep.id)
            if ex:
                self.alt_hist(dep, ex)

    def alt_hist(self, dep, excl):
        """The exposure history of a deployment without the scans in `excl` (late scans), as an
        entry [dep gen, advisory gen, {package: [package gen, pairs]}, first day of the scans
        left out, the pairs of all packages as one list or None].  The pairs are those
        that differ from the deployment's history, (advisory index, intervals, opened days).
        Leaving a scan out changes the timeline of a package only where that scan changed the
        package (its version differs from the scan before it in the full order), so only the
        pairs of those packages are derived again; the rest is the deployment's history.  A
        publication, amendment or withdrawal on a package derives only that package again."""
        key = (dep.id, excl)
        ent = self._alt.get(key)
        if ent is not None and ent[0] == dep.gen:
            if ent[1] != self.adv_gen:
                pg = self.pkg_gen
                kept = None
                for pkg, pc in ent[2].items():
                    if pc[0] != pg.get(pkg, 0):
                        if kept is None:
                            kept = [x for x in dep.snaps if x.seq not in excl]
                        ent[2][pkg] = self._alt_piece(dep, kept, pkg)
                        ent[4] = None
                ent[1] = self.adv_gen
            return ent
        snaps = dep.snaps
        affected = set()
        prev = EMPTY_SNAP
        for x in snaps:
            if x.seq in excl:
                a, b = x.packages, prev.packages
                for p, e in a.items():
                    f = b.get(p)
                    if f is None or f[0] != e[0]:
                        affected.add(p)
                for p in b:
                    if p not in a:
                        affected.add(p)
            prev = x
        kept = [x for x in snaps if x.seq not in excl]
        ent = [dep.gen, self.adv_gen, {pkg: self._alt_piece(dep, kept, pkg) for pkg in affected},
               min((x.day for x in snaps if x.seq in excl), default=0), None]
        if len(self._alt) >= 1024:
            self._alt.clear()
        self._alt[key] = ent
        return ent

    def _refresh_alt(self, pkg):
        """The advisories of a package changed: derive that package again in the views without
        late scans that are kept, so the next read finds them ready."""
        if not self.live or not self._alt:
            return
        gen = self.pkg_gen.get(pkg, 0)
        for (dep_id, excl), ent in self._alt.items():
            pc = ent[2].get(pkg)
            dep = self.deployments[dep_id]
            if pc is not None and pc[0] != gen and ent[0] == dep.gen:
                ent[2][pkg] = self._alt_piece(dep, [x for x in dep.snaps if x.seq not in excl], pkg)
                ent[4] = None

    def _alt_piece(self, dep, kept, pkg):
        segs = build_segs(kept, pkg)
        main = self.hist[dep.id]
        out = []
        for aid in self.adv_by_pkg.get(pkg, ()):
            adv = self.advisories[aid]
            ivs = pair_intervals(segs, adv.cover)
            if ivs != main.get(aid, []):
                out.append((adv.ix, ivs, [r[0] for r in ivs]))
        return [self.pkg_gen.get(pkg, 0), out]

    def list_exposures_at(self, day, known, team, dep_filter, limit, after, eco=None):
        known = self.kclass(known)
        excl = self.excluded(known)
        if dep_filter is not None:
            order = [dep_filter]
        elif team is not None:
            order = self.team_deps.get(team, [])
        else:
            order = self.dep_order
        start = 0
        after_adv = None
        if after is not None:
            start = bisect.bisect_left(order, after[0])
            after_adv = after[1]
        rows = []
        more = False
        obj = self.adv_obj
        for idx in range(start, len(order)):
            dep_id = order[idx]
            dep = self.deployments[dep_id]
            if team is not None and dep.team != team:
                continue
            ex = excl.get(dep_id)
            cur = self.open_dep(dep_id, day, ex)
            if not cur:
                continue
            items = sorted((obj[ix].id, o) for ix, o in cur.items())
            lo = 0
            if after_adv is not None and dep_id == after[0]:
                lo = bisect.bisect_right(items, after_adv, key=lambda t: t[0])
            snap = None
            for j in range(lo, len(items)):
                aid, opened = items[j]
                adv = self.advisories[aid]
                if eco is not None and adv.package[0] != eco:
                    continue
                if len(rows) >= limit:
                    more = True
                    break
                if snap is None:
                    snap = dep.snap_at(day, ex)
                rows.append(self.expo_row(dep, adv, opened, snap, day, known))
            if more:
                break
        return rows, more

    def _sum_all(self, day, known, excl):
        """The summary of the open exposures at the end of `day`."""
        obj = self.adv_obj
        accept = self.accept_deps
        info = {}                  # advisory index -> (severity weight, days to fix, exploited)
        n = overdue = expl = risk = 0
        for dep_id in self.dep_order:
            cur = self.open_dep(dep_id, day, excl.get(dep_id))
            if not cur:
                continue
            dep = self.deployments[dep_id]
            crit = dep.values_at(day)[0]
            if dep_id in accept:
                sub = self._summarize([(dep_id, obj[ix].id, o) for ix, o in cur.items()], day, known)
                n += sub["open_exposures"]
                overdue += sub["overdue"]
                expl += sub["exploited_open"]
                risk += sub["risk"]
                continue
            r = 0
            for ix, o in cur.items():
                t = info.get(ix)
                if t is None:
                    adv = obj[ix]
                    sev = adv.sev_at(day)
                    ed = adv.exploited_day
                    ex = ed is not None and ed <= day and (known is None or adv.flag_day <= known)
                    t = info[ix] = (sev * 10 if ex else sev, severity_sla(sev), 1 if ex else 0)
                b = t[0]
                if o + t[1] < day:
                    overdue += 1
                    b *= 5
                r += b
                expl += t[2]
            n += len(cur)
            risk += crit * r
        return {"day": day, "open_exposures": n, "overdue": overdue,
                "exploited_open": expl, "risk": risk}

    def summary_at(self, day, known):
        known = self.kclass(known)
        ck = (day, known)
        c = self._sum_cache.get(ck)
        if c is None:
            c = self._sum_cache[ck] = self._sum_all(day, known, self.excluded(known))
            if len(self._sum_cache) > 512:
                self._sum_cache.clear()
                self._sum_cache[ck] = c
        return c

    # ------------------------------------------------------------ export doc
    def to_doc(self):
        scans = []
        for dep_id in self.dep_order:
            for s in self.deployments[dep_id].snaps:
                scans.append((s.seq, dep_id, s))
        scans.sort(key=lambda t: t[0])
        advs = []
        for a in self.advisories.values():
            advs.append({
                "advisory_id": a.id, "ecosystem": a.package[0], "package": a.package[1],
                "ranges": [dict(r) for r in a.pub_ranges_out], "severity": a.pub_severity,
                "likelihood": a.likelihood, "published_day": a.published_day,
                "published_seq": a.pub_seq, "exploited_day": a.exploited_day,
                "flag_day": a.flag_day,
                "amendments": [dict(day=d, seq=s, ranges=None if r is None else [dict(x) for x in r],
                                    severity=sv) for d, s, r, sv in a.amends],
                "withdrawal": None if a.withdrawn is None else {"day": a.withdrawn[0],
                                                                 "seq": a.withdrawn[1]},
            })
        return {
            "format": DOC_FORMAT,
            "version": DOC_VERSION,
            "highest_day": self.highest,
            "nseq": self.nseq,
            "ops_token": self.ops_token,
            "feed_token": self.feed_token,
            "scanner_token": self.scanner_token,
            "teams": [{"team_id": t, "token": k} for t, k in self.teams.items()],
            "deployments": [self._doc_dep(self.deployments[d]) for d in self.deployments],
            "held_tokens": sorted(self.held),
            "token_changes": list(self.token_log),
            "releases": list(self.releases_log),
            "yanks": list(self.yanks_log),
            "freezes": list(self.freezes_log),
            "advisories": advs,
            "scans": [{"deployment_id": d, "day": s.day, "seq": s.seq, "hw": s.hw,
                       "packages": [{"ecosystem": p[0], "package": p[1], "version": v[1]}
                                    for p, v in sorted(s.packages.items())]}
                      for _q, d, s in scans],
            "changes": list(self.changes_log),
            "acceptances": list(self.acc_log),
            "plans": list(self.plans.values()),
            "idempotency": [{"scope": k[0], "key": k[1], "fingerprint": v[0], "status": v[1],
                             "body": v[2]} for k, v in self.idem.items()],
            "as_of_floor": self.floor,
            "scan_floor": self.scan_floor,
        }

    def _doc_dep(self, dep):
        d = self.dep_view(dep)
        d["initial_criticality"] = dep.h_crit[0]
        d["initial_windows"] = list(dep.h_win[0])
        return d

    @staticmethod
    def convert_stage1(doc):
        """Turn a document exported by the stage-1 service into a stage-2 document: every
        package is in `plain`; there are no yanks and no freezes."""
        check_fields(doc, S1_KEYS, what="document")

        def plain(rec, what):
            if type(rec) is not dict or "ecosystem" in rec:
                fail("%s is not a stage-1 record" % what)
            out = dict(rec)
            out["ecosystem"] = "plain"
            return out

        def each(v, what, fn):
            if type(v) is not list:
                fail(what + " must be a list")
            return [fn(x) for x in v]

        def dep(d):
            if type(d) is not dict:
                fail("deployment must be an object")
            d = dict(d)
            d["packages"] = each(d.get("packages"), "packages", lambda p: plain(p, "package entry"))
            return d

        def scan(s):
            if type(s) is not dict:
                fail("scan must be an object")
            s = dict(s)
            s["packages"] = each(s.get("packages"), "packages", lambda p: plain(p, "package entry"))
            return s

        def plan(p):
            if type(p) is not dict:
                fail("plan must be an object")
            p = dict(p)
            p["upgrades"] = each(p.get("upgrades"), "upgrades", lambda u: plain(u, "upgrade"))
            return p

        new = dict(doc)
        new["format"] = V2_FORMAT
        new["version"] = V2_VERSION
        new["deployments"] = each(doc["deployments"], "deployments", dep)
        new["releases"] = each(doc["releases"], "releases", lambda r: plain(r, "release"))
        new["advisories"] = each(doc["advisories"], "advisories", lambda a: plain(a, "advisory"))
        new["scans"] = each(doc["scans"], "scans", scan)
        new["plans"] = each(doc["plans"], "plans", plan)
        new["yanks"] = []
        new["freezes"] = []
        return new

    @staticmethod
    def convert_stage2(doc):
        """Turn a document exported by the stage-2 service into a stage-3 document: no release
        requires anything, a deployment's history starts from what it is now, and `as_of`
        starts at the highest day the document records."""
        check_fields(doc, V2_KEYS, what="document")
        if type(doc["releases"]) is not list or type(doc["deployments"]) is not list:
            fail("releases and deployments must be lists")
        new = dict(doc)
        new["format"] = V3_FORMAT
        new["version"] = V3_VERSION
        rels = []
        for r in doc["releases"]:
            if type(r) is not dict or "requires" in r:
                fail("release is not a stage-2 record")
            r = dict(r)
            r["requires"] = []
            rels.append(r)
        new["releases"] = rels
        deps = []
        for d in doc["deployments"]:
            if type(d) is not dict or "initial_criticality" in d or "initial_windows" in d:
                fail("deployment is not a stage-2 record")
            d = dict(d)
            d["initial_criticality"] = d.get("criticality")
            d["initial_windows"] = d.get("windows")
            deps.append(d)
        new["deployments"] = deps
        new["as_of_floor"] = req_day(doc["highest_day"], "highest_day")
        return new

    @staticmethod
    def convert_stage3(doc):
        """Turn a document exported by the stage-3 service into a stage-4 document, and return
        it with that document's `exposures` (to be checked against what is derived).  The
        advisories were never amended, withdrawn or accepted; the requests are numbered in day
        order (advisories before scans on one day: no exposure that is visible at the end of
        a day depends on that order); nothing is late; a scan or `known` below the highest day
        the document records is refused."""
        check_fields(doc, V3_KEYS, what="document")
        for k in ("advisories", "scans", "exposures"):
            if type(doc[k]) is not list:
                fail(k + " must be a list")
        events = []
        for i, a in enumerate(doc["advisories"]):
            if type(a) is not dict:
                fail("advisory must be an object")
            events.append((req_day(a.get("published_day"), "published_day"), 0, i))
        for i, s in enumerate(doc["scans"]):
            if type(s) is not dict:
                fail("scan must be an object")
            events.append((req_day(s.get("day"), "day"), 1, i))
        events.sort()
        seq = {}
        for n, (_d, kind, i) in enumerate(events, 1):
            seq[(kind, i)] = n
        new = {k: v for k, v in doc.items() if k != "exposures"}
        new["format"] = DOC_FORMAT
        new["version"] = DOC_VERSION
        new["advisories"] = [dict(a, published_seq=seq[(0, i)], flag_day=a.get("exploited_day"),
                                  amendments=[], withdrawal=None)
                             for i, a in enumerate(doc["advisories"])]
        new["scans"] = [dict(s, seq=seq[(1, i)], hw=s["day"]) for i, s in enumerate(doc["scans"])]
        new["acceptances"] = []
        new["nseq"] = len(events)
        new["scan_floor"] = req_day(doc["highest_day"], "highest_day")
        return new, doc["exposures"]

    @classmethod
    def from_doc(cls, doc):
        """Validate a whole export document (this service's, the stage-3, stage-2 or stage-1
        service's) and build a new State; never touches live state."""
        try:
            legacy = None
            if (type(doc) is dict and doc.get("format") == S1_FORMAT
                    and type(doc.get("version")) is int and doc["version"] == S1_VERSION):
                doc = cls.convert_stage1(doc)
            if (type(doc) is dict and doc.get("format") == V2_FORMAT
                    and type(doc.get("version")) is int and doc["version"] == V2_VERSION):
                doc = cls.convert_stage2(doc)
            if (type(doc) is dict and doc.get("format") == V3_FORMAT
                    and type(doc.get("version")) is int and doc["version"] == V3_VERSION):
                doc, legacy = cls.convert_stage3(doc)
            st = cls._from_doc(doc, legacy)
            st.warm()
            return st
        except Invalid:
            raise
        except (KeyError, TypeError, ValueError, AttributeError, IndexError) as exc:
            raise Invalid("malformed state document: %r" % (exc,))

    @classmethod
    def _from_doc(cls, doc, legacy=None):
        check_fields(doc, DOC_KEYS, what="document")
        if doc["format"] != DOC_FORMAT or type(doc["version"]) is not int or doc["version"] != DOC_VERSION:
            fail("unknown document format")
        st = cls()
        st.highest = req_day(doc["highest_day"], "highest_day")
        st.floor = req_day(doc["as_of_floor"], "as_of_floor")
        st.scan_floor = req_day(doc["scan_floor"], "scan_floor")
        st.nseq = req_int(doc["nseq"], "nseq", 0)
        if st.floor > st.highest or st.scan_floor > st.highest:
            fail("a floor is higher than highest_day")
        max_day = [0]
        seqs = set()

        def day_of(v, name):
            req_day(v, name)
            if v > max_day[0]:
                max_day[0] = v
            return v

        def seq_of(v, name="seq"):
            req_int(v, name, 1, st.nseq)
            if v in seqs:
                fail("duplicate seq")
            seqs.add(v)
            return v

        def list_of(v, name):
            if type(v) is not list:
                fail(name + " must be a list")
            return v

        def pkg_of(rec):
            return (req_ecosystem_value(rec["ecosystem"]), req_package(rec["package"]))

        # tokens ---------------------------------------------------------
        st.ops_token = None if doc["ops_token"] is None else req_token(doc["ops_token"])
        st.feed_token = None if doc["feed_token"] is None else req_token(doc["feed_token"])
        st.scanner_token = None if doc["scanner_token"] is None else req_token(doc["scanner_token"])
        current = []
        for team in list_of(doc["teams"], "teams"):
            check_fields(team, ("team_id", "token"), what="team")
            tid = req_id(team["team_id"], "team_id")
            if tid in st.teams:
                fail("duplicate team")
            st.teams[tid] = req_token(team["token"])
            current.append((st.teams[tid], "team:" + tid))
        for tok, owner in ((st.ops_token, "ops"), (st.feed_token, "feed"), (st.scanner_token, "scanner")):
            if tok is not None:
                current.append((tok, owner))
        for tok, owner in current:
            if tok in st.token_owner:
                fail("duplicate current token")
            st.token_owner[tok] = owner
        for tok in list_of(doc["held_tokens"], "held_tokens"):
            st.held.add(req_token(tok))
        if not set(st.token_owner) <= st.held:
            fail("current tokens must be held tokens")
        for rec in list_of(doc["token_changes"], "token_changes"):
            check_fields(rec, ("kind", "team_id", "token", "day"), what="token change")
            if rec["kind"] not in ("team", "feed", "scanner"):
                fail("bad token change kind")
            if rec["kind"] == "team":
                if rec["team_id"] not in st.teams:
                    fail("token change names unknown team")
            elif rec["team_id"] is not None:
                fail("token change team_id must be null")
            if req_token(rec["token"]) not in st.held:
                fail("token change token not held")
            day_of(rec["day"], "day")
            st.token_log.append({"kind": rec["kind"], "team_id": rec["team_id"],
                                 "token": rec["token"], "day": rec["day"]})

        # deployments ----------------------------------------------------
        raw_deps = []
        for d in list_of(doc["deployments"], "deployments"):
            check_fields(d, ("deployment_id", "team_id", "criticality", "windows", "packages",
                             "last_scan_day", "initial_criticality", "initial_windows"),
                         what="deployment")
            did = req_id(d["deployment_id"], "deployment_id")
            if did in st.deployments:
                fail("duplicate deployment")
            if req_id(d["team_id"], "team_id") not in st.teams:
                fail("deployment references unknown team")
            dep = Dep(did, d["team_id"], req_criticality(d["criticality"]),
                      req_windows(d["windows"]))
            dep.h_crit = [req_criticality(d["initial_criticality"])]
            dep.h_win = [tuple(req_windows(d["initial_windows"]))]
            st.deployments[did] = dep
            raw_deps.append(d)
        st._finish_deployments()

        # releases and yanks ---------------------------------------------
        for r in list_of(doc["releases"], "releases"):
            check_fields(r, ("ecosystem", "package", "version", "day", "requires"), what="release")
            pkg = pkg_of(r)
            key = parse_version(pkg[0], r["version"])
            if st.is_released(pkg, key):
                fail("duplicate release")
            day_of(r["day"], "day")
            req_out, req_in = parse_requires(pkg[0], pkg[1], r["requires"])
            st._add_release(pkg, key, r["version"], r["day"], req_out, req_in)
        for y in list_of(doc["yanks"], "yanks"):
            check_fields(y, ("ecosystem", "package", "version", "day"), what="yank")
            pkg = pkg_of(y)
            key = parse_version(pkg[0], y["version"])
            if not st.is_released(pkg, key) or (pkg, key) in st.yanked:
                fail("yank of an unreleased or already yanked release")
            day_of(y["day"], "day")
            st._add_yank(pkg, key, y["day"])
            if st.rel_text[pkg][key] != y["version"]:
                fail("a yank names the release as it was released")

        # advisories -----------------------------------------------------
        for a in list_of(doc["advisories"], "advisories"):
            check_fields(a, ("advisory_id", "ecosystem", "package", "ranges", "severity",
                             "likelihood", "published_day", "published_seq", "exploited_day",
                             "flag_day", "amendments", "withdrawal"), what="advisory")
            aid = req_id(a["advisory_id"], "advisory_id")
            if aid in st.advisories:
                fail("duplicate advisory")
            pkg = pkg_of(a)
            ranges_out, ranges = parse_ranges(pkg[0], a["ranges"])
            exploited = a["exploited_day"]
            flag_day = a["flag_day"]
            if (exploited is None) != (flag_day is None):
                fail("an exploited advisory has a flag day")
            if exploited is not None:
                day_of(exploited, "exploited_day")
                day_of(flag_day, "flag_day")
                if exploited > flag_day or exploited < a["published_day"]:
                    fail("bad exploited_day")
            adv = Adv(aid, pkg, ranges_out, ranges,
                      req_int(a["severity"], "severity", 0, 100),
                      req_int(a["likelihood"], "likelihood", 0, 1000),
                      day_of(a["published_day"], "published_day"),
                      seq_of(a["published_seq"], "published_seq"), exploited, flag_day)
            last_day = adv.published_day
            for m in list_of(a["amendments"], "amendments"):
                check_fields(m, ("day", "seq"), ("ranges", "severity"), what="amendment")
                if "ranges" not in m and "severity" not in m:
                    fail("an amendment changes something")
                mday = day_of(m["day"], "day")
                if mday < last_day or adv.withdrawn is not None:
                    fail("amendments are in day order")
                last_day = mday
                m_out = m_in = None
                if m.get("ranges") is not None:
                    m_out, m_in = parse_ranges(pkg[0], m["ranges"])
                sev = m.get("severity")
                if sev is not None:
                    req_int(sev, "severity", 0, 100)
                if m_in is None and sev is None:
                    fail("an amendment changes something")
                adv.amend(mday, seq_of(m["seq"]), m_out, m_in, sev)
            w = a["withdrawal"]
            if w is not None:
                check_fields(w, ("day", "seq"), what="withdrawal")
                wday = day_of(w["day"], "day")
                if wday < last_day:
                    fail("withdrawal is in day order")
                adv.withdraw(wday, seq_of(w["seq"]))
            st.reg_adv(adv)
            st.adv_by_pkg.setdefault(adv.package, []).append(aid)

        # scans: in moment order for every deployment ----------------------
        scans = []
        for s in list_of(doc["scans"], "scans"):
            check_fields(s, ("deployment_id", "day", "seq", "hw", "packages"), what="scan")
            if s["deployment_id"] not in st.deployments:
                fail("scan names unknown deployment")
            sday = day_of(s["day"], "day")
            req_int(s["hw"], "hw", 0, st.highest)
            held = {}
            for p in list_of(s["packages"], "packages"):
                check_fields(p, ("ecosystem", "package", "version"), what="package entry")
                pkg = pkg_of(p)
                if type(p["version"]) is not str:
                    fail("version must be a string")
                t = st.vint(pkg[0], pkg[1], p["version"])
                if t[0] in held:
                    fail("package listed twice")
                held[t[0]] = t[1]
            for pkg, (v, _t) in held.items():
                if not st.is_released(pkg, v):
                    fail("scan reports an unreleased version")
            scans.append((sday, seq_of(s["seq"]), s["deployment_id"], s["hw"], held))
        scans.sort(key=lambda t: (t[0], t[1]))
        for sday, sq, did, hw, held in scans:
            dep = st.deployments[did]
            snap = Snap(sday, held, sq, hw, did)
            dep.snaps.append(snap)
            dep.snap_days.append(sday)
            dep.gen += 1
        late = sorted((snap for dep in st.deployments.values() for snap in dep.snaps
                       if snap.day < snap.hw), key=lambda s: s.seq)
        for snap in late:
            if st.late_hw and snap.hw < st.late_hw[-1]:
                fail("late scans are in acceptance order")
            st.late.append(snap)
            st.late_hw.append(snap.hw)
        for d in raw_deps:
            dep = st.deployments[d["deployment_id"]]
            last = d["last_scan_day"]
            if last is not None:
                day_of(last, "last_scan_day")
            if dep.snaps:
                top = dep.snaps[-1]
                dep.packages = top.packages
                dep.last_scan_day = dep.snap_days[-1]
            if dep.last_scan_day != last:
                fail("last_scan_day is the highest day of the deployment's scans")
            held = {}
            for p in list_of(d["packages"], "packages"):
                check_fields(p, ("ecosystem", "package", "version"), what="package entry")
                pkg = pkg_of(p)
                held[pkg] = p["version"]
            if held != {k: v[1] for k, v in dep.packages.items()}:
                fail("a deployment runs what its latest scan reported")

        # freezes --------------------------------------------------------
        for f in list_of(doc["freezes"], "freezes"):
            check_fields(f, ("deployment_id", "from", "until", "day"), what="freeze")
            if f["deployment_id"] not in st.deployments:
                fail("freeze names unknown deployment")
            fday = day_of(f["day"], "day")
            lo = req_day(f["from"], "from")
            hi = req_day(f["until"], "until")
            if lo < fday or hi < lo:
                fail("bad freeze window")
            dep = st.deployments[f["deployment_id"]]
            dep.freezes.append((lo, hi))
            st.freezes_log.append({"deployment_id": dep.id, "from": lo, "until": hi, "day": fday})

        # acceptances ------------------------------------------------------
        for c in list_of(doc["acceptances"], "acceptances"):
            check_fields(c, ("deployment_id", "advisory_id", "day", "until", "seq"), what="acceptance")
            if c["deployment_id"] not in st.deployments or c["advisory_id"] not in st.advisories:
                fail("acceptance names unknown ids")
            cday = day_of(c["day"], "day")
            until = req_day(c["until"], "until")
            if until < cday:
                fail("bad acceptance window")
            sq = seq_of(c["seq"])
            st.accept.setdefault((c["deployment_id"], c["advisory_id"]), []).append((cday, until))
            st.accept_deps.add(c["deployment_id"])
            st.acc_log.append({"deployment_id": c["deployment_id"], "advisory_id": c["advisory_id"],
                               "day": cday, "until": until, "seq": sq})

        # exposures are derived from the scans and the advisories ----------
        st.rebuild_all()
        if legacy is not None:
            seen_open = {(did, aid): o for did in st.dep_order for aid, o in st.exp[did].items()}
            got = {}
            for x in legacy:
                check_fields(x, ("deployment_id", "advisory_id", "opened_day", "fix_by",
                                 "closed_day"), what="exposure")
                did, aid = x["deployment_id"], x["advisory_id"]
                if did not in st.deployments or aid not in st.advisories:
                    fail("exposure references unknown ids")
                opened = day_of(x["opened_day"], "opened_day")
                if req_int(x["fix_by"], "fix_by") != opened + severity_sla(st.advisories[aid].severity):
                    fail("fix_by inconsistent with severity")
                if x["closed_day"] is None:
                    if (did, aid) in got:
                        fail("duplicate open exposure")
                    got[(did, aid)] = opened
                elif day_of(x["closed_day"], "closed_day") < opened:
                    fail("exposure closed before it opened")
            if got != seen_open:
                fail("open exposures do not match what deployments run")

        for c in list_of(doc["changes"], "changes"):
            check_fields(c, ("deployment_id", "day"), ("criticality", "windows"), what="change")
            if c["deployment_id"] not in st.deployments or ("criticality" not in c and "windows" not in c):
                fail("bad change record")
            day_of(c["day"], "day")
            rec = {"deployment_id": c["deployment_id"], "day": c["day"]}
            if "criticality" in c:
                rec["criticality"] = req_criticality(c["criticality"])
            if "windows" in c:
                rec["windows"] = req_windows(c["windows"])
            st.changes_log.append(rec)
            dep = st.deployments[c["deployment_id"]]
            if dep.h_days[-1] > c["day"]:
                fail("changes of a deployment are in day order")
            dep.h_days.append(c["day"])
            dep.h_crit.append(rec.get("criticality", dep.h_crit[-1]))
            dep.h_win.append(tuple(rec["windows"]) if "windows" in rec else dep.h_win[-1])
        for dep in st.deployments.values():
            if dep.h_crit[-1] != dep.criticality or dep.h_win[-1] != tuple(dep.windows):
                fail("a deployment has what its latest change gave it")
        for p in list_of(doc["plans"], "plans"):
            check_fields(p, ("day", "slots", "upgrades"), what="plan")
            pday = day_of(p["day"], "day")
            if pday in st.plans:
                fail("duplicate plan day")
            slots = req_int(p["slots"], "slots", 0, 1000)
            ups = []
            pairs = set()
            taken = set()
            for u in list_of(p["upgrades"], "upgrades"):
                check_fields(u, ("deployment_id", "ecosystem", "package", "version"), what="upgrade")
                if u["deployment_id"] not in st.deployments:
                    fail("upgrade names unknown deployment")
                pkg = pkg_of(u)
                v = parse_version(pkg[0], u["version"])
                if not st.is_released(pkg, v) or (u["deployment_id"], pkg) in pairs:
                    fail("bad upgrade")
                pairs.add((u["deployment_id"], pkg))
                taken.add((pkg, v) if pkg[0] != "plain" else (pkg, v, u["deployment_id"]))
                ups.append({"deployment_id": u["deployment_id"], "ecosystem": pkg[0],
                            "package": pkg[1], "version": u["version"]})
            if len(taken) > slots:
                fail("plan takes more slots than it has")
            st.plans[pday] = {"day": pday, "slots": slots, "upgrades": ups}

        # idempotency ----------------------------------------------------
        for r in list_of(doc["idempotency"], "idempotency"):
            check_fields(r, ("scope", "key", "fingerprint", "status", "body"), what="idempotency record")
            scope = req_str(r["scope"], "scope")
            if scope not in ("ops", "feed", "scanner") and not (
                    scope.startswith("team:") and scope[5:] in st.teams):
                fail("bad idempotency scope")
            key = req_str(r["key"], "key")
            if not idem_key_valid(key):
                fail("bad idempotency key")
            if (scope, key) in st.idem:
                fail("duplicate idempotency record")
            fp = req_str(r["fingerprint"], "fingerprint")
            if len(fp) != 64:
                fail("bad fingerprint")
            if req_int(r["status"], "status", 100, 599) in (204,):
                fail("bad status")
            body = req_str(r["body"], "body")
            if type(json.loads(body)) is not dict:
                fail("bad stored body")
            st.idem[(scope, key)] = (fp, r["status"], body)

        if st.highest < max_day[0]:
            fail("highest_day is lower than a recorded day")
        return st
