"""In-memory domain state plus the (deterministic) application of committed entries.

Every state change is an *entry* (a small dict).  ``State.apply(entry)`` is the only
mutation path; the service journals an entry durably first and then applies it, and
start-up replays journaled entries through the very same function.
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

# This service's own export document (stage 3).
DOC_FORMAT = "exposure-stage3-state"
DOC_VERSION = 3
# A document exported by the stage-2 service: its releases require nothing.
V2_FORMAT = "exposure-stage2-state"
V2_VERSION = 2
V2_KEYS = (
    "format", "version", "highest_day", "ops_token", "feed_token", "scanner_token",
    "teams", "deployments", "held_tokens", "token_changes", "releases", "yanks", "freezes",
    "advisories", "scans", "changes", "exposures", "plans", "idempotency",
)
DOC_KEYS = V2_KEYS + ("as_of_floor",)
# A document exported by the stage-1 service (every package in it is in "plain").
S1_FORMAT = "exposure-stage1-state"
S1_VERSION = 1
S1_KEYS = tuple(k for k in V2_KEYS if k not in ("yanks", "freezes"))


def pkg_out(pkg):
    return {"ecosystem": pkg[0], "package": pkg[1]}


class Snap(object):
    """What a deployment ran after one scan.  `packages` is never mutated; `via` is the lazily
    built map package -> top-level package names that reach it."""
    __slots__ = ("day", "packages", "via")

    def __init__(self, day, packages):
        self.day = day
        self.packages = packages   # (ecosystem, package) -> (version key, version text)
        self.via = None


EMPTY_SNAP = Snap(None, {})


class Dep(object):
    __slots__ = ("id", "team", "criticality", "windows", "wset", "packages", "last_scan_day",
                 "freezes", "snaps", "snap_days", "h_days", "h_crit", "h_win")

    def __init__(self, dep_id, team, criticality, windows):
        self.id = dep_id
        self.team = team
        self.criticality = criticality
        self.windows = list(windows)
        self.wset = frozenset(windows)
        self.packages = {}  # (ecosystem, package) -> (version key, version text as scanned)
        self.last_scan_day = None
        self.freezes = []   # [(from, until)]
        self.snaps = []     # every scan, oldest first
        self.snap_days = []
        self.h_days = [-1]  # criticality / windows history: values from that day on
        self.h_crit = [criticality]
        self.h_win = [tuple(windows)]

    def snap_at(self, day):
        """What the latest scan up to the end of `day` reported (EMPTY_SNAP when none)."""
        i = bisect.bisect_right(self.snap_days, day)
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


class Adv(object):
    __slots__ = ("id", "package", "ranges_out", "ranges", "severity", "likelihood",
                 "published_day", "exploited_day")

    def __init__(self, adv_id, package, ranges_out, ranges, severity, likelihood, published_day,
                 exploited_day=None):
        self.id = adv_id
        self.package = package
        self.ranges_out = ranges_out
        self.ranges = ranges
        self.severity = severity
        self.likelihood = likelihood
        self.published_day = published_day
        self.exploited_day = exploited_day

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
        }


class Expo(object):
    """An open exposure.  `rec` is its history record [opened, fix_by, closed_day or None]."""
    __slots__ = ("opened", "fix_by", "rec")

    def __init__(self, opened, fix_by, rec):
        self.opened = opened
        self.fix_by = fix_by
        self.rec = rec


def weight(crit, adv, fix_by, day):
    w = crit * adv.severity
    if adv.exploited_day is not None and adv.exploited_day <= day:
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
        self.rel_epoch = 0         # bumps on every release and yank (planner context cache)
        self.dctx_cache = {}       # deployment id -> (rel_epoch, snap, planner context)
        self.rel_req = {}          # ((eco, package), version key) -> ((pkg, lo, hi), ...)
        self.req_pkgs = set()      # packages with at least one release that requires something
        self.yanked = set()        # ((eco, package), version key)
        self.safe_cache = {}       # advisory_id -> (gen, [versions outside every range])
        self.advisories = {}
        self.adv_by_pkg = {}
        self.running = {}          # (eco, package) -> set(deployment ids)
        self.exp = {}              # deployment id -> {advisory id -> Expo}
        self.exp_ids = {}          # deployment id -> sorted advisory ids
        self.closed = []           # [dep, adv, opened, fix_by, closed_day]
        self.hist = {}             # deployment id -> {advisory id -> [[opened, fix_by, closed], ...]}
        self.hist_ids = {}         # deployment id -> sorted advisory ids that ever had an exposure
        self.floor = 0             # lowest accepted as_of (set by importing an older export)
        self._open_cache = collections.OrderedDict()   # day -> open exposures (past days only)
        self._sum_cache = {}                           # day -> summary (past days only)
        self.plans = {}            # day -> plan dict
        self.scans_log = []        # (deployment id, day, ((eco, package, version text), ...))
        self._vint = {}            # (eco, package, text) -> (package, (version key, text), triple)
        self.changes_log = []
        self.idem = {}             # (scope, key) -> (fingerprint, status, body_text)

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

    # -------------------------------------------------------------- exposures
    def _open(self, dep_id, adv, day):
        fix_by = day + severity_sla(adv.severity)
        rec = [day, fix_by, None]
        ex = Expo(day, fix_by, rec)
        self.exp[dep_id][adv.id] = ex
        bisect.insort(self.exp_ids[dep_id], adv.id)
        recs = self.hist[dep_id].get(adv.id)
        if recs is None:
            self.hist[dep_id][adv.id] = [rec]
            bisect.insort(self.hist_ids[dep_id], adv.id)
        else:
            recs.append(rec)
        return ex

    def _close(self, dep_id, adv_id, day):
        ex = self.exp[dep_id].pop(adv_id)
        ids = self.exp_ids[dep_id]
        del ids[bisect.bisect_left(ids, adv_id)]
        ex.rec[2] = day
        self.closed.append([dep_id, adv_id, ex.opened, ex.fix_by, day])

    def _recompute_dep(self, dep, day):
        holds = set()
        for pkg, (v, _text) in dep.packages.items():
            for aid in self.adv_by_pkg.get(pkg, ()):
                if self.advisories[aid].contains(v):
                    holds.add(aid)
        cur = self.exp[dep.id]
        for aid in [a for a in cur if a not in holds]:
            self._close(dep.id, aid, day)
        for aid in sorted(holds):
            if aid not in cur:
                self._open(dep.id, self.advisories[aid], day)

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
        getattr(self, "_a_" + e["t"])(e)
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
                  a["likelihood"], e["day"])
        self.advisories[adv.id] = adv
        self.adv_by_pkg.setdefault(adv.package, []).append(adv.id)
        for dep_id in sorted(self.running.get(adv.package, ())):
            v = self.deployments[dep_id].packages[adv.package][0]
            if adv.contains(v):
                self._open(dep_id, adv, e["day"])

    def _a_exploited(self, e):
        self.advisories[e["id"]].exploited_day = e["day"]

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
        new = {}
        triples = []
        for eco, name, text in e["packages"]:
            t = self.vint(eco, name, text)
            new[t[0]] = t[1]
            triples.append(t[2])
        for pkg in dep.packages:
            if pkg not in new:
                self.running[pkg].discard(dep.id)
        for pkg in new:
            self.running.setdefault(pkg, set()).add(dep.id)
        snap = Snap(e["day"], new)
        dep.snaps.append(snap)
        dep.snap_days.append(e["day"])
        dep.packages = new
        dep.last_scan_day = e["day"]
        triples.sort()
        self.scans_log.append((dep.id, e["day"], tuple(triples)))
        self._recompute_dep(dep, e["day"])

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
        """The deployment as it stood at the end of `day` (day < highest)."""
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

    def expo_row(self, dep, adv, opened, fix_by, snap, day):
        pkg = adv.package
        return {
            "deployment_id": dep.id,
            "advisory_id": adv.id,
            "ecosystem": pkg[0],
            "package": pkg[1],
            "version": snap.packages[pkg][1],
            "via": list(self.via_map(snap)[pkg]),
            "opened_day": opened,
            "fix_by": fix_by,
            "exploited": adv.exploited_day is not None and adv.exploited_day <= day,
            "overdue": day > fix_by,
        }

    def expo_view(self, dep, adv, ex):
        return self.expo_row(dep, adv, ex.opened, ex.fix_by, dep.snap(), self.highest)

    def summary(self):
        day = self.highest
        n = overdue = expl = risk = 0
        for dep_id, exps in self.exp.items():
            if not exps:
                continue
            crit = self.deployments[dep_id].criticality
            for aid, ex in exps.items():
                adv = self.advisories[aid]
                n += 1
                if day > ex.fix_by:
                    overdue += 1
                if adv.exploited_day is not None:
                    expl += 1
                risk += weight(crit, adv, ex.fix_by, day)
        return {"day": day, "open_exposures": n, "overdue": overdue,
                "exploited_open": expl, "risk": risk}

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
            for j in range(lo, len(ids)):
                aid = ids[j]
                adv = self.advisories[aid]
                if eco is not None and adv.package[0] != eco:
                    continue
                if len(rows) >= limit:
                    more = True
                    break
                rows.append(self.expo_view(dep, adv, exps[aid]))
            if more:
                break
        return rows, more

    # -- the past (as_of < highest): history is immutable once a later day was accepted ----
    def open_at(self, day):
        """[(deployment id, advisory id, record)] open at the end of `day`, in list order."""
        c = self._open_cache.get(day)
        if c is not None:
            self._open_cache.move_to_end(day)
            return c
        out = []
        for dep_id in self.dep_order:
            h = self.hist[dep_id]
            for aid in self.hist_ids[dep_id]:
                for rec in h[aid]:
                    if rec[0] <= day and (rec[2] is None or rec[2] > day):
                        out.append((dep_id, aid, rec))
                        break
        self._open_cache[day] = out
        while len(self._open_cache) > 6:
            self._open_cache.popitem(last=False)
        return out

    def list_exposures_at(self, day, team, dep_filter, limit, after, eco=None):
        items = self.open_at(day)
        start = 0
        if after is not None:
            start = bisect.bisect_right(items, after, key=lambda t: (t[0], t[1]))
        if dep_filter is not None:
            start = max(start, bisect.bisect_left(items, dep_filter, key=lambda t: t[0]))
        rows = []
        more = False
        for idx in range(start, len(items)):
            dep_id, aid, rec = items[idx]
            if dep_filter is not None and dep_id != dep_filter:
                if dep_id > dep_filter:
                    break
                continue
            dep = self.deployments[dep_id]
            if team is not None and dep.team != team:
                continue
            adv = self.advisories[aid]
            if eco is not None and adv.package[0] != eco:
                continue
            if len(rows) >= limit:
                more = True
                break
            rows.append(self.expo_row(dep, adv, rec[0], rec[1], dep.snap_at(day), day))
        return rows, more

    def summary_at(self, day):
        c = self._sum_cache.get(day)
        if c is not None:
            return c
        n = overdue = expl = risk = 0
        for dep_id, aid, rec in self.open_at(day):
            adv = self.advisories[aid]
            crit = self.deployments[dep_id].values_at(day)[0]
            n += 1
            if day > rec[1]:
                overdue += 1
            if adv.exploited_day is not None and adv.exploited_day <= day:
                expl += 1
            risk += weight(crit, adv, rec[1], day)
        c = {"day": day, "open_exposures": n, "overdue": overdue,
             "exploited_open": expl, "risk": risk}
        self._sum_cache[day] = c
        return c

    # ------------------------------------------------------------ export doc
    def to_doc(self):
        exposures = []
        for dep_id, adv_id, opened, fix_by, closed_day in self.closed:
            exposures.append({"deployment_id": dep_id, "advisory_id": adv_id, "opened_day": opened,
                              "fix_by": fix_by, "closed_day": closed_day})
        for dep_id in self.dep_order:
            for aid in self.exp_ids[dep_id]:
                ex = self.exp[dep_id][aid]
                exposures.append({"deployment_id": dep_id, "advisory_id": aid,
                                  "opened_day": ex.opened, "fix_by": ex.fix_by, "closed_day": None})
        return {
            "format": DOC_FORMAT,
            "version": DOC_VERSION,
            "highest_day": self.highest,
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
            "advisories": [a.view() for a in self.advisories.values()],
            "scans": [{"deployment_id": d, "day": day,
                       "packages": [{"ecosystem": p[0], "package": p[1], "version": p[2]}
                                    for p in pk]} for d, day, pk in self.scans_log],
            "changes": list(self.changes_log),
            "exposures": exposures,
            "plans": list(self.plans.values()),
            "idempotency": [{"scope": k[0], "key": k[1], "fingerprint": v[0], "status": v[1],
                             "body": v[2]} for k, v in self.idem.items()],
            "as_of_floor": self.floor,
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
        new["format"] = DOC_FORMAT
        new["version"] = DOC_VERSION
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

    @classmethod
    def from_doc(cls, doc):
        """Validate a whole export document (this service's, the stage-2 service's or the
        stage-1 service's) and build a new State; never touches live state."""
        try:
            if (type(doc) is dict and doc.get("format") == S1_FORMAT
                    and type(doc.get("version")) is int and doc["version"] == S1_VERSION):
                doc = cls.convert_stage1(doc)
            if (type(doc) is dict and doc.get("format") == V2_FORMAT
                    and type(doc.get("version")) is int and doc["version"] == V2_VERSION):
                doc = cls.convert_stage2(doc)
            return cls._from_doc(doc)
        except Invalid:
            raise
        except (KeyError, TypeError, ValueError, AttributeError, IndexError) as exc:
            raise Invalid("malformed state document: %r" % (exc,))

    @classmethod
    def _from_doc(cls, doc):
        check_fields(doc, DOC_KEYS, what="document")
        if doc["format"] != DOC_FORMAT or type(doc["version"]) is not int or doc["version"] != DOC_VERSION:
            fail("unknown document format")
        st = cls()
        st.highest = req_day(doc["highest_day"], "highest_day")
        st.floor = req_day(doc["as_of_floor"], "as_of_floor")
        if st.floor > st.highest:
            fail("as_of_floor is higher than highest_day")
        max_day = [0]

        def day_of(v, name):
            req_day(v, name)
            if v > max_day[0]:
                max_day[0] = v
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
                             "likelihood", "published_day", "exploited_day"), what="advisory")
            aid = req_id(a["advisory_id"], "advisory_id")
            if aid in st.advisories:
                fail("duplicate advisory")
            pkg = pkg_of(a)
            ranges_out, ranges = parse_ranges(pkg[0], a["ranges"])
            exploited = a["exploited_day"]
            if exploited is not None:
                day_of(exploited, "exploited_day")
            adv = Adv(aid, pkg, ranges_out, ranges,
                      req_int(a["severity"], "severity", 0, 100),
                      req_int(a["likelihood"], "likelihood", 0, 1000),
                      day_of(a["published_day"], "published_day"), exploited)
            st.advisories[aid] = adv
            st.adv_by_pkg.setdefault(adv.package, []).append(aid)

        # what deployments run -------------------------------------------
        for d in raw_deps:
            dep = st.deployments[d["deployment_id"]]
            last = d["last_scan_day"]
            if last is not None:
                day_of(last, "last_scan_day")
            dep.last_scan_day = last
            for p in list_of(d["packages"], "packages"):
                check_fields(p, ("ecosystem", "package", "version"), what="package entry")
                pkg = pkg_of(p)
                v = parse_version(pkg[0], p["version"])
                if pkg in dep.packages:
                    fail("duplicate package in deployment")
                if not st.is_released(pkg, v):
                    fail("deployment runs an unreleased version")
                dep.packages[pkg] = (v, p["version"])
                st.running.setdefault(pkg, set()).add(dep.id)
            if dep.packages and last is None:
                fail("a deployment that runs packages has been scanned")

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

        # exposures: derived state must be consistent ------------------------
        should = set()
        for dep in st.deployments.values():
            for pkg, (v, _t) in dep.packages.items():
                for aid in st.adv_by_pkg.get(pkg, ()):
                    if st.advisories[aid].contains(v):
                        should.add((dep.id, aid))
        seen_open = set()
        opens = []
        recs_by = {}
        for x in list_of(doc["exposures"], "exposures"):
            check_fields(x, ("deployment_id", "advisory_id", "opened_day", "fix_by", "closed_day"),
                         what="exposure")
            did, aid = x["deployment_id"], x["advisory_id"]
            if did not in st.deployments or aid not in st.advisories:
                fail("exposure references unknown ids")
            adv = st.advisories[aid]
            opened = day_of(x["opened_day"], "opened_day")
            if req_int(x["fix_by"], "fix_by") != opened + severity_sla(adv.severity):
                fail("fix_by inconsistent with severity")
            if x["closed_day"] is None:
                if (did, aid) in seen_open:
                    fail("duplicate open exposure")
                seen_open.add((did, aid))
                rec = [opened, x["fix_by"], None]
                opens.append((did, aid, opened, x["fix_by"], rec))
            else:
                if day_of(x["closed_day"], "closed_day") < opened:
                    fail("exposure closed before it opened")
                rec = [opened, x["fix_by"], x["closed_day"]]
                st.closed.append([did, aid, opened, x["fix_by"], x["closed_day"]])
            recs_by.setdefault((did, aid), []).append(rec)
        if seen_open != should:
            fail("open exposures do not match what deployments run")
        for (did, aid), recs in sorted(recs_by.items()):
            recs.sort(key=lambda r: (r[0], float("inf") if r[2] is None else r[2]))
            for prev, cur in zip(recs, recs[1:]):
                if prev[2] is None or prev[2] > cur[0]:
                    fail("exposures of one deployment and advisory overlap")
            st.hist[did][aid] = recs
            st.hist_ids[did].append(aid)       # sorted() above: advisory ids in order
        for did, aid, opened, fix_by, rec in sorted(opens, key=lambda o: o[:4]):
            st.exp[did][aid] = Expo(opened, fix_by, rec)
            st.exp_ids[did].append(aid)

        # histories ------------------------------------------------------
        for s in list_of(doc["scans"], "scans"):
            check_fields(s, ("deployment_id", "day", "packages"), what="scan")
            if s["deployment_id"] not in st.deployments:
                fail("scan names unknown deployment")
            sday = day_of(s["day"], "day")
            pk = []
            held = {}
            for p in list_of(s["packages"], "packages"):
                check_fields(p, ("ecosystem", "package", "version"), what="package entry")
                pkg = pkg_of(p)
                if type(p["version"]) is not str:
                    fail("version must be a string")
                t = st.vint(pkg[0], pkg[1], p["version"])
                held[t[0]] = t[1]
                pk.append(t[2])
            st.scans_log.append((s["deployment_id"], sday, tuple(pk)))
            dep = st.deployments[s["deployment_id"]]
            if dep.snap_days and dep.snap_days[-1] > sday:
                fail("scans of a deployment are in day order")
            dep.snaps.append(Snap(sday, held))
            dep.snap_days.append(sday)
        for dep in st.deployments.values():
            if dep.snaps:
                last = dep.snaps[-1]
                if last.packages != dep.packages or last.day != dep.last_scan_day:
                    fail("a deployment runs what its latest scan reported")
                dep.packages = last.packages
            elif dep.packages or dep.last_scan_day is not None:
                fail("a deployment that runs packages has been scanned")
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
