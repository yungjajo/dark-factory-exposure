"""Independent model of the Exposure Stage 4 read model (reviewer; written from stage-1..4 specs only, before any candidate code).

A Model4 keeps the log of accepted state-changing requests (seq = acceptance order).  view(as_of, known) replays it:
  * known=K keeps only requests accepted before the first accepted request whose day > K        (stage-4.md "Reading what was known");
  * the requests of the view whose day <= as_of are replayed in (day, seq) order               (stage-4.md "Exposures over time");
  * a deployment runs what its last scan so far reported; an advisory has the ranges/severity of its last amendment so far,
    covers nothing before publication or after withdrawal; an exposure runs from the moment rule 2 starts to hold until the
    moment it stops; opened_day = day of its first moment;
  * fix_by = opened_day + days(severity at the end of the day read); exploited = exploited_day <= day read;
    exploited_day, acceptances are attributes of the view (an acceptance covers day d when from <= d <= until).
Planning reuses model3's exhaustive rule 3/4 oracle on a model3.World built from the live view.
"""
import copy

from lib import cmp, in_ranges
import model3
from model3 import fix_off

INF = float("inf")
STALE_LATE = 14


class Model4:
    def __init__(self, deps):
        self.deps0 = {d["deployment_id"]: d for d in deps}
        self.log = []
        self.highest = 0
        self.plans = set()

    # ---------------------------------------------------------------- acceptance of requests
    def add(self, kind, day, **data):
        e = {"seq": len(self.log) + 1, "day": day, "kind": kind}
        e.update(data)
        self.log.append(e)
        self.highest = max(self.highest, day)
        return e

    def stale(self, kind, day):
        floor = self.highest - (STALE_LATE if kind == "scan" else 0)
        return day < floor

    # convenience ---------------------------------------------------------
    def release(self, eco, pkg, ver, day, requires=None):
        return self.add("release", day, eco=eco, pkg=pkg, ver=ver, requires=requires or [])

    def yank(self, eco, pkg, ver, day):
        return self.add("yank", day, eco=eco, pkg=pkg, ver=ver)

    def advisory(self, aid, eco, pkg, ranges, sev, day, lik=100):
        return self.add("advisory", day, aid=aid, eco=eco, pkg=pkg, ranges=copy.deepcopy(ranges), sev=sev, lik=lik)

    def amend(self, aid, day, ranges=None, sev=None):
        return self.add("amend", day, aid=aid, ranges=copy.deepcopy(ranges), sev=sev)

    def withdraw(self, aid, day):
        return self.add("withdraw", day, aid=aid)

    def flag(self, aid, day, since=None):
        return self.add("flag", day, aid=aid, exploited_day=day if since is None else since)

    def scan(self, dep, day, pkgs):
        return self.add("scan", day, dep=dep, pkgs=[tuple(t) for t in pkgs])

    def change(self, dep, day, crit=None, windows=None):
        return self.add("change", day, dep=dep, crit=crit, windows=windows)

    def freeze(self, dep, frm, until, day):
        return self.add("freeze", day, dep=dep, frm=frm, until=until)

    def accept(self, dep, aid, until, day):
        return self.add("accept", day, dep=dep, aid=aid, frm=day, until=until)

    def plan_made(self, day):
        self.plans.add(day)
        return self.add("plan", day)

    # ---------------------------------------------------------------- views
    def cutoff(self, known):
        if known is None:
            return INF
        for e in self.log:
            if e["day"] > known:
                return e["seq"]
        return INF

    def view(self, as_of=None, known=None):
        D = self.highest if as_of is None else as_of
        cut = self.cutoff(known)
        S = [e for e in self.log if e["seq"] < cut]
        return View(self, S, D)

    def live(self):
        return self.view()

    # live existence of an open exposure on the pair (D8)
    def open_now(self, dep, aid):
        return any(e["deployment_id"] == dep and e["advisory_id"] == aid for e in self.live().exposures())

    def advisory_record(self, aid):
        return self.live().advisory_record(aid, self.highest)


class View:
    def __init__(self, m, S, D):
        self.m, self.D = m, D
        self.releases = {}      # (eco,pkg) -> [(text, requires)]  (all S releases: a release's requires belong to the record)
        self.yanked = set()
        self.freezes = {}
        self.advs = {}          # aid -> dict
        self.run = {}
        self.last_scan = {}
        self.crit = {d: x["criticality"] for d, x in m.deps0.items()}
        self.win = {d: list(x["windows"]) for d, x in m.deps0.items()}
        self.open = {}          # (dep,aid) -> opened_day
        self.accept = []        # (dep, aid, from, until)  from S (attribute semantics)
        self.exploited_day = {}
        for e in S:
            if e["kind"] == "release":
                self.releases.setdefault((e["eco"], e["pkg"]), []).append((e["ver"], e["requires"]))
            elif e["kind"] == "yank":
                self.yanked.add((e["eco"], e["pkg"], self.find_release(e["eco"], e["pkg"], e["ver"])[0]))
            elif e["kind"] == "flag":
                self.exploited_day[e["aid"]] = e["exploited_day"]
            elif e["kind"] == "accept":
                self.accept.append((e["dep"], e["aid"], e["frm"], e["until"]))
            elif e["kind"] == "freeze":
                self.freezes.setdefault(e["dep"], []).append((e["frm"], e["until"]))
        ev = sorted([e for e in S if e["day"] <= D], key=lambda e: (e["day"], e["seq"]))
        for e in ev:
            k = e["kind"]
            if k == "advisory":
                self.advs[e["aid"]] = {"aid": e["aid"], "eco": e["eco"], "pkg": e["pkg"], "ranges": e["ranges"],
                                       "sev": e["sev"], "lik": e["lik"], "published": e["day"], "amended": None,
                                       "withdrawn": None}
            elif k == "amend":
                a = self.advs[e["aid"]]
                if e["ranges"] is not None:
                    a["ranges"] = e["ranges"]
                if e["sev"] is not None:
                    a["sev"] = e["sev"]
                a["amended"] = e["day"]
            elif k == "withdraw":
                self.advs[e["aid"]]["withdrawn"] = e["day"]
            elif k == "scan":
                self.run[e["dep"]] = {(x[0], x[1]): x[2] for x in e["pkgs"]}
                self.last_scan[e["dep"]] = e["day"]
            elif k == "change":
                if e["crit"] is not None:
                    self.crit[e["dep"]] = e["crit"]
                if e["windows"] is not None:
                    self.win[e["dep"]] = list(e["windows"])
            self._sync(e["day"])

    # ---------------------------------------------------------------- derived
    def find_release(self, eco, pkg, v):
        for t, rq in self.releases.get((eco, pkg), []):
            if cmp(eco, t, v) == 0:
                return t, rq
        return None

    def requires_of(self, eco, pkg, v):
        r = self.find_release(eco, pkg, v)
        return r[1] if r else []

    def holds(self):
        out = set()
        for dep, run in self.run.items():
            for (eco, pkg), v in run.items():
                for aid, a in self.advs.items():
                    if a["withdrawn"] is None and (a["eco"], a["pkg"]) == (eco, pkg) and in_ranges(eco, v, a["ranges"]):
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

    def accepted_until(self, dep, aid):
        c = [u for (d, a, f, u) in self.accept if d == dep and a == aid and f <= self.D <= u]
        return max(c) if c else None

    def exploited(self, aid):
        ed = self.exploited_day.get(aid)
        return ed is not None and ed <= self.D

    def fix_by(self, dep, aid):
        return self.open[(dep, aid)] + fix_off(self.advs[aid]["sev"])

    def weight(self, dep, aid):
        if self.accepted_until(dep, aid) is not None:
            return 0
        a = self.advs[aid]
        return (self.crit[dep] * a["sev"] * (10 if self.exploited(aid) else 1)
                * (5 if self.D > self.fix_by(dep, aid) else 1))

    def exposures(self):
        out = []
        for (dep, aid), od in sorted(self.open.items()):
            a = self.advs[aid]
            fb = self.fix_by(dep, aid)
            acc = self.accepted_until(dep, aid)
            out.append({"deployment_id": dep, "advisory_id": aid, "ecosystem": a["eco"], "package": a["pkg"],
                        "version": self.run[dep][(a["eco"], a["pkg"])], "opened_day": od, "fix_by": fb,
                        "exploited": self.exploited(aid), "overdue": self.D > fb and acc is None,
                        "via": self.via(dep, a["eco"], a["pkg"]), "accepted_until": acc})
        return out

    def summary(self):
        ex = self.exposures()
        return {"day": self.D, "open_exposures": len(ex), "overdue": sum(e["overdue"] for e in ex),
                "exploited_open": sum(e["exploited"] for e in ex),
                "risk": sum(self.weight(e["deployment_id"], e["advisory_id"]) for e in ex)}

    def deployment(self, dep):
        d = self.m.deps0[dep]
        run = self.run.get(dep, {})
        pk = [{"ecosystem": e, "package": p, "version": v} for (e, p), v in sorted(run.items())]
        return {"deployment_id": dep, "team_id": d["team_id"], "criticality": self.crit[dep],
                "windows": sorted(self.win[dep]), "packages": pk, "last_scan_day": self.last_scan.get(dep)}

    def advisory_record(self, aid, day=None):
        a = self.advs[aid]
        return {"advisory_id": aid, "ecosystem": a["eco"], "package": a["pkg"], "ranges": a["ranges"],
                "severity": a["sev"], "likelihood": a["lik"], "published_day": a["published"],
                "exploited_day": self.exploited_day.get(aid), "amended_day": a["amended"],
                "withdrawn_day": a["withdrawn"]}

    # ---------------------------------------------------------------- planning world (live view at the plan's day)
    def plan_world(self, day):
        """model3.World for the planner oracle: exposures accepted on `day` are left off (rule 4 does not count them)."""
        w = model3.World(list(self.m.deps0.values()))
        w.crit = dict(self.crit)
        w.win = {d: list(x) for d, x in self.win.items()}
        w.rel = {k: list(v) for k, v in self.releases.items()}
        w.yanked = set(self.yanked)
        w.freezes = {d: list(v) for d, v in self.freezes.items()}
        w.run = {d: dict(v) for d, v in self.run.items()}
        w.advs = {aid: {"ecosystem": a["eco"], "package": a["pkg"], "ranges": a["ranges"], "severity": a["sev"],
                        "exploited_day": self.exploited_day.get(aid)} for aid, a in self.advs.items()}
        for (dep, aid), od in self.open.items():
            if self.accepted_until(dep, aid) is None:
                w.open[(dep, aid)] = od
        w.highest = day
        return w
