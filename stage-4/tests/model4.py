"""An independent, deliberately naive model of the stage-4 read model (spec "Exposures over
time", "Late scans", "Reading what was known", "Accepted risk").

It knows nothing of the service's data structures: it keeps the list of accepted requests, each
with its `day` and its acceptance order `seq`, and answers a read by replaying the requests of
the view in moment order, recomputing for every moment and every (deployment, advisory) pair
whether rule 2 holds.  Plain ecosystem, no `requires` (so `via` is the package itself).

    view(as_of, known) = the requests accepted before the first request whose day is above
    `known` (all of them without `known`), those of them with a day at most `as_of` replayed in
    (day, seq) order; an `exploited` flag is a fact from `since` on whatever its request day.
"""
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "app"))
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from app import versions   # noqa: E402


def vkey(text):
    return versions.parse("plain", text)


def sla(sev):
    return 7 if sev >= 90 else 30 if sev >= 70 else 90 if sev >= 40 else 180


INF = float("inf")


class Model(object):
    def __init__(self, deployments):
        self.deps = {d["deployment_id"]: d for d in deployments}
        self.reqs = []
        self.seq = 0
        self.highest = 0

    # --- accepting -----------------------------------------------------------------
    def add(self, kind, day, **kw):
        self.seq += 1
        r = dict(kw, kind=kind, day=day, seq=self.seq)
        self.reqs.append(r)
        if day > self.highest:
            self.highest = day
        return r

    # --- the view ----------------------------------------------------------------------
    def _view_reqs(self, known):
        if known is None:
            return list(self.reqs)
        cutoff = INF
        for r in self.reqs:
            if r["day"] > known:
                cutoff = r["seq"]
                break
        return [r for r in self.reqs if r["seq"] < cutoff]

    def open_exposures(self, as_of, known=None):
        """{(dep, adv): opened_day} open at the end of `as_of` in the view."""
        reqs = self._view_reqs(known)
        ev = sorted((r for r in reqs if r["kind"] in ("scan", "advisory", "amend", "withdraw")
                     and r["day"] <= as_of), key=lambda r: (r["day"], r["seq"]))
        run = {}                    # pair -> opened day of the run that is open
        dep_pk = {d: {} for d in self.deps}
        adv_state = {}              # advisory id -> (package, ranges or None)

        def holds(dep, aid):
            if aid not in adv_state:
                return False
            pkg, ranges = adv_state[aid]
            if ranges is None or pkg not in dep_pk[dep]:
                return False
            v = vkey(dep_pk[dep][pkg])
            return any((lo is None or v >= vkey(lo)) and (hi is None or v < vkey(hi))
                       for lo, hi in ranges)

        for r in ev:
            if r["kind"] == "scan":
                dep_pk[r["dep"]] = dict(r["packages"])
            elif r["kind"] == "advisory":
                adv_state[r["id"]] = (r["package"], [(x["introduced"], x["fixed"]) for x in r["ranges"]])
            elif r["kind"] == "amend":
                if r.get("ranges") is not None:
                    pkg, _ = adv_state[r["id"]]
                    adv_state[r["id"]] = (pkg, [(x["introduced"], x["fixed"]) for x in r["ranges"]])
            elif r["kind"] == "withdraw":
                pkg, _ = adv_state[r["id"]]
                adv_state[r["id"]] = (pkg, None)
            for dep in self.deps:
                for aid in adv_state:
                    h = holds(dep, aid)
                    key = (dep, aid)
                    if h and key not in run:
                        run[key] = r["day"]
                    elif not h and key in run:
                        del run[key]
        self._last = (dep_pk, reqs)
        return run

    def rows(self, as_of, known=None, team=None):
        run = self.open_exposures(as_of, known)
        dep_pk, reqs = self._last
        out = []
        for (dep, aid) in sorted(run):
            if team is not None and self.deps[dep]["team_id"] != team:
                continue
            opened = run[(dep, aid)]
            adv = [r for r in reqs if r["kind"] == "advisory" and r["id"] == aid][0]
            sev = adv["severity"]
            for r in reqs:
                if r["kind"] == "amend" and r["id"] == aid and r["day"] <= as_of \
                        and r.get("severity") is not None:
                    sev = r["severity"]
            exploited_day = None
            for r in reqs:
                if r["kind"] == "flag" and r["id"] == aid:
                    exploited_day = r["since"] if r.get("since") is not None else r["day"]
            crit = self.deps[dep]["criticality"]
            for r in reqs:
                if r["kind"] == "change" and r["dep"] == dep and r["day"] <= as_of \
                        and r.get("criticality") is not None:
                    crit = r["criticality"]
            acc = [r["until"] for r in reqs if r["kind"] == "accept" and r["dep"] == dep
                   and r["adv"] == aid and r["day"] <= as_of <= r["until"]]
            au = max(acc) if acc else None
            fix_by = opened + sla(sev)
            exploited = exploited_day is not None and exploited_day <= as_of
            overdue = as_of > fix_by and au is None
            w = 0 if au is not None else crit * sev * (10 if exploited else 1) * (5 if as_of > fix_by else 1)
            pkg = adv["package"]
            out.append({
                "deployment_id": dep, "advisory_id": aid, "ecosystem": "plain", "package": pkg,
                "version": dep_pk[dep][pkg], "via": [pkg], "opened_day": opened, "fix_by": fix_by,
                "exploited": exploited, "overdue": overdue, "accepted_until": au, "_w": w})
        return out

    def summary(self, as_of, known=None):
        rows = self.rows(as_of, known)
        return {"day": as_of, "open_exposures": len(rows),
                "overdue": sum(1 for r in rows if r["overdue"]),
                "exploited_open": sum(1 for r in rows if r["exploited"]),
                "risk": sum(r["_w"] for r in rows)}

    def public_rows(self, as_of, known=None, team=None):
        return [{k: v for k, v in r.items() if k != "_w"} for r in self.rows(as_of, known, team)]
