"""R16 / S14: independent implementation of the starting policy compared against randomized fleets.
The policy is 'a starting point, not a requirement', so a mismatch is a quality finding (not a spec violation)
as long as test_domain's rule 3/4 checks pass. Run against the Builder's baseline planner (M1)."""
import random
import unittest

from lib import *

ANY = [{"introduced": None, "fixed": None}]


def policy(day, slots, deps, exposures, advs, releases):
    cands = []
    for e in exposures:
        dep = deps[e["deployment_id"]]
        if day % 7 not in dep["windows"]:
            continue
        a = advs[e["advisory_id"]]
        closers = [v for v in releases[e["package"]] if vkey(v) > vkey(e["version"]) and not in_ranges(v, a["ranges"])]
        if not closers:
            continue
        w = dep["criticality"] * a["severity"] * (10 if a["exploited_day"] is not None and a["exploited_day"] <= day else 1) \
            * (5 if day > e["fix_by"] else 1)
        cands.append((-w, e["deployment_id"], e["advisory_id"], e["package"], min(closers, key=vkey)))
    cands.sort()
    plan_ = {}
    for _, d, a, p, v in cands:
        if len(plan_) >= slots:
            break
        if (d, p) not in plan_:
            plan_[(d, p)] = v
    return sorted((d, p, v) for (d, p), v in plan_.items())


class TestPolicy(unittest.TestCase):
    def test_S14_baseline_matches_independent_policy(self):
        rnd = random.Random(99)
        mism = 0
        for trial in range(12):
            reset()
            pkgs = [f"p{i}" for i in range(5)]
            releases = {p: sorted({f"{rnd.randint(0,2)}.{rnd.randint(0,9)}.{rnd.randint(0,3)}" for _ in range(7)}, key=vkey)
                        for p in pkgs}
            for p in pkgs:
                for v in releases[p]:
                    release(p, v, 0)
            for d in ("d1", "d2", "d3"):
                scan(d, 1, [(p, rnd.choice(releases[p])) for p in pkgs if rnd.random() < 0.85])
            day = 2
            for i in range(12):
                p = rnd.choice(pkgs)
                a, b = sorted([rnd.choice(releases[p]), rnd.choice(releases[p])], key=vkey)
                rg = [{"introduced": a if rnd.random() < 0.6 else None, "fixed": b if a != b else None}]
                if rg[0]["introduced"] and rg[0]["fixed"] is None and rnd.random() < 0.5:
                    rg = ANY
                if advisory(f"R{i:02d}", p, rg, rnd.choice([5, 39, 40, 69, 70, 89, 90, 100, rnd.randint(0, 100)]), day).status != 201:
                    raise AssertionError("advisory refused")
                if rnd.random() < 0.3:
                    exploited(f"R{i:02d}", day)
                if rnd.random() < 0.3:
                    day += rnd.randint(0, 20)
                    release("tick", f"0.0.{i}", day)
            for d in ("d1", "d2", "d3"):
                if rnd.random() < 0.5:
                    change(d, day, criticality=rnd.randint(1, 5))
            pday = day + rnd.randint(0, 40)
            deps = {d: deployment(d).body["deployment"] for d in ("d1", "d2", "d3")}
            ex = exposures(OPS, "?limit=500").body["exposures"]
            advs = {e["advisory_id"]: call("GET", f"/advisories/{e['advisory_id']}", token=OPS).body["advisory"] for e in ex}
            slots = rnd.randint(1, 5)
            want = policy(pday, slots, deps, ex, advs, releases)
            r = plan(pday, slots)
            got = sorted((u["deployment_id"], u["package"], u["version"]) for u in r.body["plan"]["upgrades"])
            if got != want:
                mism += 1
                print("MISMATCH trial", trial, "day", pday, "slots", slots, "\n got ", got, "\n want", want)
        self.assertEqual(mism, 0)


if __name__ == "__main__":
    unittest.main()
