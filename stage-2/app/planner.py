"""Patch-plan selection (stage-1 sections 1, 10, 14 as amended by stage 2).

The policy is the stage-2 "starting policy": every package is in its ecosystem, versions
compare in that ecosystem's order, upgrades of one non-``plain`` package to the same version
share one slot, a ``plain`` upgrade takes a slot of its own, no frozen deployment and no
yanked release is used, and a version that would take the plan over ``slots`` is skipped.
"""
import bisect

from .state import weight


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


def make_plan(st, day, slots):
    cands = []
    for dep, adv, ex, safe, i in _closing_candidates(st, day):
        cands.append((-weight(dep.criticality, adv, ex, day), dep.id, adv.id, adv.package, safe, i))
    cands.sort(key=lambda c: c[:3])

    used_pairs = set()      # (deployment id, package) that already have an upgrade
    shared = set()          # (package, version key) of the non-plain slots taken
    plain_taken = 0
    ups = []
    for _w, dep_id, _aid, pkg, safe, i in cands:
        if (dep_id, pkg) in used_pairs:
            continue
        taken = plain_taken + len(shared)
        chosen = None
        if pkg[0] == "plain":
            if taken < slots:
                chosen = safe[i]
        else:
            for j in range(i, len(safe)):
                if (pkg, safe[j]) in shared or taken < slots:
                    chosen = safe[j]
                    break
        if chosen is None:
            continue                                  # passed over; the walk goes on
        used_pairs.add((dep_id, pkg))
        if pkg[0] == "plain":
            plain_taken += 1
        else:
            shared.add((pkg, chosen))
        ups.append({"deployment_id": dep_id, "ecosystem": pkg[0], "package": pkg[1],
                    "version": st.rel_text[pkg][chosen]})
    ups.sort(key=lambda u: (u["deployment_id"], u["ecosystem"], u["package"]))
    return ups
