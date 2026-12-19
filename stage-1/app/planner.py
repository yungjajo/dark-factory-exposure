"""Patch-plan selection (spec sections 1, 10, 14).

``baseline`` is exactly the section 14 starting policy and the permanent fallback.
``improved`` (selected with PLANNER=improved) keeps every hard rule of the baseline
(rules 3 and 4) and only changes *which* closing upgrade is chosen and in which order
pairs are taken.
"""
import bisect
import os

from .state import weight
from .validate import fmt_version


def safe_versions(st, adv):
    """Released versions of the advisory's package that lie outside every range, sorted."""
    gen = st.rel_gen.get(adv.package, 0)
    c = st.safe_cache.get(adv.id)
    if c is not None and c[0] == gen:
        return c[1]
    vs = [v for v in st.rel_sorted.get(adv.package, ()) if not adv.contains(v)]
    st.safe_cache[adv.id] = (gen, vs)
    return vs


def _closing_candidates(st, day):
    """Yield (dep, adv, ex, cur_version, closing_safe_list, first_index) for every open exposure
    on a deployment whose windows include `day` and that some newer released version closes."""
    dow = day % 7
    for dep_id in st.dep_order:
        dep = st.deployments[dep_id]
        if dow not in dep.wset:
            continue
        exps = st.exp[dep_id]
        if not exps:
            continue
        for aid in st.exp_ids[dep_id]:
            adv = st.advisories[aid]
            cur = dep.packages[adv.package]
            safe = safe_versions(st, adv)
            i = bisect.bisect_right(safe, cur)
            if i < len(safe):
                yield dep, adv, exps[aid], cur, safe, i


def plan_baseline(st, day, slots):
    best = {}
    for dep, adv, ex, cur, safe, i in _closing_candidates(st, day):
        key = (-weight(dep.criticality, adv, ex, day), dep.id, adv.id)
        pair = (dep.id, adv.package)
        old = best.get(pair)
        if old is None or key < old[0]:
            best[pair] = (key, safe[i])
    chosen = sorted(best.items(), key=lambda kv: kv[1][0])[:slots]
    ups = [{"deployment_id": pair[0], "package": pair[1], "version": fmt_version(v)}
           for pair, (key, v) in chosen]
    ups.sort(key=lambda u: (u["deployment_id"], u["package"]))
    return ups


def make_plan(st, day, slots):
    mode = os.environ.get("PLANNER", "baseline").strip().lower()
    if mode == "improved":
        try:
            from .planner2 import plan_improved
            return plan_improved(st, day, slots)
        except ImportError:
            pass
    return plan_baseline(st, day, slots)
