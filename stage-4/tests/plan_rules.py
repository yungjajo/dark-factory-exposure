"""The rules a plan must follow, written from the spec text and not from the planner.

Sources (spec/): stage-1.md §1 rules 3 and 4 and §10; stage-2.md "Plans", "Yanked releases",
"Freezes" and "Versions" (the same version); stage-3.md "Plans" (rule 3's third sentence and
rule 4 as replaced); stage-4.md "Accepted risk" (rule 4 does not count an exposure accepted on
the plan's day). Together, for a plan on day `day` with `slots` slots:

  R3.window    an upgrade is of a deployment whose windows include the plan's day
  R3.frozen    ... that is not frozen on the plan's day
  R3.runs      ... of a package the deployment runs
  R3.released  ... to a released version (the same version, however written)
  R3.yanked    ... that is not yanked
  R3.newer     ... newer than the version the deployment runs
  R3.one       at most one upgrade per deployment and package
  R3.slots     the upgrades take at most `slots` slots: each `plain` upgrade one of its own, the
               upgrades of one `wren`/`heron`/`crane` package to the same version one together
  R3.requires  after a deployment's upgrades are carried out together, every requirement of an
               upgraded package holds, and so does every requirement on an upgraded package
  R4.fill      the upgrades take fewer than `slots` slots only when no set of upgrades of one
               deployment, which rule 3 allows to be added to the plan together, would close an
               open exposure (one not accepted on the plan's day); an upgrade closes an exposure
               when the advisory's ranges do not contain its version

The caller describes the state on the plan's day in an `Instance` (its own model of what it
told the service) and passes the plan's upgrades to `violations`. Which upgrades a plan picks
is the service's decision (stage-1.md §1): nothing here compares a plan with a policy.

`observed` lets a check be proved: with PLAN_RULES_TAMPER=<rule id> in the environment it
breaks the service's plan against that rule (when the instance allows it) before the test
checks it, so the test must fail. It does nothing otherwise.
"""
import itertools
import os

RULES = ("R3.window", "R3.frozen", "R3.runs", "R3.released", "R3.yanked", "R3.newer", "R3.one",
         "R3.slots", "R3.requires", "R4.fill")
PRODUCT_LIMIT = 200000      # sets tried per exposure in the rule-4 search before giving up


class Instance(object):
    """The state on the plan's day. `cmp(eco, a, b)` orders two versions of an ecosystem."""

    def __init__(self, day, slots, cmp):
        self.day, self.slots, self.cmp = day, slots, cmp
        self.deps = {}          # id -> {"window": bool, "frozen": bool, "runs": {(eco, pkg): text}}
        self.releases = {}      # (eco, pkg) -> {text: [(required pkg, range)]}
        self.yanked = set()     # (eco, pkg, text)
        self.exposures = []     # (deployment, eco, pkg, ranges, label): open, not accepted

    def dep(self, dep_id, window, frozen, runs):
        self.deps[dep_id] = {"window": bool(window), "frozen": bool(frozen), "runs": dict(runs)}

    def release(self, eco, pkg, text, requires=()):
        self.releases.setdefault((eco, pkg), {})[text] = [(q, dict(r)) for q, r in requires]

    def yank(self, eco, pkg, text):
        self.yanked.add((eco, pkg, text))

    def exposure(self, dep_id, eco, pkg, ranges, label=""):
        self.exposures.append((dep_id, eco, pkg, [dict(r) for r in ranges], label))

    # -- versions ------------------------------------------------------------------------
    def same(self, eco, a, b):
        return self.cmp(eco, a, b) == 0

    def inside(self, eco, ranges, v):
        for r in ranges:
            if ((r.get("introduced") is None or self.cmp(eco, v, r["introduced"]) >= 0)
                    and (r.get("fixed") is None or self.cmp(eco, v, r["fixed"]) < 0)):
                return True
        return False

    def released_as(self, eco, pkg, v):
        """The release that is the same version as `v`, or None."""
        for text in self.releases.get((eco, pkg), {}):
            if self.same(eco, text, v):
                return text
        return None

    def is_yanked(self, eco, pkg, v):
        return any(e == eco and p == pkg and self.same(eco, t, v) for e, p, t in self.yanked)

    def requires(self, eco, pkg, v):
        text = self.released_as(eco, pkg, v)
        return [] if text is None else self.releases[(eco, pkg)][text]

    def newer_allowed(self, dep_id, key):
        """Released, not yanked versions newer than the one the deployment runs."""
        eco, pkg = key
        cur = self.deps[dep_id]["runs"][key]
        return [t for t in self.releases.get(key, {})
                if self.cmp(eco, t, cur) > 0 and not self.is_yanked(eco, pkg, t)]

    @property
    def has_requires(self):
        return any(reqs for vs in self.releases.values() for reqs in vs.values())

    # -- counting --------------------------------------------------------------------------
    def slots_used(self, ups):
        plain, shared = 0, []
        for u in ups:
            eco = u.get("ecosystem", "plain")
            if eco == "plain":
                plain += 1
            elif not any(e == eco and p == u["package"] and self.same(eco, v, u["version"])
                         for e, p, v in shared):
                shared.append((eco, u["package"], u["version"]))
        return plain + len(shared)

    def broken_requirements(self, dep_id, ups):
        """Requirements that fail after `ups` ({(eco, pkg): version}) of one deployment are
        carried out together: those of an upgraded package and those on an upgraded package."""
        after = dict(self.deps[dep_id]["runs"])
        after.update(ups)
        out = []
        for (eco, pkg), v in sorted(after.items()):
            for q, rng in self.requires(eco, pkg, v):
                if (eco, pkg) not in ups and (eco, q) not in ups:
                    continue
                got = after.get((eco, q))
                if got is None or not self.inside(eco, [rng], got):
                    out.append("%s %s %s requires %s %s, runs %s" % (eco, pkg, v, q, rng, got))
        return out


def _key(u):
    return (u["deployment_id"], u.get("ecosystem", "plain"), u["package"])


def violations(inst, ups):
    """Every broken rule as (rule id, detail); [] when the plan follows rules 3 and 4."""
    out = []
    seen = set()
    per_dep = {}
    for u in ups:
        d, eco, pkg = _key(u)
        v = u["version"]
        dep = inst.deps.get(d)
        if dep is None:
            out.append(("R3.window", "unknown deployment %s" % d))
            continue
        if not dep["window"]:
            out.append(("R3.window", "%s has no window on day %d" % (d, inst.day)))
        if dep["frozen"]:
            out.append(("R3.frozen", "%s is frozen on day %d" % (d, inst.day)))
        if (d, eco, pkg) in seen:
            out.append(("R3.one", "two upgrades of %s %s on %s" % (eco, pkg, d)))
        seen.add((d, eco, pkg))
        if (eco, pkg) not in dep["runs"]:
            out.append(("R3.runs", "%s does not run %s %s" % (d, eco, pkg)))
            continue
        if inst.released_as(eco, pkg, v) is None:
            out.append(("R3.released", "%s %s %s is not released" % (eco, pkg, v)))
        elif inst.is_yanked(eco, pkg, v):
            out.append(("R3.yanked", "%s %s %s is yanked" % (eco, pkg, v)))
        if inst.cmp(eco, v, dep["runs"][(eco, pkg)]) <= 0:
            out.append(("R3.newer", "%s: %s %s %s is not newer than %s"
                        % (d, eco, pkg, v, dep["runs"][(eco, pkg)])))
        per_dep.setdefault(d, {})[(eco, pkg)] = v
    used = inst.slots_used(ups)
    if used > inst.slots:
        out.append(("R3.slots", "%d slots used of %d" % (used, inst.slots)))
    for d, mine in sorted(per_dep.items()):
        for broken in inst.broken_requirements(d, mine):
            out.append(("R3.requires", "%s: %s" % (d, broken)))
    if used < inst.slots:
        witness = closing_set(inst, ups)
        if witness is not None:
            out.append(("R4.fill", "%d of %d slots used, yet %s" % (used, inst.slots, witness)))
    return out


def closing_set(inst, ups):
    """A set of further upgrades of one deployment that rule 3 allows to be added to the plan
    together and that would close an open exposure, described; or None."""
    planned = {_key(u) for u in ups}
    for d, eco, pkg, ranges, label in inst.exposures:
        dep = inst.deps.get(d)
        if dep is None or not dep["window"] or dep["frozen"] or (d, eco, pkg) in planned:
            continue
        if (eco, pkg) not in dep["runs"]:
            continue
        closing = [v for v in inst.newer_allowed(d, (eco, pkg)) if not inst.inside(eco, ranges, v)]
        if not closing:
            continue
        mine = {(e, p): u["version"] for u in ups for (dd, e, p) in [_key(u)] if dd == d}
        others = [] if not inst.has_requires else \
            [k for k in sorted(dep["runs"]) if k != (eco, pkg) and (d,) + k not in planned]
        domains = [[None] + inst.newer_allowed(d, k) for k in others]
        tried = 0
        for v in closing:
            for combo in itertools.product(*domains):
                tried += 1
                if tried > PRODUCT_LIMIT:
                    raise RuntimeError("rule-4 search too large for %s on %s" % (label, d))
                extra = {(eco, pkg): v}
                extra.update({k: c for k, c in zip(others, combo) if c is not None})
                added = [{"deployment_id": d, "ecosystem": e, "package": p, "version": c}
                         for (e, p), c in sorted(extra.items())]
                if inst.slots_used(list(ups) + added) > inst.slots:
                    continue
                together = dict(mine)
                together.update(extra)
                if inst.broken_requirements(d, together):
                    continue
                return "adding %s on %s would close %s" % (
                    ", ".join("%s %s %s" % (a["ecosystem"], a["package"], a["version"])
                              for a in added), d, label or "%s %s" % (eco, pkg))
    return None


def check(case, inst, ups, msg=""):
    """Fail `case` with every broken rule."""
    found = violations(inst, ups)
    if found:
        case.fail("plan breaks %s %s\n%s\nupgrades: %s" % (
            sorted({r for r, _ in found}), msg, "\n".join("  %s: %s" % f for f in found), ups))


# -- proving the checks: a plan broken on purpose ---------------------------------------------
def observed(inst, ups):
    """The service's upgrades, or with PLAN_RULES_TAMPER=<rule id> a copy broken against that
    rule when this instance allows it."""
    rule = os.environ.get("PLAN_RULES_TAMPER")
    if not rule:
        return ups
    if rule not in RULES:
        raise ValueError("PLAN_RULES_TAMPER=%s is not one of %s" % (rule, ", ".join(RULES)))
    broken = TAMPER[rule](inst, [dict(u) for u in ups])
    return ups if broken is None else broken


def _up(d, key, v):
    return {"deployment_id": d, "ecosystem": key[0], "package": key[1], "version": v}


def _any_upgrade(inst, ok_dep):
    """Some upgrade of a deployment `ok_dep` accepts to a newer release, or None."""
    for d, dep in sorted(inst.deps.items()):
        if not ok_dep(dep):
            continue
        for key in sorted(dep["runs"]):
            newer = inst.newer_allowed(d, key)
            if newer:
                return _up(d, key, newer[0])
    return None


def _tamper_window(inst, ups):
    u = _any_upgrade(inst, lambda dep: not dep["window"])
    return None if u is None else ups + [u]


def _tamper_frozen(inst, ups):
    u = _any_upgrade(inst, lambda dep: dep["frozen"])
    return None if u is None else ups + [u]


def _tamper_runs(inst, ups):
    for d, dep in sorted(inst.deps.items()):
        for key, versions in sorted(inst.releases.items()):
            if key not in dep["runs"] and versions:
                return ups + [_up(d, key, sorted(versions)[0])]
    return None


def _tamper_released(inst, ups):
    if not ups:
        return None
    ups[0]["version"] = "999999999.0.0"      # valid in every ecosystem, never released here
    return ups


def _tamper_yanked(inst, ups):
    for d, dep in sorted(inst.deps.items()):
        for key, cur in sorted(dep["runs"].items()):
            for eco, pkg, t in sorted(inst.yanked):
                if (eco, pkg) == key and inst.cmp(eco, t, cur) > 0:
                    return [u for u in ups if _key(u) != (d,) + key] + [_up(d, key, t)]
    return None


def _tamper_newer(inst, ups):
    for d, dep in sorted(inst.deps.items()):
        for key, cur in sorted(dep["runs"].items()):
            return [u for u in ups if _key(u) != (d,) + key] + [_up(d, key, cur)]
    return None


def _tamper_one(inst, ups):
    if not ups:
        return None
    return ups + [dict(ups[0])]


def _tamper_slots(inst, ups):
    extra = []
    taken = {_key(u) for u in ups}
    for d, dep in sorted(inst.deps.items()):
        for key in sorted(dep["runs"]):
            for v in inst.newer_allowed(d, key):
                if (d,) + key in taken:
                    break
                trial = ups + extra + [_up(d, key, v)]
                if inst.slots_used(trial) > inst.slots_used(ups + extra):
                    extra.append(_up(d, key, v))
                    taken.add((d,) + key)
                    if inst.slots_used(ups + extra) > inst.slots:
                        return ups + extra
                    break
    return None


def _tamper_requires(inst, ups):
    for d, dep in sorted(inst.deps.items()):
        mine = {(e, p): u["version"] for u in ups for (dd, e, p) in [_key(u)] if dd == d}
        for key in sorted(dep["runs"]):
            if key in mine:
                continue
            for v in inst.newer_allowed(d, key):
                trial = dict(mine)
                trial[key] = v
                if inst.broken_requirements(d, trial):
                    return ups + [_up(d, key, v)]
    return None


def _tamper_fill(inst, ups):
    if inst.slots == 0 or closing_set(inst, []) is None:
        return None
    return []


TAMPER = {"R3.window": _tamper_window, "R3.frozen": _tamper_frozen, "R3.runs": _tamper_runs,
          "R3.released": _tamper_released, "R3.yanked": _tamper_yanked,
          "R3.newer": _tamper_newer, "R3.one": _tamper_one, "R3.slots": _tamper_slots,
          "R3.requires": _tamper_requires, "R4.fill": _tamper_fill}
