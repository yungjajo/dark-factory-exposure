"""The plan-rule checker (plan_rules.py) itself: a valid plan passes, and a plan broken against
each rule, by hand and by the tamper used to prove the service tests, is caught as that rule."""
import unittest

import plan_rules
from plan_rules import Instance, violations


def cmp(eco, a, b):
    x, y = tuple(int(p) for p in a.split(".")), tuple(int(p) for p in b.split("."))
    return (x > y) - (x < y)


def rng(lo=None, hi=None):
    return {"introduced": lo, "fixed": hi}


def up(d, eco, pkg, v):
    return {"deployment_id": d, "ecosystem": eco, "package": pkg, "version": v}


def instance(slots=3):
    """d1 and d2 in their window, d3 out of it, d4 frozen. libz 1.0 is exposed everywhere;
    app 2.0 requires libz from 1.1 up to 2.0; libz 1.5 is yanked; wren lib is shared."""
    inst = Instance(day=7, slots=slots, cmp=cmp)
    runs = {("plain", "libz"): "1.0.0", ("plain", "app"): "1.0.0", ("wren", "lib"): "1.0.0"}
    inst.dep("d1", True, False, runs)
    inst.dep("d2", True, False, runs)
    inst.dep("d3", False, False, runs)
    inst.dep("d4", True, True, runs)
    for v in ("1.0.0", "1.1.0", "1.5.0", "2.0.0"):
        inst.release("plain", "libz", v)
    inst.release("plain", "app", "1.0.0", [("libz", rng(None, "1.1.0"))])
    inst.release("plain", "app", "2.0.0", [("libz", rng("1.1.0", "2.0.0"))])
    inst.release("plain", "other", "1.0.0")
    for v in ("1.0.0", "2.0.0"):
        inst.release("wren", "lib", v)
    inst.yank("plain", "libz", "1.5.0")
    for d in ("d1", "d2", "d3", "d4"):
        inst.exposure(d, "plain", "libz", [rng(None, "1.1.0")], "A-libz")
        inst.exposure(d, "wren", "lib", [rng(None, "2.0.0")], "A-lib")
    return inst


# libz alone breaks app 1.0's requirement on it, so it goes with app 2.0 (rule 3, stage 3);
# wren lib 2.0 on d1 and d2 shares one slot. 3 slots: d1 libz+app, then wren lib on d1 and d2.
VALID = [up("d1", "plain", "app", "2.0.0"), up("d1", "plain", "libz", "1.1.0"),
         up("d1", "wren", "lib", "2.0.0"), up("d2", "wren", "lib", "2.0.0")]


def rules(inst, ups):
    return sorted({r for r, _ in violations(inst, ups)})


class TestChecker(unittest.TestCase):
    def test_valid_plans_pass(self):
        self.assertEqual(violations(instance(3), VALID), [])
        self.assertEqual(violations(instance(0), []), [])
        # fewer slots used than given is fine once nothing closable is left
        five = VALID + [up("d2", "plain", "app", "2.0.0"), up("d2", "plain", "libz", "1.1.0")]
        self.assertEqual(violations(instance(9), five), [])
        # a slot need not close anything (rule 3 allows it), as long as it is filled
        self.assertEqual(violations(instance(1), [up("d1", "wren", "lib", "2.0.0")]), [])

    def test_each_rule_by_hand(self):
        cases = {
            "R3.window": VALID[:3] + [up("d3", "wren", "lib", "2.0.0")],
            "R3.frozen": VALID[:3] + [up("d4", "wren", "lib", "2.0.0")],
            "R3.runs": VALID + [up("d2", "plain", "other", "1.0.0")],
            "R3.released": VALID[:3] + [up("d2", "wren", "lib", "3.0.0")],
            "R3.yanked": [up("d1", "plain", "libz", "1.5.0"), up("d1", "plain", "app", "2.0.0")]
            + VALID[2:],
            "R3.newer": VALID[:3] + [up("d2", "wren", "lib", "1.0.0")],
            "R3.one": VALID + [up("d2", "wren", "lib", "2.0.0")],
            "R3.slots": VALID + [up("d2", "plain", "libz", "1.1.0")],
            "R3.requires": [up("d1", "plain", "libz", "1.1.0"), up("d1", "wren", "lib", "2.0.0"),
                            up("d2", "wren", "lib", "2.0.0")],
            "R4.fill": VALID[2:],
        }
        self.assertEqual(sorted(cases), sorted(plan_rules.RULES))
        for rule, ups in cases.items():
            with self.subTest(rule=rule):
                self.assertIn(rule, rules(instance(3), ups))

    def test_requires_both_directions(self):
        # of an upgraded package: app 2.0 needs libz >= 1.1, which d1 still runs at 1.0
        self.assertIn("R3.requires", rules(instance(9), [up("d1", "plain", "app", "2.0.0")]))
        # on an upgraded package: app 1.0 (not upgraded) needs libz < 1.1
        self.assertIn("R3.requires", rules(instance(9), [up("d1", "plain", "libz", "2.0.0")]))
        # libz 2.0 with app 2.0 breaks app 2.0's range (below 2.0)
        self.assertIn("R3.requires", rules(instance(9), [up("d1", "plain", "libz", "2.0.0"),
                                                         up("d1", "plain", "app", "2.0.0")]))

    def test_rule_4_needs_a_set_that_fits(self):
        inst = instance(2)
        ups = [up("d1", "wren", "lib", "2.0.0"), up("d2", "wren", "lib", "2.0.0")]
        # one free slot: no plain set fits (libz needs app too), and wren lib is done on d1 and d2
        self.assertEqual(rules(inst, ups), [])
        # an accepted exposure is left off the instance, so it does not count for rule 4
        # 4 slots, 2 used on d1: d2's libz with app fits the other two
        inst = instance(4)
        inst.exposures = [e for e in inst.exposures if e[4] != "A-lib"]
        self.assertEqual(rules(inst, [up("d1", "plain", "app", "2.0.0"),
                                      up("d1", "plain", "libz", "1.1.0")]), ["R4.fill"])
        inst.exposures = [e for e in inst.exposures if e[0] != "d2"]
        self.assertEqual(rules(inst, [up("d1", "plain", "app", "2.0.0"),
                                      up("d1", "plain", "libz", "1.1.0")]), [])

    def test_shared_slot_is_the_same_version_however_written(self):
        def loose(eco, a, b):           # "2.0" is the same version as "2.0.0"
            pad = lambda t: tuple(int(p) for p in t.split(".")) + (0,) * (3 - len(t.split(".")))
            x, y = pad(a), pad(b)
            return (x > y) - (x < y)
        inst = instance(1)
        inst.cmp = loose
        ups = [up("d1", "wren", "lib", "2.0.0"), up("d2", "wren", "lib", "2.0")]
        self.assertEqual(inst.slots_used(ups), 1)
        self.assertNotIn("R3.slots", rules(inst, ups))

    def test_tamper_breaks_the_rule_it_names(self):
        for rule in plan_rules.RULES:
            with self.subTest(rule=rule):
                broken = plan_rules.TAMPER[rule](instance(3), [dict(u) for u in VALID])
                self.assertIsNotNone(broken)
                self.assertIn(rule, rules(instance(3), broken))


if __name__ == "__main__":
    unittest.main()
