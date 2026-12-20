"""Offline self-test of model3 (no service): the stage-3 worked example and graph cases, so oracle bugs are not blamed on the candidate."""
import unittest
import model3


def example():
    w = model3.W()
    w.dep["d1"] = {"crit": 3, "windows": list(range(7))}
    R = lambda p, v, rq=(): w.releases.setdefault(("plain", p), []).append((v, list(rq)))
    q = lambda p, i, f: {"package": p, "range": {"introduced": i, "fixed": f}}
    for v in ["1.0.0", "1.1.0", "2.0.0"]:
        R("libz", v)
    R("api", "1.0.0", [q("libz", None, "1.1.0")]); R("worker", "1.0.0", [q("libz", None, "1.1.0")])
    R("api", "2.0.0", [q("libz", "1.1.0", None)]); R("worker", "2.0.0", [q("libz", "1.1.0", "2.0.0")])
    w.adv["A1"] = {"eco": "plain", "pkg": "libz", "ranges": [{"introduced": None, "fixed": "1.1.0"}], "sev": 60, "exploited_day": None}
    w.run["d1"] = {("plain", "libz"): "1.0.0", ("plain", "api"): "1.0.0", ("plain", "worker"): "1.0.0"}
    return w


def P(*ups):
    return {"upgrades": [{"deployment_id": "d1", "ecosystem": "plain", "package": p, "version": v} for p, v in ups]}


class SelfTest(unittest.TestCase):
    def test_example(self):
        w = example()
        full = P(("api", "2.0.0"), ("worker", "2.0.0"), ("libz", "1.1.0"))
        self.assertEqual(model3.check_plan(w, full, 7, 3), [])
        self.assertEqual(model3.check_plan(w, full, 7, 5), [])
        self.assertNotEqual(model3.check_plan(w, full, 7, 2), [])                       # 3 slots > 2
        self.assertNotEqual(model3.check_plan(w, P(), 7, 3), [])                          # rule 4: a closing set fits
        self.assertEqual(model3.check_plan(w, P(), 7, 2), [])                             # no set fits in 2
        self.assertNotEqual(model3.check_plan(w, P(("libz", "2.0.0")), 7, 5), [])        # breaks requirements
        self.assertNotEqual(model3.check_plan(w, P(("libz", "1.1.0")), 7, 5), [])        # breaks api/worker 1.0.0
        pol, amb = model3.policy_plan(w, 7, 3, {("d1", "A1"): 99})
        self.assertEqual(sorted(pol.items()), sorted({("d1", "plain", "api"): "2.0.0", ("d1", "plain", "worker"): "2.0.0", ("d1", "plain", "libz"): "1.1.0"}.items()))
        self.assertFalse(amb)
        self.assertEqual(model3.policy_plan(w, 7, 2, {("d1", "A1"): 99})[0], {})

    def test_via(self):
        w = model3.W()
        q = lambda p: {"package": p, "range": {"introduced": None, "fixed": None}}
        for p, rq in [("a", [q("b")]), ("b", [q("c")]), ("c", []), ("x", [q("y")]), ("y", [q("x")])]:
            w.releases[("plain", p)] = [("1.0.0", rq)]
        run = {("plain", p): "1.0.0" for p in "abcxy"}
        v = w.via(run)
        self.assertEqual({k[1]: x for k, x in v.items()}, {"a": ["a"], "b": ["a"], "c": ["a"], "x": [], "y": []})


if __name__ == "__main__":
    unittest.main()
