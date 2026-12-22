"""Each criterion of tools/gate.py, on made-up entries: python -m unittest tools/test_gate.py"""
import copy
import pathlib
import sys
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import gate  # noqa: E402  pylint: disable=wrong-import-position

PROFILES = ("standard", "shared", "staggered", "interrupted")
START = 1000


def entry(losses=None, **over):
    """A full run: by default every quarter 10 % below START, slowest 0.3 s."""
    losses = losses or {}
    quarters = [{"profile": p, "seed": s, "start_loss": START,
                 "loss": losses.get((p, s), 900)} for s in gate.SEEDS for p in PROFILES]
    e = {"id": "E99", "commit": "abc1234", "seeds": list(gate.SEEDS), "broken": [],
         "slowest": {"seconds": 0.3, "late_answers": 0}, "late_retries": [],
         "quarters": quarters}
    e.update(over)
    return e


TESTS = {"commit": "abc1234def", "dirty": False, "ok": True, "ran": 130, "failures": 0,
         "errors": 0}


def verdict(e, ref=None, tests=TESTS):
    return gate.evaluate(e, ref, "ref", tests)


def failed(v):
    return {c["criterion"]: c["ok"] for c in v["checks"] if c["ok"] is not True}


class TestGate(unittest.TestCase):
    def test_accepts_a_clean_better_run(self):
        self.assertEqual(verdict(entry())["verdict"], "PRZYJĘTE")

    def test_broken_rule(self):
        e = entry(broken=[{"profile": "shared", "seed": 2, "error": "x"}])
        self.assertEqual(failed(verdict(e)), {"0 złamanych reguł": False})

    def test_tests_missing_failing_other_commit_dirty(self):
        name = "wszystkie testy przechodzą"
        self.assertEqual(failed(verdict(entry(), tests=None)), {name: None})
        self.assertEqual(failed(verdict(entry(), tests=dict(TESTS, ok=False))), {name: False})
        self.assertEqual(failed(verdict(entry(), tests=dict(TESTS, commit="ffff"))), {name: None})
        self.assertEqual(failed(verdict(entry(commit="abc1234+dirty"))), {name: None})

    def test_mean_score_must_be_higher(self):
        same = entry(losses={(p, s): START for p in PROFILES for s in gate.SEEDS})
        got = failed(verdict(same))
        self.assertIs(got["średni wynik wyższy"], False)
        # against a reference entry with the same losses: not higher either
        self.assertIs(failed(verdict(entry(), ref=entry()))["średni wynik wyższy"], False)

    def test_fourteen_of_twenty(self):
        # 7 quarters worse by a little, 13 better by a lot: higher mean, every profile better
        # on average, but only 13 better quarters
        losses = {}
        worse = [(p, s) for s in (1, 2) for p in PROFILES][:7]
        for p in PROFILES:
            for s in gate.SEEDS:
                losses[(p, s)] = 1001 if (p, s) in worse else 500
        got = failed(verdict(entry(losses)))
        self.assertEqual(got, {"min. 14 z 20 kwartałów lepszych": False})
        losses[worse[-1]] = 500                 # 14 better
        self.assertEqual(failed(verdict(entry(losses))), {})

    def test_no_profile_worse_on_average_unclipped(self):
        # interrupted: one quarter 30 % worse, the others 5 % better -> mean change +2 %;
        # its mean score (clipped) is still above 0, so only the signed change shows it
        losses = {("interrupted", s): 950 for s in gate.SEEDS}
        losses[("interrupted", 1)] = 1300
        got = failed(verdict(entry(losses)))
        self.assertEqual(got, {"żaden profil średnio gorszy": False})

    def test_slow_or_late(self):
        name = "odpowiedzi < 0.7 s"
        self.assertEqual(failed(verdict(entry(slowest={"seconds": 0.7, "late_answers": 0}))),
                         {name: False})
        self.assertEqual(failed(verdict(entry(slowest={"seconds": 0.2, "late_answers": 1}))),
                         {name: False})
        self.assertEqual(failed(verdict(entry(slowest={}))), {name: None})

    def test_missing_quarters_or_quick_is_no_data(self):
        for e in (entry(quarters=None), entry(seeds=[1]),
                  entry(quarters=entry()["quarters"][:4])):
            v = verdict(e)
            self.assertEqual(v["verdict"], "NIE PRZYJĘTE")
            self.assertIs(failed(v)["średni wynik wyższy"], None)
        old = copy.deepcopy(entry())
        del old["quarters"]
        self.assertIs(failed(verdict(entry(), ref=old))["średni wynik wyższy"], None)

    def test_broken_quarter_counts_worse(self):
        losses = {("shared", 3): None}
        v = verdict(entry(losses, broken=[{"profile": "shared", "seed": 3, "error": "x"}]))
        self.assertEqual(v["verdict"], "NIE PRZYJĘTE")
        self.assertIs(failed(v)["żaden profil średnio gorszy"], False)


if __name__ == "__main__":
    unittest.main()
