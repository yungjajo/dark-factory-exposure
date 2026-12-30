"""The work the planner does before it picks anything, at the specification's maximum volume."""
import contextlib
import io
import os
import runpy
import sys
import unittest
from unittest import mock

from support import ROOT


class TestPlanScale(unittest.TestCase):
    def test_ordering_works_out_each_loss_once(self):
        """The order of the list needs the loss of a (deployment, advisory) pair once.  Working it
        out again for every version took so long that on a busy computer the time budget ran
        out before the first upgrade was picked and the plan was empty.  Calls are counted, not
        seconds, so the test does not depend on the computer."""
        from app import planner
        calls = [0]
        real = planner.loss_until

        def counted(*args):
            calls[0] += 1
            return real(*args)

        env = {"DAYS": "1", "SEED": "1"}
        with mock.patch.object(planner, "loss_until", counted), \
                mock.patch.object(planner, "TIME_BUDGET", 1000.0), \
                mock.patch.dict(os.environ, env), \
                mock.patch.object(sys, "argv", ["plan_stress.py", "6", "40"]), \
                contextlib.redirect_stdout(io.StringIO()):
            runpy.run_path(os.path.join(ROOT, "tests", "plan_stress.py"))
        pairs = 300 * 30 * 6        # deployments x packages x advisories on a package (600 / 100)
        self.assertGreater(calls[0], 0)
        self.assertLess(calls[0], 2 * pairs)


if __name__ == "__main__":
    unittest.main()
