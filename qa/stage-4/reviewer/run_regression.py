"""Run the earlier reviewer suites (qa/stage-1..3/reviewer/test_*.py) against the stage-4 service in BASE_URL (R14).
Expected differences are only the stage-4 additions (`accepted_until` on exposure records, `amended_day`/`withdrawn_day` on
advisory records, scans up to 14 days late, stage-4 export format); each failure must be triaged by hand.
usage: BASE_URL=http://127.0.0.1:18080 python run_regression.py [stage ...]   (default 1 2 3)
"""
import glob
import os
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, "..", "..", ".."))
stages = sys.argv[1:] or ["1", "2", "3"]
env = dict(os.environ)
for st in stages:
    d = os.path.join(ROOT, "qa", f"stage-{st}", "reviewer")
    for f in sorted(glob.glob(os.path.join(d, "test_*.py"))):
        mod = os.path.splitext(os.path.basename(f))[0]
        r = subprocess.run([sys.executable, "-B", "-m", "unittest", mod], cwd=d, env=env, capture_output=True, text=True)
        tail = (r.stderr.strip().splitlines() or ["?"])[-1]
        print(f"stage-{st} {mod}: {'PASS' if r.returncode == 0 else 'FAIL'}  {tail}", flush=True)
        if r.returncode:
            print(r.stderr[-3000:])
