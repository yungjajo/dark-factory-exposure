"""Memory at the maximum history (argument: the project directory to measure, default this one): 300 deployments scanned on each of 180 days with 30 packages each,
in process (no HTTP).  Prints the traced memory of the live state:  python tests/memtest.py"""
import json
import os
import random
import sys
import tempfile
import time
import tracemalloc

sys.path.insert(0, sys.argv[1] if len(sys.argv) > 1 else os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from app.service import Service  # noqa: E402


def main():
    svc = Service(tempfile.mkdtemp(prefix="memtest-"))
    svc.load()
    rnd = random.Random(3)
    n = [0]

    def call(method, path, who, body=None):
        n[0] += 1
        hdr = {"Authorization": "Bearer " + who, "Idempotency-Key": "k%d" % n[0]}
        st, text = svc.handle(method, path, hdr, json.dumps(body).encode() if body is not None else b"")
        return st, text

    deps = [{"deployment_id": "d%03d" % i, "team_id": "t%d" % (i % 20), "criticality": 3, "windows": [0, 1, 2, 3, 4, 5, 6]} for i in range(300)]
    teams = [{"team_id": "t%d" % i, "token": "tt%d" % i} for i in range(20)]
    svc.handle("POST", "/_test/reset", {}, json.dumps({"teams": teams, "deployments": deps, "feed_token": "F", "scanner_token": "S", "ops_token": "O"}).encode())
    tracemalloc.start()
    ecos = ("plain", "wren", "heron", "crane")
    fmt = {"plain": "%d.%d.0", "wren": "%d.%d.0", "heron": "%d.%d", "crane": "%d.%d-1"}
    pkgs = [(ecos[i % 4], "pkg%02d" % i) for i in range(100)]
    rel = {p: [fmt[p[0]] % (k // 10, k % 10) for k in range(30)] for p in pkgs}
    for p in pkgs:
        for v in rel[p]:
            assert call("POST", "/releases", "F", {"ecosystem": p[0], "package": p[1], "version": v, "day": 0})[0] == 201
    for i in range(600):
        p = rnd.choice(pkgs)
        assert call("POST", "/advisories", "F", {"advisory_id": "A%03d" % i, "ecosystem": p[0], "package": p[1],
                    "ranges": [{"introduced": rel[p][3], "fixed": rel[p][20]}], "severity": 50, "likelihood": 5, "day": 0})[0] == 201
    t0 = time.time()
    mine = [rnd.sample(pkgs, 30) for _ in deps]
    for day in range(1, 181):
        for d, run in zip(deps, mine):
            body = {"day": day, "packages": [{"ecosystem": p[0], "package": p[1], "version": rnd.choice(rel[p][:12])} for p in run]}
            assert call("POST", "/deployments/%s/scans" % d["deployment_id"], "S", body)[0] == 200
        if day % 30 == 0:
            cur, peak = tracemalloc.get_traced_memory()
            print("day", day, "traced %.0f MiB" % (cur / 2 ** 20), "%.0fs" % (time.time() - t0), flush=True)
    tracemalloc.stop()
    try:
        import subprocess
        out = subprocess.run(["tasklist", "/FI", "PID eq %d" % os.getpid(), "/FO", "CSV", "/NH"],
                             capture_output=True, text=True, encoding="latin-1").stdout.strip().split('","')[-1]
        print("process RSS %.0f MiB" % (int("".join(c for c in out if c.isdigit())) / 1024.0))
    except Exception:
        pass
    t = time.time()
    doc = json.dumps(svc.state.to_doc())
    print("export %.1fs %.0f MiB of JSON" % (time.time() - t, len(doc) / 2 ** 20))


main()
