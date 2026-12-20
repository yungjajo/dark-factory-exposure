"""Max-volume plan validity: build the docker_checks fleet (3000 releases with up to 10 requirements, 600 advisories, scans
across days), ask for plans with several slot counts, then verify each plan against the independent rule 3 oracle
(model3.d6_plan) using the service's own export for the data.  BASE_URL selects the service (start it natively)."""
import json
import random
import sys
import time
from lib import *
from model3 import World, d6_plan

rnd = random.Random(11)
teams = [{"team_id": f"t{i}", "token": f"tt{i}"} for i in range(20)]
deps = [{"deployment_id": f"d{i:03d}", "team_id": f"t{i % 20}", "criticality": 1 + i % 5,
         "windows": [i % 7, (i + 3) % 7, (i + 5) % 7]} for i in range(300)]
body = {"teams": teams, "deployments": deps, "feed_token": FEED, "scanner_token": SCAN, "ops_token": OPS}
assert call("POST", "/_test/reset", body, timeout=10).status == 204
ecos = ["plain", "wren", "heron", "crane"]
pools = {"plain": ["%d.%d.0" % (j // 10, j % 10) for j in range(30)], "wren": ["%d.%d.0" % (j // 10, j % 10) for j in range(30)],
         "heron": ["%d.%d" % (j // 10, j % 10) for j in range(30)], "crane": ["%d.%d" % (j // 10, j % 10) for j in range(30)]}
pk = [(ecos[i % 4], f"pkg{i:03d}") for i in range(100)]
byeco = {e: [p for (x, p) in pk if x == e] for e in ecos}
for (e, p) in pk:
    for j in range(30):
        others = [q for q in byeco[e] if q != p]
        rq = []
        if j % 3:
            for q in rnd.sample(others, 10 if j % 3 == 1 else rnd.randint(1, 9)):
                a, b = sorted(rnd.sample(range(30), 2))
                rq.append({"package": q, "range": {"introduced": pools[e][a] if rnd.random() < .8 else None, "fixed": pools[e][b] if rnd.random() < .8 else None}})
        assert release(p, pools[e][j], 0, eco=e, requires=rq).status == 201
for i in range(600):
    e, p = pk[i % 100]
    a, b = sorted(rnd.sample(range(30), 2))
    assert advisory(f"ADV{i:04d}", p, [{"introduced": pools[e][a], "fixed": pools[e][b]}], rnd.randint(0, 100), 1 + i // 20, eco=e).status == 201
for d in range(31, 60):
    batch = list(range(300)) if d == 31 else [(d * 7 + k) % 300 for k in range(3)]
    for di in batch:
        ents = [(e, p, pools[e][rnd.randint(0, 29)]) for (e, p) in rnd.sample(pk, 30)]
        assert scan(f"d{di:03d}", d, ents).status == 200
doc = json.loads(call("GET", "/_test/export", timeout=10).raw)
w = World([{"deployment_id": x["deployment_id"], "team_id": x["team_id"], "criticality": x["criticality"], "windows": x["windows"]} for x in doc["deployments"]])
for r in doc["releases"]:
    w.release(r["ecosystem"], r["package"], r["version"], r["day"], r["requires"])
for x in doc["deployments"]:
    w.run[x["deployment_id"]] = {(p["ecosystem"], p["package"]): p["version"] for p in x["packages"]}
bad = 0
day = 61
for slots in (3, 25, 200, 1000):
    while True:
        day += 1
        if True:
            break
    t = time.time()
    r = plan(day, slots)
    dt = time.time() - t
    assert r.status == 201, r
    pm = {}
    for u in r.body["plan"]["upgrades"]:
        pm.setdefault(u["deployment_id"], {})[(u["ecosystem"], u["package"])] = u["version"]
    for dep, E in pm.items():
        for k, v in E.items():
            assert w.find_release(k[0], k[1], v)[0] == v
    ok = d6_plan(w, pm, day, slots)
    n = len(r.body["plan"]["upgrades"])
    print(f"day {day} slots {slots}: {n} upgrades over {len(pm)} deployments in {dt:.3f}s; rule 3 (D6) valid: {ok}", flush=True)
    bad += 0 if ok else 1
sys.exit(1 if bad else 0)
