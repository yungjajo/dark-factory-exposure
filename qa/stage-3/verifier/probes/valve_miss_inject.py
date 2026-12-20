import sys, time
sys.path.insert(0, r"C:\DarkFactoryRun\checks\verifier-s3-5bfbdd95\qa\stage-3\verifier")
from common import *
top = get("/summary", OPS)[1]["day"]
# deployments in the fleet: find windows for a few to choose different weekdays
res = []
for dep in ("d000", "d150", "d299"):
    d = get("/deployments/" + dep, OPS)[1]["deployment"]
    res.append((dep, d["windows"]))
print(res, "top", top)
day = top + 1
for tag, dep in (("a", "d000"), ("b", "d150"), ("c", "d299")):
    w = get("/deployments/" + dep, OPS)[1]["deployment"]["windows"]
    while day % 7 not in w: day += 1
    lib, api, wk = "x%slibz" % tag, "x%sapi" % tag, "x%sworker" % tag
    for v in ["1.0.0", "1.1.0", "2.0.0"]: assert release(lib, v, day)[0] == 201
    assert release(api, "1.0.0", day, requires=[req(lib, None, "1.1.0")])[0] == 201
    assert release(wk, "1.0.0", day, requires=[req(lib, None, "1.1.0")])[0] == 201
    assert release(api, "2.0.0", day, requires=[req(lib, "1.1.0", None)])[0] == 201
    assert release(wk, "2.0.0", day, requires=[req(lib, "1.1.0", "2.0.0")])[0] == 201
    assert advisory("X" + tag, lib, [rng(None, "1.1.0")], sev=1, day=day)[0] == 201     # low severity: ranks LAST in the walk
    s, j = scan(dep, [(lib, "1.0.0"), (api, "1.0.0"), (wk, "1.0.0")], day)
    assert s == 200, j
    t = time.time(); s, j = post("/plans", OPS, {"day": day, "slots": 1000}, timeout=30); el = time.time() - t
    ups = sorted((u["deployment_id"], u["package"], u["version"]) for u in j["plan"]["upgrades"])
    print(tag, dep, "day", day, "-> %d upgrades %.3f s" % (len(ups), el), [u for u in ups if u[1].startswith("x")], flush=True)
    day += 1
