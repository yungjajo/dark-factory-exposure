import sys, time, json
sys.path.insert(0, r"C:\DarkFactoryRun\checks\verifier-s3-5bfbdd95\qa\stage-3\verifier")
from common import *
def all_exp():
    out, after = [], None
    while True:
        s, j = get("/exposures?limit=500" + ("&after=%s" % after if after else ""), OPS)
        out += j["exposures"]
        if not j["has_more"]: return out
        after = "%s/%s" % (out[-1]["deployment_id"], out[-1]["advisory_id"])
top = get("/summary", OPS)[1]["day"]
dayA = top + 1
for slots in (1000, 25):
    EA = {(e["deployment_id"], e["advisory_id"]): e for e in all_exp()}
    t = time.time(); s, j = post("/plans", OPS, {"day": dayA, "slots": slots}, timeout=30); el = time.time() - t
    ups = j["plan"]["upgrades"]
    print("plan day", dayA, "slots", slots, "-> %d upgrades, %.3f s" % (len(ups), el), flush=True)
    by = {}
    for u in ups: by.setdefault(u["deployment_id"], []).append(u)
    for d, us in by.items():
        pk = get("/deployments/" + d, OPS)[1]["deployment"]["packages"]
        m = {(p["ecosystem"], p["package"]): p["version"] for p in pk}
        for u in us: m[(u["ecosystem"], u["package"])] = u["version"]
        s, jj = scan(d, [(e, p, v) for (e, p), v in m.items()], dayA)
        assert s == 200, jj
    EA2 = {(e["deployment_id"], e["advisory_id"]): e for e in all_exp()}
    still = {k for k in EA2 if k in EA and EA2[k]["opened_day"] == EA[k]["opened_day"]}
    dayB = dayA + 7
    s, jb = post("/plans", OPS, {"day": dayB, "slots": 1000}, timeout=30)
    upsB = jb["plan"]["upgrades"]
    # B upgrades that touch (dep,pkg) of an exposure that was open before A and still is
    pk_of = {}
    for k in still: pk_of.setdefault((k[0], EA2[k]["ecosystem"], EA2[k]["package"]), []).append(k)
    hit = [u for u in upsB if (u["deployment_id"], u["ecosystem"], u["package"]) in pk_of]
    print("  after carrying out A: %d exposures open before and after; B(day %d, 1000 slots) = %d upgrades, %d of them on packages still carrying an exposure that A left open" % (len(still), dayB, len(upsB), len(hit)), flush=True)
    dayA = dayB + 1
    # align weekday: B ran at dayB; next A at dayB+1, B' = +7 keeps weekday
