#!/usr/bin/env python3
"""Verifier W2: K5 differential. Same random S1-S3-only workload (no S4 feature) sent to the real stage-3 service
(0a7efa1) and to the candidate; status and body must match after dropping the S4-added fields
(amended_day, withdrawn_day on advisories; accepted_until on exposures). Then: the stage-3 export is imported into
the candidate (after reset) and every as_of read, replay and the S4 floors are checked.
Usage: python diff_k5.py --s3-dir <stage-3> --s4-dir <stage-4> --scratch <dir> [--seed N --steps N]
"""
import argparse, json, os, random, shutil, sys, tempfile
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from oracle_check import Svc

FEED, SCAN, OPS = "ftok", "stok", "otok"
TEAMS = {"t1": "tok1", "t2": "tok2"}
DEPS = {"d1": ("t1", 3, [0, 1, 2, 3, 4, 5, 6]), "d2": ("t1", 2, [1, 4]), "d3": ("t2", 5, [0, 3, 6]), "d4": ("t2", 1, [2, 5]), "d5": ("t1", 4, [0, 1, 2, 3, 4, 5, 6])}
ECOS = {"plain": ["1.0.0", "1.1.0", "1.2.0", "1.10.0", "2.0.0"], "wren": ["1.0.0", "1.1.0-rc.1", "1.1.0", "2.0.0"],
        "heron": ["1.0", "1.1", "1!0.1", "2.0rc1", "2.0"], "crane": ["1.0", "1.0-2", "1.2~rc1", "1.2", "2:0.1"]}
PK = ["pa", "pb", "pc"]
STRIP = {"amended_day", "withdrawn_day", "accepted_until"}


def strip(o):
    if isinstance(o, dict): return {k: strip(v) for k, v in o.items() if k not in STRIP}
    if isinstance(o, list): return [strip(x) for x in o]
    return o


class Pair:
    def __init__(self, a, b): self.a, self.b, self.n, self.fails, self.count, self.log = a, b, 0, [], 0, []

    def both(self, method, path, body=None, token=None, key=None, raw=None, note=""):
        self.n += 1
        if method == "POST" and path not in ("/_test/reset", "/_test/import") and key is None: key = "kk%d" % self.n
        ra = self.a.req(method, path, body, token, key, raw); rb = self.b.req(method, path, body, token, key, raw)
        self.count += 1
        if method == "POST": self.log.append((method, path, raw if raw is not None else json.dumps(body).encode(), token, key, ra[0], ra[1]))
        if ra[0] != rb[0]: self.fails.append((method, path, body, ra[0], rb[0], ra[1][:120], rb[1][:120])); return ra, rb
        try:
            ja, jb = strip(json.loads(ra[1] or b"null")), strip(json.loads(rb[1] or b"null"))
        except ValueError:
            ja, jb = ra[1], rb[1]
        if ja != jb: self.fails.append((method, path, body, "body", ra[1][:200], rb[1][:200]))
        return ra, rb


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--s3-dir", required=True); ap.add_argument("--s4-dir", required=True); ap.add_argument("--scratch", required=True)
    ap.add_argument("--seed", type=int, default=1); ap.add_argument("--stage", type=int, default=3); ap.add_argument("--steps", type=int, default=250)
    a = ap.parse_args()
    r = random.Random(a.seed)
    if a.stage < 3: STRIP.update({'requires', 'via'})
    if a.stage < 2: STRIP.add('ecosystem')
    if a.stage < 2: ECOS_ = {'plain': ['1.0.0', '1.1.0', '1.2.0', '1.10.0', '2.0.0']}; ECOS.clear(); ECOS.update(ECOS_)
    tmp = tempfile.mkdtemp(prefix="verifier-k5-", dir=a.scratch)
    s3, s4 = Svc(a.s3_dir, os.path.join(tmp, "d3")), Svc(a.s4_dir, os.path.join(tmp, "d4"))
    s3.start(); s4.start()
    P = Pair(s3, s4)
    try:
        body = {"teams": [{"team_id": t, "token": k} for t, k in TEAMS.items()],
                "deployments": [{"deployment_id": d, "team_id": v[0], "criticality": v[1], "windows": v[2]} for d, v in DEPS.items()],
                "feed_token": FEED, "scanner_token": SCAN, "ops_token": OPS}
        P.both("POST", "/_test/reset", body)
        rel = set(); advs = []; day = 0; planned = set()
        def tok(): return r.choice([FEED, SCAN, OPS, "tok1", "tok2", "bad"])
        for i in range(a.steps):
            day += r.choice([0, 0, 1, 2]); k = r.randrange(14)
            eco = r.choice(list(ECOS)); pkg = r.choice(PK)
            if k < 3:
                v = r.choice(ECOS[eco]); b = {"package": pkg, "version": v, "day": day}
                if eco != "plain": b["ecosystem"] = eco
                if a.stage >= 3 and r.random() < 0.4:
                    b["requires"] = [{"package": r.choice([p for p in PK if p != pkg]), "range": {"introduced": r.choice([None, ECOS[eco][0]]), "fixed": r.choice([None, ECOS[eco][-1]])}}]
                P.both("POST", "/releases", b, FEED if r.random() < .95 else tok())
                rel.add((eco, pkg, v))
            elif k < 6:
                aid = "A%d" % len(advs)
                lo, hi_ = sorted(r.sample(range(len(ECOS[eco])), 2))
                b = {"advisory_id": aid, "package": pkg, "ranges": [{"introduced": ECOS[eco][lo] if r.random() < .8 else None, "fixed": ECOS[eco][hi_]}],
                     "severity": r.choice([10, 50, 80, 95]), "likelihood": 100, "day": day}
                if eco != "plain": b["ecosystem"] = eco
                P.both("POST", "/advisories", b, FEED); advs.append(aid)
            elif k < 9:
                dep = r.choice(list(DEPS)); pk = []
                for p in PK:
                    vs = [(e, v) for (e, pp, v) in rel if pp == p]
                    if vs and r.random() < .6:
                        e, v = r.choice(vs); pk.append({"package": p, "version": v, **({"ecosystem": e} if e != "plain" else {})})
                # at most one ecosystem per package name to keep list valid-ish; duplicates test 422 anyway
                P.both("POST", "/deployments/%s/scans" % dep, {"day": day, "packages": pk}, SCAN)
            elif k == 9 and advs:
                P.both("POST", "/advisories/%s/exploited" % r.choice(advs), {"day": day}, FEED)
            elif k == 10:
                P.both("POST", "/deployments/%s/changes" % r.choice(list(DEPS)), {"day": day, "criticality": r.randint(1, 5)}, OPS)
            elif k == 11 and day not in planned:
                planned.add(day); P.both("POST", "/plans", {"day": day, "slots": r.choice([0, 1, 3, 8])}, OPS)
            elif k == 12 and a.stage < 2:
                pass
            elif k == 12:
                if r.random() < .5 and rel:
                    e, p, v = r.choice(sorted(rel)); P.both("POST", "/yanks", {"package": p, "version": v, "day": day, **({"ecosystem": e} if e != "plain" else {})}, FEED)
                else:
                    P.both("POST", "/freezes", {"deployment_id": r.choice(list(DEPS)), "from": day + 1, "until": day + 3, "day": day}, r.choice([OPS, "tok1"]))
            else:
                # reads and error probes
                P.both("GET", r.choice(["/exposures?limit=500", "/summary", "/deployments/d1", "/deployments/zz", "/advisories/A0",
                                        "/exposures?limit=500", "/exposures?ecosystem=wren" if a.stage >= 2 else "/exposures?limit=2",
                                        "/exposures?limit=0"]), token=r.choice([OPS, "tok1", "tok2", "bad"]))
            if i % 40 == 39 and a.stage >= 3:
                for d in range(0, day + 1, max(1, day // 12)):
                    P.both("GET", "/exposures?limit=500&as_of=%d" % d, token=OPS); P.both("GET", "/summary?as_of=%d" % d, token=OPS)
                    P.both("GET", "/deployments/d%d?as_of=%d" % (r.randint(1, 5), d), token=OPS)
        # stale and malformed writes
        P.both("POST", "/releases", {"package": "pa", "version": "9.9.9", "day": 0}, FEED)
        P.both("POST", "/deployments/d1/scans", {"day": 0, "packages": []}, SCAN)
        P.both("POST", "/releases", raw=b"{bad", token=FEED, key="m1")
        print("K5 differential: %d request pairs, %d differences (highest day %d)" % (P.count, len(P.fails), day))
        for f in P.fails[:15]: print("DIFF", f)
        ok = not P.fails
        # old-stage export -> stage-4 import (H = highest day the old service accepted)
        H = json.loads(s3.req('GET', '/summary', token=OPS)[1])['day']; day = H
        st, doc = s3.req("GET", "/_test/export", token=OPS)
        print("stage-3 export status", st, "bytes", len(doc))
        s4.req("POST", "/_test/reset", body)
        st, _ = s4.req("POST", "/_test/import", raw=doc)
        print("stage-4 import of real stage-3 export:", st)
        ok &= st == 204
        bad = 0
        for d in (range(0, day + 1) if a.stage >= 3 else []):
            for p in ("/exposures?limit=500&as_of=%d" % d, "/summary?as_of=%d" % d):
                x, y = s3.req("GET", p, token=OPS), s4.req("GET", p, token=OPS)
                if x[0] != y[0] or strip(json.loads(x[1])) != strip(json.loads(y[1])): bad += 1
        for p in ("/exposures?limit=500", "/summary"):
            x, y = s3.req("GET", p, token=OPS), s4.req("GET", p, token=OPS)
            if strip(json.loads(x[1])) != strip(json.loads(y[1])): bad += 1
        print("as_of 0..%d + live after import: %d differences" % (day, bad)); ok &= bad == 0
        # replay: every keyed POST the stage-3 service answered is repeated against the importing stage-4 service
        rep = bad2 = 0
        for (m_, p_, b_, t_, k_, st_, resp_) in P.log:
            if m_ != "POST" or k_ is None or p_.startswith("/_test"): continue
            st2, resp2 = s4.req(m_, p_, token=t_, key=k_, raw=b_)
            rep += 1
            if (st2, resp2) != (st_, resp_):
                bad2 += 1
                if bad2 <= 5: print("REPLAY DIFF", p_, k_, st_, resp_[:100], st2, resp2[:100])
        print("replayed %d completed stage-3 responses on stage-4: %d not byte-identical" % (rep, bad2)); ok &= bad2 == 0
        # floors
        st, _ = s4.req("POST", "/deployments/d1/scans", {"day": day - 1, "packages": []}, token=SCAN, key="floor-1") if day > 0 else (409, b"")
        print("scan day H-1 after import ->", st, "(expect 409)"); ok &= st == 409
        st, _ = s4.req("GET", "/exposures?as_of=%d&known=%d" % (day - 1 if day else 0, day - 1 if day else 0), token=OPS)
        print("known=H-1 after import ->", st, "(expect 422)"); ok &= (st == 422) if day > 0 else True
        if a.stage < 3 and day > 0:
            st, _ = s4.req("GET", "/exposures?as_of=%d" % (day - 1), token=OPS)
            print("as_of=H-1 after stage-%d import ->" % a.stage, st, "(S3 rule: 422)"); ok &= st == 422
            for d in (day, ):
                x = s3.req("GET", "/exposures?limit=500", token=OPS); y = s4.req("GET", "/exposures?limit=500&as_of=%d" % d, token=OPS)
                same = strip(json.loads(x[1])) == strip(json.loads(y[1])); print("as_of=H equals old live:", same); ok &= same
        st, _ = s4.req("GET", "/exposures?as_of=%d&known=%d" % (day, day), token=OPS)
        print("known=H after import ->", st, "(expect 200)"); ok &= st == 200
        # floors survive restart
        s4.kill(); s4.start()
        st, _ = s4.req("POST", "/deployments/d1/scans", {"day": day - 1, "packages": []}, token=SCAN, key="floor-2") if day > 0 else (409, b"")
        print("after restart scan H-1 ->", st); ok &= st == 409
        print("RESULT", "PASS" if ok else "FAIL")
        return 0 if ok else 1
    finally:
        for s in (s3, s4):
            try: s.kill()
            except Exception: pass
        shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main())
