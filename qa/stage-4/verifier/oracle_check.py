#!/usr/bin/env python3
"""Verifier W2: spec-first black-box oracle for Exposure stage 4 (written from stage-4.md, before reading the candidate).

Starts the service (python -m app in --app-dir, own DATA_DIR), drives random histories (late scans, amendments,
withdrawals, since flags, acceptances, changes, plans, stale requests), keeps an independent model of the S4 read
model and compares GET /exposures and GET /summary for every (as_of, known) pair. Also checks:
  K1 live capture vs later as_of=K&known=K, K2 freeze of known views (also after kill -9 and export/reset/import),
  K3 known=highest == no known, as_of=highest == no as_of, idempotent replay byte-identical (also after restart),
  status prediction for each request (stale_time boundary highest-14, withdrawn, before_publication, not_exposed ...).
Usage: python oracle_check.py --app-dir <path to stage-4> --seed 1 --steps 300
Only plain-ecosystem packages, no `requires` (so via == [package]). Planner quality is not judged here.
"""
import argparse, json, os, random, shutil, socket, subprocess, sys, tempfile, time, urllib.request, urllib.error

FEED, SCAN, OPS = "ftok", "stok", "otok"
TEAMS = {"t1": "tok1", "t2": "tok2"}
DEPS = {"d1": ("t1", 3), "d2": ("t1", 2), "d3": ("t2", 5), "d4": ("t2", 1), "d5": ("t1", 4)}
PKGS = ["pa", "pb", "pc"]
VERS = ["1.0.0", "1.1.0", "1.2.0", "1.10.0", "2.0.0", "2.1.0"]


def vt(v):
    return tuple(int(x) for x in v.split("."))


def in_ranges(v, ranges):
    x = vt(v)
    for r in ranges:
        if (r["introduced"] is None or x >= vt(r["introduced"])) and (r["fixed"] is None or x < vt(r["fixed"])):
            return True
    return False


def fix_days(sev):
    return 7 if sev >= 90 else 30 if sev >= 70 else 90 if sev >= 40 else 180


class Svc:
    def __init__(self, app_dir, data_dir):
        self.app_dir, self.data_dir = app_dir, data_dir
        self.proc = None
        self.port = None
        self._c = None

    def start(self):
        s = socket.socket(); s.bind(("127.0.0.1", 0)); self.port = s.getsockname()[1]; s.close()
        env = dict(os.environ, PORT=str(self.port), DATA_DIR=self.data_dir)
        self.proc = subprocess.Popen([sys.executable, "-B", "-m", "app"], cwd=self.app_dir, env=env,
                                     stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        for _ in range(200):
            try:
                if self.req("GET", "/health")[0] == 200:
                    return
            except Exception:
                pass
            time.sleep(0.05)
        raise RuntimeError("service did not become healthy")

    def kill(self):
        self._c = None
        self.proc.kill(); self.proc.wait()

    def req(self, method, path, body=None, token=None, key=None, raw=None):
        import http.client
        data = raw if raw is not None else (json.dumps(body).encode() if body is not None else None)
        h = {}
        if token: h["Authorization"] = "Bearer " + token
        if key: h["Idempotency-Key"] = key
        if data is not None: h["Content-Type"] = "application/json"
        for attempt in range(3):
            c = getattr(self, "_c", None)
            if c is None:
                c = self._c = http.client.HTTPConnection("127.0.0.1", self.port, timeout=30)
            try:
                c.request(method, path, body=data, headers=h)
                r = c.getresponse(); b = r.read()
                if r.getheader("Connection", "").lower() == "close": c.close(); self._c = None
                return r.status, b
            except (OSError, http.client.HTTPException):
                try: c.close()
                except Exception: pass
                self._c = None
                if attempt == 2: raise
        raise RuntimeError


class Model:
    def __init__(self):
        self.reqs = []  # (seq, day)
        self.seq = 0
        self.highest = 0
        self.releases = set()
        self.adv = {}
        self.scans = {d: [] for d in DEPS}
        self.changes = {d: [] for d in DEPS}
        self.accepts = []
        self.plans = set()

    def accept(self, day):
        self.seq += 1
        self.reqs.append((self.seq, day))
        self.highest = max(self.highest, day)
        return self.seq

    def cutoff(self, known):
        if known is None: return 10 ** 9
        for s, d in self.reqs:
            if d > known: return s
        return 10 ** 9

    def compute(self, as_of, known):
        cut = self.cutoff(known)
        d = self.highest if as_of is None else as_of
        rows = []
        for dep in sorted(DEPS):
            scans = sorted((s for s in self.scans[dep] if s[1] < cut and s[0] <= d), key=lambda s: (s[0], s[1]))
            crit = DEPS[dep][1]
            for c in sorted((c for c in self.changes[dep] if c[1] < cut and c[0] <= d)):
                crit = c[2]
            for aid in sorted(self.adv):
                a = self.adv[aid]
                if a["pub"][1] >= cut or a["pub"][0] > d: continue
                ev = [(s[0], s[1], "scan", s[2]) for s in scans]
                ev.append((a["pub"][0], a["pub"][1], "pub", None))
                for am in a["amends"]:
                    if am[1] < cut and am[0] <= d: ev.append((am[0], am[1], "amend", am))
                w = a["wd"]
                if w and w[1] < cut and w[0] <= d: ev.append((w[0], w[1], "wd", None))
                ev.sort(key=lambda e: (e[0], e[1]))
                pk, rng, sev = {}, a["ranges0"], a["sev0"]
                pub = wd = False
                start = None
                holds = False
                for (eday, _s, kind, pay) in ev:
                    if kind == "scan": pk = pay
                    elif kind == "pub": pub = True
                    elif kind == "amend":
                        if pay[2] is not None: rng = pay[2]
                        if pay[3] is not None: sev = pay[3]
                    elif kind == "wd": wd = True
                    h = pub and not wd and a["pkg"] in pk and in_ranges(pk[a["pkg"]], rng)
                    if h and not holds: start = eday
                    holds = h
                if not holds: continue
                ed = None
                if a["flag"] and a["flag"][0] < cut: ed = a["flag"][1]
                acc = [x[4] for x in self.accepts if x[0] < cut and x[1] == dep and x[2] == aid and x[3] <= d <= x[4]]
                au = max(acc) if acc else None
                fb = start + fix_days(sev)
                expl = ed is not None and ed <= d
                over = d > fb and au is None
                w_ = 0 if au is not None else crit * sev * (10 if expl else 1) * (5 if d > fb else 1)
                rows.append({"deployment_id": dep, "advisory_id": aid, "package": a["pkg"], "version": pk[a["pkg"]],
                             "via": [a["pkg"]], "opened_day": start, "fix_by": fb, "exploited": expl,
                             "overdue": over, "accepted_until": au, "_w": w_})
        summ = {"day": d, "open_exposures": len(rows), "overdue": sum(r["overdue"] for r in rows),
                "exploited_open": sum(r["exploited"] for r in rows), "risk": sum(r["_w"] for r in rows)}
        for r in rows: del r["_w"]
        return rows, summ


class Fail(Exception):
    pass


class Run:
    def __init__(self, args):
        self.a = args
        self.rnd = random.Random(args.seed)
        self.tmp = tempfile.mkdtemp(prefix="verifier-oracle-%d-" % args.seed, dir=args.scratch)
        self.svc = Svc(args.app_dir, os.path.join(self.tmp, "data"))
        self.m = Model()
        self.errors = []
        self.log = []  # (method, path, body_bytes, token, key, status, resp)
        self.frozen = {}  # (as_of, known) -> raw bodies
        self.k1 = []  # (K, live_exp, live_sum)
        self.n = 0
        self.checks = 0

    def err(self, msg):
        self.errors.append(msg)
        if len(self.errors) <= 25: print("MISMATCH:", msg)

    def reset(self):
        body = {"teams": [{"team_id": t, "token": k} for t, k in TEAMS.items()],
                "deployments": [{"deployment_id": d, "team_id": v[0], "criticality": v[1], "windows": [0, 1, 2, 3, 4, 5, 6]} for d, v in DEPS.items()],
                "feed_token": FEED, "scanner_token": SCAN, "ops_token": OPS}
        st, _ = self.svc.req("POST", "/_test/reset", body)
        assert st == 204, st

    def post(self, path, body, token, expect, what):
        self.n += 1
        key = "k%d-%d" % (self.a.seed, self.n)
        raw = json.dumps(body).encode()
        st, resp = self.svc.req("POST", path, token=token, key=key, raw=raw)
        self.log.append(("POST", path, raw, token, key, st, resp))
        if st != expect:
            self.err("%s %s %s: expected %s got %s %s" % (what, path, body, expect, st, resp[:150]))
        return st, resp

    def k1_capture_if_raising(self, day):
        if day > self.m.highest:
            K = self.m.highest
            e = self.svc.req("GET", "/exposures?limit=500", token=OPS)[1]
            s = self.svc.req("GET", "/summary", token=OPS)[1]
            self.k1.append((K, e, s))

    def step(self):
        m, r = self.m, self.rnd
        hi = m.highest
        cd = hi + (r.choice([0, 0, 1, 1, 2, 3]))
        kind = r.choices(["scan", "late", "pub", "amend", "wd", "flag", "change", "acc", "plan", "release", "stale", "toolate"],
                         [28, 14, 7, 9, 3, 7, 4, 16, 4, 3, 2, 2])[0]
        if kind == "release":
            p, v = r.choice(PKGS), r.choice(VERS)
            if (p, v) in m.releases: return
            self.k1_capture_if_raising(cd)
            self.post("/releases", {"package": p, "version": v, "day": cd}, FEED, 201, "release")
            m.accept(cd); m.releases.add((p, v))
        elif kind in ("scan", "late", "toolate"):
            dep = r.choice(sorted(DEPS))
            day = cd
            exp = 200
            if kind == "late" and hi > 0: day = max(0, hi - r.randint(0, 14))
            if kind == "toolate":
                if hi < 15: return
                day = hi - 15 - r.randint(0, 2); day = max(day, 0)
                if day >= hi - 14: return
                exp = 409
            pk = {}
            for p in PKGS:
                vs = [v for v in VERS if (p, v) in m.releases]
                if vs and r.random() < 0.6: pk[p] = r.choice(vs)
            if exp == 200: self.k1_capture_if_raising(day)
            body = {"day": day, "packages": [{"package": p, "version": v} for p, v in pk.items()]}
            st, _ = self.post("/deployments/%s/scans" % dep, body, SCAN, exp, kind)
            if exp == 200 and st == 200:
                s = m.accept(day); m.scans[dep].append((day, s, pk))
        elif kind == "pub":
            p = r.choice(PKGS)
            aid = "A%d" % (len(m.adv) + 1)
            rngs = self.rand_ranges()
            sev = r.choice([10, 45, 72, 85, 90, 99])
            self.k1_capture_if_raising(cd)
            st, _ = self.post("/advisories", {"advisory_id": aid, "package": p, "ranges": rngs, "severity": sev, "likelihood": 100, "day": cd}, FEED, 201, "pub")
            if st == 201:
                s = m.accept(cd)
                m.adv[aid] = {"pkg": p, "ranges0": rngs, "sev0": sev, "pub": (cd, s), "amends": [], "wd": None, "flag": None}
        elif kind in ("amend", "wd", "flag") and m.adv:
            aid = r.choice(sorted(m.adv)); a = m.adv[aid]
            if kind == "amend":
                body = {"day": cd}
                rn = sv = None
                if r.random() < 0.7: rn = self.rand_ranges(); body["ranges"] = rn
                if r.random() < 0.6 or rn is None: sv = r.choice([5, 50, 75, 95]); body["severity"] = sv
                exp = 409 if a["wd"] else 200
                if exp == 200: self.k1_capture_if_raising(cd)
                st, _ = self.post("/advisories/%s/amendments" % aid, body, FEED, exp, "amend")
                if st == 200:
                    s = m.accept(cd); a["amends"].append((cd, s, rn, sv))
            elif kind == "wd":
                exp = 409 if a["wd"] else 200
                if exp == 200: self.k1_capture_if_raising(cd)
                st, _ = self.post("/advisories/%s/withdrawal" % aid, {"day": cd}, FEED, exp, "withdraw")
                if st == 200:
                    s = m.accept(cd); a["wd"] = (cd, s)
            else:
                body = {"day": cd}
                since = None
                if r.random() < 0.6:
                    since = r.randint(0, cd); body["since"] = since
                if a["wd"]: exp = 409
                elif a["flag"]: exp = 409
                elif since is not None and since < a["pub"][0]: exp = 409
                else: exp = 200
                if exp == 200: self.k1_capture_if_raising(cd)
                st, _ = self.post("/advisories/%s/exploited" % aid, body, FEED, exp, "flag")
                if st == 200:
                    s = m.accept(cd); a["flag"] = (s, since if since is not None else cd)
        elif kind == "change":
            dep = r.choice(sorted(DEPS)); c = r.randint(1, 5)
            self.k1_capture_if_raising(cd)
            st, _ = self.post("/deployments/%s/changes" % dep, {"day": cd, "criticality": c}, OPS, 200, "change")
            if st == 200:
                s = m.accept(cd); m.changes[dep].append((cd, s, c))
        elif kind == "acc":
            dep = r.choice(sorted(DEPS)); aid = r.choice(sorted(m.adv)) if m.adv else "NOPE"
            rows, _s = m.compute(None, None)
            if rows and r.random() < 0.8:
                pick = r.choice(rows); dep, aid = pick["deployment_id"], pick["advisory_id"]
            exposed = any(x["deployment_id"] == dep and x["advisory_id"] == aid for x in rows)
            until = cd + r.choice([0, 1, 3, 10, 40])
            exp = 201 if exposed else 409
            if exp == 201: self.k1_capture_if_raising(cd)
            st, _ = self.post("/acceptances", {"deployment_id": dep, "advisory_id": aid, "until": until, "day": cd}, OPS, exp, "acceptance")
            if st == 201:
                s = m.accept(cd); m.accepts.append((s, dep, aid, cd, until))
        elif kind == "plan":
            day = cd
            if day in m.plans: return
            self.k1_capture_if_raising(day)
            st, _ = self.post("/plans", {"day": day, "slots": r.choice([0, 2, 5])}, OPS, 201, "plan")
            if st == 201:
                m.accept(day); m.plans.add(day)
        elif kind == "stale" and hi > 0:
            day = hi - 1
            dep = r.choice(sorted(DEPS))
            self.post("/deployments/%s/changes" % dep, {"day": day, "criticality": 2}, OPS, 409, "stale change")

    def rand_ranges(self):
        r = self.rnd
        out = []
        for _ in range(r.randint(1, 2)):
            i = r.choice([None] + VERS[:-1]); f = r.choice([None] + VERS)
            if i is not None and f is not None and vt(i) >= vt(f): f = None
            out.append({"introduced": i, "fixed": f})
        return out

    def get_pair(self, as_of, known):
        q = "limit=500"
        if as_of is not None: q += "&as_of=%d" % as_of
        if known is not None: q += "&known=%d" % known
        sq = q.replace("limit=500&", "").replace("limit=500", "")
        e = self.svc.req("GET", "/exposures?" + q, token=OPS)
        s = self.svc.req("GET", "/summary" + ("?" + sq if sq else ""), token=OPS)
        return e, s

    def compare(self, as_of, known, record=False):
        self.checks += 1
        (es, eb), (ss, sb) = self.get_pair(as_of, known)
        rows, summ = self.m.compute(as_of, known)
        tag = "as_of=%s known=%s hi=%d" % (as_of, known, self.m.highest)
        if es != 200 or ss != 200:
            self.err("%s status %s/%s %s %s" % (tag, es, ss, eb[:100], sb[:100])); return
        got = json.loads(eb)["exposures"]
        keys = ["deployment_id", "advisory_id", "package", "version", "via", "opened_day", "fix_by", "exploited", "overdue", "accepted_until"]
        g = [{k: x.get(k, "<MISSING>") for k in keys} for x in got]
        if g != rows:
            gs = {(x["deployment_id"], x["advisory_id"]): x for x in g}
            ws = {(x["deployment_id"], x["advisory_id"]): x for x in rows}
            diffs = [(k, ws.get(k), gs.get(k)) for k in sorted(set(gs) | set(ws)) if gs.get(k) != ws.get(k)][:2]
            self.err("%s exposures differ (model %d rows, svc %d): %s" % (tag, len(rows), len(g), diffs))
        gsum = json.loads(sb)
        if gsum != summ: self.err("%s summary model=%s svc=%s" % (tag, summ, gsum))
        if record and known is not None and known < self.m.highest:
            self.frozen.setdefault((as_of, known), (eb, sb))
        elif known is not None and known < self.m.highest:
            old = self.frozen.get((as_of, known))
            if old and old != (eb, sb): self.err("K2 %s known view changed" % tag)

    def full_check(self, sample=None):
        hi = self.m.highest
        pairs = [(None, None), (hi, None), (None, hi) if False else (hi, hi)]
        for a in range(hi + 1):
            for k in range(a, hi + 1): pairs.append((a, k))
        if sample and len(pairs) > sample: pairs = self.rnd.sample(pairs, sample) + pairs[:3]
        for a, k in pairs: self.compare(a, k, record=(k is not None and k < hi))
        # K3
        e1 = self.get_pair(None, None); e2 = self.get_pair(hi, hi)
        if e1 != e2: self.err("K3 live != as_of=known=highest (hi=%d)" % hi)
        # query validation
        for q in ("known=1", "as_of=0&known=%d" % (hi + 1), "as_of=%d&known=%d" % (min(1, hi), -1), "as_of=0&known=x", "as_of=0&known=1.5", "as_of=0&known="):
            st, _ = self.svc.req("GET", "/exposures?" + q, token=OPS)
            if st != 422 and not (q == "known=1"): self.err("validation %s -> %s" % (q, st))
            if q == "known=1" and st != 422: self.err("known without as_of -> %s" % st)
        st, _ = self.svc.req("GET", "/summary?known=0", token=OPS)
        if st != 422: self.err("summary known without as_of -> %s" % st)

    def check_k1(self):
        for K, e, s in self.k1:
            (es, eb), (ss, sb) = self.get_pair(K, K)
            if eb != e or sb != s: self.err("K1 live capture at K=%d != as_of=K&known=K" % K)

    def replay(self, n=20):
        for rec in self.rnd.sample(self.log, min(n, len(self.log))):
            meth, path, raw, tok, key, st, resp = rec
            st2, resp2 = self.svc.req(meth, path, token=tok, key=key, raw=raw)
            if (st2, resp2) != (st, resp): self.err("replay differs %s %s: %s %s vs %s %s" % (path, key, st, resp[:80], st2, resp2[:80]))

    def run(self):
        try:
            self.svc.start(); self.reset()
            for i in range(self.a.steps):
                self.step()
                if i % 25 == 24: self.full_check(sample=40)
            self.full_check()
            self.check_k1()
            self.replay()
            # durability: snapshot, kill -9, restart
            before = {p: self.get_pair(*p) for p in [(None, None), (self.m.highest, None)] + list(self.frozen)}
            self.svc.kill(); self.svc.start()
            for p, v in before.items():
                if self.get_pair(*p) != v: self.err("kill -9 changed answer for %s" % (p,))
            self.replay(); self.full_check(sample=60); self.check_k1()
            # export -> reset -> import
            st, doc = self.svc.req("GET", "/_test/export", token=OPS)
            if st != 200: self.err("export %s" % st)
            self.reset()
            st, _ = self.svc.req("POST", "/_test/import", raw=doc)
            if st != 204: self.err("import %s" % st)
            for p, v in before.items():
                if self.get_pair(*p) != v: self.err("export/import changed answer for %s" % (p,))
            self.replay(); self.full_check(sample=60); self.check_k1()
            # continue after import
            for _ in range(60): self.step()
            self.full_check(sample=60)
        finally:
            try: self.svc.kill()
            except Exception: pass
            shutil.rmtree(self.tmp, ignore_errors=True)
        m = self.m
        late = sum(1 for d in DEPS for sc in m.scans[d] if sc[0] < max([x[0] for x in m.scans[d] if x[1] < sc[1]] or [0]))
        rows, _s = m.compute(None, None)
        print("coverage: late_scans=%d amends=%d withdrawals=%d flags=%d since_flags=%d acceptances=%d plans=%d live_rows=%d accepted_rows=%d" % (
            late, sum(len(a["amends"]) for a in m.adv.values()), sum(1 for a in m.adv.values() if a["wd"]),
            sum(1 for a in m.adv.values() if a["flag"]), sum(1 for a in m.adv.values() if a["flag"] and a["flag"][1] is not None),
            len(m.accepts), len(m.plans), len(rows), sum(1 for r in rows if r["accepted_until"] is not None)))
        print("seed=%d steps=%d accepted=%d highest=%d advisories=%d comparisons=%d mismatches=%d" %
              (self.a.seed, self.a.steps, self.m.seq, self.m.highest, len(self.m.adv), self.checks, len(self.errors)))
        return not self.errors


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--app-dir", required=True)
    ap.add_argument("--seed", type=int, default=1)
    ap.add_argument("--seeds", type=int, default=1)
    ap.add_argument("--steps", type=int, default=300)
    ap.add_argument("--scratch", default=tempfile.gettempdir())
    a = ap.parse_args()
    ok = True
    for i in range(a.seeds):
        a.seed = a.seed + (1 if i else 0)
        ok &= Run(a).run()
    sys.exit(0 if ok else 1)
