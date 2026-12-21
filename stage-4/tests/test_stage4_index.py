"""The exposure index (State.open_dep: sorted events + checkpoints, patched for dropped late
scans) against a plain walk over every interval, through random histories: live and late scans,
publications, amendments, withdrawals, with the index kept up to date incrementally."""
import json
import os
import random
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))

from app import state as S            # noqa: E402
from app.service import Service        # noqa: E402


def brute_open(hist, advs, day):
    out = {}
    for aid, ivs in hist.items():
        for o, c in ivs:
            if o <= day and (c is None or c > day):
                out[advs[aid].ix] = o
                break
    return out


class IndexTest(unittest.TestCase):
    def run_history(self, seed, steps):
        rnd = random.Random(seed)
        svc = Service(tempfile.mkdtemp(prefix="idx-"))
        svc.load()
        svc.state.live = True
        n = [0]

        def call(method, path, who, body=None):
            n[0] += 1
            hdr = {"Authorization": "Bearer " + who, "Idempotency-Key": "k%d" % n[0]}
            return svc.handle(method, path, hdr, json.dumps(body).encode() if body is not None else b"")

        deps = [{"deployment_id": "d%02d" % i, "team_id": "t%d" % (i % 3), "criticality": 2,
                 "windows": [0, 1, 2, 3, 4, 5, 6]} for i in range(12)]
        teams = [{"team_id": "t%d" % i, "token": "tt%d" % i} for i in range(3)]
        svc.handle("POST", "/_test/reset", {}, json.dumps({
            "teams": teams, "deployments": deps, "feed_token": "F", "scanner_token": "S",
            "ops_token": "O"}).encode())
        svc.state.live = True
        pkgs = ["p%d" % i for i in range(6)]
        vers = ["1.%d.0" % i for i in range(8)]
        for p in pkgs:
            for v in vers:
                call("POST", "/releases", "F", {"package": p, "version": v, "day": 0})
        nadv = [0]
        day = 0

        def publish():
            p = rnd.choice(pkgs)
            i = rnd.randrange(0, 6)
            call("POST", "/advisories", "F", {
                "advisory_id": "A%03d" % nadv[0], "package": p, "severity": rnd.choice([20, 55, 95]),
                "likelihood": 100, "day": day,
                "ranges": [{"introduced": "1.%d.0" % i, "fixed": "1.%d.0" % (i + rnd.randint(1, 2))}]})
            nadv[0] += 1

        for _ in range(4):
            publish()
        for step in range(steps):
            r = rnd.random()
            if r < 0.15:
                day += 1
            d = rnd.choice(deps)["deployment_id"]
            body = {"packages": [{"package": p, "version": rnd.choice(vers)}
                                 for p in rnd.sample(pkgs, rnd.randint(1, 6))]}
            if r < 0.55:
                body["day"] = day
                call("POST", "/deployments/%s/scans" % d, "S", body)
            elif r < 0.72 and day > 0:
                body["day"] = max(0, day - rnd.randint(1, 8))
                call("POST", "/deployments/%s/scans" % d, "S", body)
            elif r < 0.8:
                publish()
            elif r < 0.9 and nadv[0]:
                call("POST", "/advisories/A%03d/amendments" % rnd.randrange(nadv[0]), "F", {
                    "day": day, "ranges": [{"introduced": "1.%d.0" % rnd.randrange(0, 5),
                                            "fixed": "1.%d.0" % rnd.randrange(5, 8)}]})
            elif r < 0.93 and nadv[0]:
                call("POST", "/advisories/A%03d/withdrawal" % rnd.randrange(nadv[0]), "F", {"day": day})
            if step % 10 == 9:
                self.check(svc.state)
        self.check(svc.state)
        self.check_day_free(svc.state)
        self.assertTrue(svc.state.late and sum(len(v) for v in svc.state.ev.values()) > 50)
        return svc

    def check(self, st):
        for dep_id in st.dep_order:
            for D in range(0, st.highest + 1):
                got = st.open_dep(dep_id, D)
                self.assertEqual(got, brute_open(st.hist[dep_id], st.advisories, D), (dep_id, D))
            # the late scans that were accepted: leaving them out, derived without any shortcut
            dep = st.deployments[dep_id]
            late = [x for x in dep.snaps if x.day < x.hw]
            for k in range(1, 1 << min(len(late), 3)):
                excl = frozenset(late[i].seq for i in range(min(len(late), 3)) if k >> i & 1)
                kept = [x for x in dep.snaps if x.seq not in excl]
                alt = {}
                pk = set()
                for x in dep.snaps:
                    pk.update(x.packages)
                for pkg in pk:
                    segs = S.build_segs(kept, pkg)
                    for aid in st.adv_by_pkg.get(pkg, ()):
                        ivs = S.pair_intervals(segs, st.advisories[aid].cover)
                        if ivs:
                            alt[aid] = ivs
                for D in range(0, st.highest + 1):
                    self.assertEqual(st.open_dep(dep_id, D, excl),
                                     brute_open(alt, st.advisories, D), (dep_id, D, sorted(excl)))

    def check_day_free(self, st):
        """Leaving out the late scans of days after the day read changes nothing about it."""
        for dep_id in st.dep_order:
            late = [x for x in st.deployments[dep_id].snaps if x.day < x.hw]
            if not late:
                continue
            full = frozenset(x.seq for x in late)
            for D in range(0, st.highest + 1):
                upto = frozenset(x.seq for x in late if x.day <= D)
                if upto:
                    self.assertEqual(st.open_dep(dep_id, D, full), st.open_dep(dep_id, D, upto),
                                     (dep_id, D))

    def test_random_histories(self):
        for seed in range(1, 4):
            self.run_history(seed, 160)

    def test_small_checkpoint_step(self):
        old = S.EV_STEP
        S.EV_STEP = 4
        try:
            self.run_history(9, 140)
        finally:
            S.EV_STEP = old


if __name__ == "__main__":
    unittest.main()
