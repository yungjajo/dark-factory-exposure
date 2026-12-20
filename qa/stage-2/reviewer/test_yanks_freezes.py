"""R9 (yanks) and R10 (freezes) contract checks. (stage-2.md "Yanked releases", "Freezes")"""
import unittest

from lib import *


class TestYanks(unittest.TestCase):
    def setUp(self):
        reset()
        self.assertEqual(release("libz", "2.0", 0, eco="heron").status, 201)
        self.assertEqual(release("libz", "1.0.0", 0).status, 201)

    def test_happy_path_spec_example(self):
        r = post("/yanks", {"ecosystem": "heron", "package": "libz", "version": "2.0.0", "day": 9}, FEED)
        self.assertEqual((r.status, r.body), (200, {"yank": {"ecosystem": "heron", "package": "libz", "version": "2.0", "day": 9}}))

    def test_default_ecosystem_and_explicit_plain(self):
        r = yank("libz", "1.0.0", 1)
        self.assertEqual(r.body, {"yank": {"ecosystem": "plain", "package": "libz", "version": "1.0.0", "day": 1}})
        r = yank("libz", "1.0.0", 1, eco="plain")
        self.assertEqual((r.status, r.code), (409, "already_yanked"))

    def test_unknown_release_and_already_yanked(self):
        for kw in ({"version": "9.9.9"}, {"package": "nope"}):
            body = {"package": "libz", "version": "1.0.0", "day": 1}
            body.update(kw)
            r = post("/yanks", body, FEED)
            self.assertEqual((r.status, r.code), (409, "unknown_release"), r)
        # same package name, different ecosystem
        r = yank("libz", "2.0.0", 1)  # heron libz 2.0 exists, plain libz 2.0.0 does not
        self.assertEqual((r.status, r.code), (409, "unknown_release"))
        r = yank("libz", "1.0.0", 1, eco="wren")
        self.assertEqual((r.status, r.code), (409, "unknown_release"))
        self.assertEqual(yank("libz", "2.0", 2, eco="heron").status, 200)
        r = yank("libz", "2.0.0", 3, eco="heron")
        self.assertEqual((r.status, r.code), (409, "already_yanked"))
        # the other ecosystem's libz is unaffected
        self.assertEqual(yank("libz", "1.0.0", 3).status, 200)

    def test_auth_matrix(self):
        b = {"package": "libz", "version": "1.0.0", "day": 1}
        self.assertEqual(call("POST", "/yanks", b, key="k1").status, 401)
        self.assertEqual(call("POST", "/yanks", b, token="nope", key="k1").status, 401)
        for tok in (SCAN, OPS, T1):
            r = call("POST", "/yanks", b, token=tok, key="k2")
            self.assertEqual((r.status, r.code), (403, "forbidden"), tok)
        # 403 before body validation
        r = call("POST", "/yanks", {"bogus": 1}, token=OPS, key="k3")
        self.assertEqual(r.status, 403)
        self.assertEqual(call("POST", "/yanks", {"bogus": 1}, token=FEED, key="k3").status, 422)

    def test_validation(self):
        base = {"package": "libz", "version": "1.0.0", "day": 1}
        bad = [{}, {**base, "extra": 1}, {**base, "day": -1}, {**base, "day": "1"}, {**base, "day": True},
               {**base, "day": 1.5}, {**base, "package": "Bad Name"}, {**base, "package": 5},
               {**base, "version": "1.0"}, {**base, "version": None}, {**base, "ecosystem": "npm"}]
        for k in ("package", "version", "day"):
            b = dict(base)
            del b[k]
            bad.append(b)
        for b in bad:
            r = post("/yanks", b, FEED)
            self.assertEqual((r.status, r.code), (422, "validation_failed"), b)
        r = call("POST", "/yanks", raw_body="{nope", token=FEED, key="k9")
        self.assertEqual(r.status, 422)
        self.assertEqual(summary().body["day"], 0)  # refused requests do not move the day

    def test_idempotency_key_required_and_replay(self):
        b = {"package": "libz", "version": "1.0.0", "day": 1}
        for h in (None, "", "x" * 201):
            r = call("POST", "/yanks", b, token=FEED, key=h)
            self.assertEqual((r.status, r.code), (422, "validation_failed"), h)
        r1 = call("POST", "/yanks", b, token=FEED, key="y1")
        self.assertEqual(r1.status, 200)
        r2 = call("POST", "/yanks", b, token=FEED, key="y1")
        self.assertEqual((r2.status, r2.raw), (200, r1.raw))
        r3 = call("POST", "/yanks", {**b, "version": "1.0.1"}, token=FEED, key="y1")
        self.assertEqual((r3.status, r3.code), (409, "idempotency_key_reuse"))
        r4 = call("POST", "/releases", {"package": "x", "version": "1.0.0", "day": 1}, token=FEED, key="y1")
        self.assertEqual((r4.status, r4.code), (409, "idempotency_key_reuse"))
        # a refusal is also replayed, even after state would now allow it
        rr = call("POST", "/yanks", {"package": "later", "version": "1.0.0", "day": 2}, token=FEED, key="y2")
        self.assertEqual(rr.code, "unknown_release")
        self.assertEqual(release("later", "1.0.0", 2).status, 201)
        rr2 = call("POST", "/yanks", {"package": "later", "version": "1.0.0", "day": 2}, token=FEED, key="y2")
        self.assertEqual((rr2.status, rr2.raw), (rr.status, rr.raw))
        # replay recognised before stale_time
        self.assertEqual(release("moveon", "1.0.0", 20).status, 201)
        r5 = call("POST", "/yanks", b, token=FEED, key="y1")
        self.assertEqual((r5.status, r5.raw), (200, r1.raw))

    def test_stale_time_and_day_rise(self):
        self.assertEqual(release("moveon", "1.0.0", 10).status, 201)
        r = yank("libz", "1.0.0", 9)
        self.assertEqual((r.status, r.code), (409, "stale_time"))
        # stale before state: unknown release with a stale day is stale_time
        r = yank("libz", "7.7.7", 9)
        self.assertEqual((r.status, r.code), (409, "stale_time"))
        # refused yank at a higher day does not raise the day
        self.assertEqual(yank("libz", "7.7.7", 50).code, "unknown_release")
        self.assertEqual(summary().body["day"], 10)
        self.assertEqual(yank("libz", "1.0.0", 10).status, 200)
        self.assertEqual(yank("libz", "2.0", 12, eco="heron").status, 200)
        self.assertEqual(summary().body["day"], 12)
        self.assertEqual(release("late", "1.0.0", 11).code, "stale_time")


class TestFreezes(unittest.TestCase):
    def setUp(self):
        reset()

    def test_spec_example(self):
        r = freeze("d1", 12, 15, 10)
        self.assertEqual((r.status, r.body), (201, {"freeze": {"deployment_id": "d1", "from": 12, "until": 15, "day": 10}}))

    def test_callers(self):
        b = {"deployment_id": "d1", "from": 1, "until": 2, "day": 0}
        self.assertEqual(call("POST", "/freezes", b, key="f").status, 401)
        self.assertEqual(call("POST", "/freezes", b, token="bad", key="f").status, 401)
        for tok in (FEED, SCAN):
            r = call("POST", "/freezes", b, token=tok, key="f")
            self.assertEqual((r.status, r.code), (403, "forbidden"), tok)
        self.assertEqual(call("POST", "/freezes", b, token=T1, key="f1").status, 201)   # own deployment d1
        self.assertEqual(call("POST", "/freezes", b, token=OPS, key="f2").status, 201)  # ops anywhere
        self.assertEqual(call("POST", "/freezes", {**b, "deployment_id": "d3"}, token=OPS, key="f3").status, 201)
        r = call("POST", "/freezes", {**b, "deployment_id": "d3"}, token=T1, key="f4")  # t2's deployment
        self.assertEqual((r.status, r.code), (404, "not_found"))
        r = call("POST", "/freezes", {**b, "deployment_id": "d1"}, token=T2, key="f5")
        self.assertEqual((r.status, r.code), (404, "not_found"))
        for tok in (OPS, T1):
            r = call("POST", "/freezes", {**b, "deployment_id": "nope"}, token=tok, key="f6")
            self.assertEqual((r.status, r.code), (404, "not_found"))

    def test_validation(self):
        good = {"deployment_id": "d1", "from": 5, "until": 6, "day": 5}
        bad = [{}, {**good, "extra": 1}, {**good, "from": 4}, {**good, "until": 4}, {**good, "day": -1},
               {**good, "from": -1}, {**good, "until": -1}, {**good, "day": "5"}, {**good, "from": "5"},
               {**good, "from": 5.5}, {**good, "from": True}, {**good, "until": None}, {**good, "deployment_id": 7},
               {**good, "deployment_id": None}, {**good, "ecosystem": "plain"}]
        for k in good:
            b = dict(good)
            del b[k]
            bad.append(b)
        for b in bad:
            r = post("/freezes", b, OPS)
            self.assertEqual((r.status, r.code), (422, "validation_failed"), b)
        # boundaries: from == day, until == from
        self.assertEqual(post("/freezes", good, OPS).status, 201)
        self.assertEqual(post("/freezes", {**good, "until": 5}, OPS).status, 201)
        self.assertEqual(post("/freezes", {**good, "from": 100000, "until": 100000}, OPS).status, 201)
        # 422 beats 404
        r = post("/freezes", {**good, "deployment_id": "nope", "until": 1}, OPS)
        self.assertEqual(r.status, 422)
        # authorization beats validation
        r = post("/freezes", {}, FEED)
        self.assertEqual(r.status, 403)

    def test_idempotency(self):
        b = {"deployment_id": "d1", "from": 3, "until": 4, "day": 2}
        for h in (None, "", "x" * 201):
            r = call("POST", "/freezes", b, token=OPS, key=h)
            self.assertEqual((r.status, r.code), (422, "validation_failed"), h)
        r1 = call("POST", "/freezes", b, token=OPS, key="fz1")
        r2 = call("POST", "/freezes", b, token=OPS, key="fz1")
        self.assertEqual((r2.status, r2.raw), (r1.status, r1.raw))
        r3 = call("POST", "/freezes", {**b, "until": 9}, token=OPS, key="fz1")
        self.assertEqual((r3.status, r3.code), (409, "idempotency_key_reuse"))
        # keys are scoped to the caller: team 1 can use the same key string for its own request
        r4 = call("POST", "/freezes", {**b, "until": 9}, token=T1, key="fz1")
        self.assertEqual(r4.status, 201)
        self.assertEqual(release("moveon", "1.0.0", 30).status, 201)
        r5 = call("POST", "/freezes", b, token=OPS, key="fz1")
        self.assertEqual((r5.status, r5.raw), (r1.status, r1.raw))  # replay before stale_time

    def test_stale_time_and_day_rise(self):
        self.assertEqual(release("moveon", "1.0.0", 10).status, 201)
        r = freeze("d1", 12, 15, 9)
        self.assertEqual((r.status, r.code), (409, "stale_time"))
        self.assertEqual(freeze("d1", 12, 15, 10).status, 201)
        self.assertEqual(freeze("d1", 40, 41, 30).status, 201)
        self.assertEqual(summary().body["day"], 30)  # a 201 raises the highest accepted day
        self.assertEqual(freeze("d1", 40, 41, 29).code, "stale_time")
        # refused (404) freeze does not raise the day
        self.assertEqual(freeze("nope", 50, 51, 45).code, "not_found")
        self.assertEqual(summary().body["day"], 30)
        self.assertEqual(freeze("d1", 5, 6, 3).code, "stale_time")  # from < day is 422 but stale is checked after body: body first
        # NOTE: previous line: body is valid (from>=day) -> stale_time

    def test_freeze_does_not_change_what_runs(self):
        self.assertEqual(release("p", "1.0.0", 0).status, 201)
        self.assertEqual(scan("d1", 1, [("p", "1.0.0")]).status, 200)
        before = deployment("d1").body
        self.assertEqual(freeze("d1", 2, 9, 2).status, 201)
        self.assertEqual(deployment("d1").body, before)


if __name__ == "__main__":
    unittest.main()
