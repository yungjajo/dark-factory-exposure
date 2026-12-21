"""Stage 4 over HTTP: amendments, withdrawals, `since`, late scans, `known`, acceptances,
failed upgrades and the upgrade from a stage-3 export.  (The read model is checked against a
naive model in test_stage4_model.py.)"""
import http.client
import json
import os
import subprocess
import sys
import tempfile
import time
import unittest

from support import ROOT, Svc, TOK, free_port


def rg(lo, hi):
    return {"introduced": lo, "fixed": hi}


class Case(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.s = Svc().start()

    @classmethod
    def tearDownClass(cls):
        cls.s.stop()

    def setUp(self):
        self.s.reset()
        for v in ("1.0.0", "1.1.0", "1.2.0", "1.3.0", "2.0.0"):
            self.s.release("libz", v, 0)

    def err(self, resp, status, code):
        st, b = resp
        self.assertEqual(st, status, b)
        self.assertEqual(b["error"]["code"], code, b)

    def raw(self, method, path, body, who, key):
        """(status, bytes) of one request."""
        conn = http.client.HTTPConnection("127.0.0.1", self.s.port, timeout=15)
        try:
            h = {"Authorization": "Bearer " + TOK.get(who, who), "Content-Type": "application/json"}
            if key is not None:
                h["Idempotency-Key"] = key
            conn.request(method, path, body=json.dumps(body).encode(), headers=h)
            r = conn.getresponse()
            return r.status, r.read()
        finally:
            conn.close()

    def expo(self, query="", who="ops"):
        st, b = self.s.get(who, "/exposures?limit=500" + query)
        self.assertEqual(st, 200, b)
        return b["exposures"]

    def summ(self, query=""):
        st, b = self.s.get("ops", "/summary" + query)
        self.assertEqual(st, 200, b)
        return b

    def adv(self, aid="A1", ranges=None, sev=75, day=1, pkg="libz"):
        return self.s.advisory(aid, pkg, ranges or [rg("1.0.0", "1.2.0")], sev=sev, day=day)


class TestAmendments(Case):
    def test_auth_and_unknown(self):
        self.adv()
        body = {"day": 2, "severity": 10}
        for path in ("/advisories/A1/amendments", "/advisories/A1/withdrawal"):
            b = body if "amend" in path else {"day": 2}
            self.assertEqual(self.s.call("POST", path, b, key="k")[0], 401)
            for who in ("ops", "scanner", "t1"):
                self.err(self.s.post(who, path, b), 403, "forbidden")
        # an unknown advisory is 404 before the body is looked at
        self.err(self.s.post("feed", "/advisories/ZZ/amendments", {"nonsense": 1}), 404, "not_found")
        self.err(self.s.post("feed", "/advisories/ZZ/withdrawal", {"nonsense": 1}), 404, "not_found")
        self.err(self.s.post("feed", "/advisories/%20/amendments", {"day": 1, "severity": 1}), 404, "not_found")

    def test_amendment_validation(self):
        self.adv()
        good = rg("1.0.0", "1.1.0")
        bad = [
            {}, {"day": 2}, {"severity": 5}, {"ranges": [good]}, {"day": 2, "severity": 5, "x": 1},
            {"day": -1, "severity": 5}, {"day": "2", "severity": 5}, {"day": True, "severity": 5},
            {"day": 2.0, "severity": 5}, {"day": None, "severity": 5}, {"day": 2, "severity": 101},
            {"day": 2, "severity": -1}, {"day": 2, "severity": True}, {"day": 2, "severity": "5"},
            {"day": 2, "severity": None}, {"day": 2, "severity": 5.5}, {"day": 2, "ranges": []},
            {"day": 2, "ranges": None}, {"day": 2, "ranges": good}, {"day": 2, "ranges": [good] * 11},
            {"day": 2, "ranges": [rg("1.1.0", "1.0.0")]}, {"day": 2, "ranges": [rg("1.0.0", "1.0.0")]},
            {"day": 2, "ranges": [rg("1.0", "1.1.0")]}, {"day": 2, "ranges": [{"introduced": "1.0.0"}]},
            {"day": 2, "ranges": [dict(good, extra=1)]}, {"day": 2, "ranges": ["x"]},
            {"day": 2, "ranges": [good], "severity": 5, "likelihood": 5},
        ]
        for b in bad:
            self.err(self.s.post("feed", "/advisories/A1/amendments", b), 422, "validation_failed")
        for b in ({"day": 2, "severity": 5}, {"day": 2, "ranges": [good]}, {"day": 2, "ranges": [good], "severity": 5}):
            st, r = self.s.post("feed", "/advisories/A1/amendments", dict(b))
            self.assertEqual(st, 200, r)
        for b in ({}, {"day": 3, "x": 1}, {"day": -1}, {"day": "3"}, {"day": True}, {"day": None}, []):
            self.err(self.s.post("feed", "/advisories/A1/withdrawal", b), 422, "validation_failed")
        # the key header is required and checked
        self.err(self.s.call("POST", "/advisories/A1/amendments", {"day": 3, "severity": 5}, token=TOK["feed"]),
                 422, "validation_failed")
        self.err(self.s.call("POST", "/advisories/A1/withdrawal", {"day": 3}, token=TOK["feed"], key=""),
                 422, "validation_failed")
        # a range of the advisory's ecosystem
        self.s.post("feed", "/releases", {"ecosystem": "heron", "package": "hz", "version": "1.0", "day": 3})
        st, _ = self.s.post("feed", "/advisories", {"advisory_id": "H1", "ecosystem": "heron", "package": "hz",
                                                    "ranges": [rg("1.0", "2.0")], "severity": 1,
                                                    "likelihood": 1, "day": 3})
        self.assertEqual(st, 201)
        self.err(self.s.post("feed", "/advisories/H1/amendments", {"day": 3, "ranges": [rg("1.0.0-x", "2.0")]}),
                 422, "validation_failed")
        st, r = self.s.post("feed", "/advisories/H1/amendments", {"day": 3, "ranges": [rg("1.0", "3")]})
        self.assertEqual(st, 200, r)

    def test_check_order_and_stale(self):
        self.adv(day=5)
        self.s.post("feed", "/releases", {"package": "other", "version": "1.0.0", "day": 9})
        # stale is judged after the body, before the state
        self.err(self.s.post("feed", "/advisories/A1/amendments", {"day": 4, "severity": 1}), 409, "stale_time")
        self.err(self.s.post("feed", "/advisories/A1/amendments", {"day": 4}), 422, "validation_failed")
        self.err(self.s.post("feed", "/advisories/A1/withdrawal", {"day": 8}), 409, "stale_time")
        self.assertEqual(self.s.post("feed", "/advisories/A1/withdrawal", {"day": 9})[0], 200)
        self.err(self.s.post("feed", "/advisories/A1/withdrawal", {"day": 9}), 409, "withdrawn")
        self.err(self.s.post("feed", "/advisories/A1/withdrawal", {"day": 8}), 409, "stale_time")
        self.err(self.s.post("feed", "/advisories/A1/amendments", {"day": 9, "severity": 1}), 409, "withdrawn")
        self.err(self.s.post("feed", "/advisories/A1/exploited", {"day": 9}), 409, "withdrawn")

    def test_amendment_and_withdrawal_effects(self):
        s = self.s
        self.adv(day=1)
        self.assertEqual(s.get("ops", "/advisories/A1")[1]["advisory"]["amended_day"], None)
        self.assertEqual(s.get("ops", "/advisories/A1")[1]["advisory"]["withdrawn_day"], None)
        s.scan("d1", [("libz", "1.1.0")], 2)
        e = self.expo()
        self.assertEqual([(x["opened_day"], x["fix_by"]) for x in e], [(2, 32)])
        st, b = s.post("feed", "/advisories/A1/amendments", {"day": 5, "ranges": [rg("1.0.0", "1.1.0")]})
        self.assertEqual(st, 200)
        self.assertEqual(b["advisory"]["ranges"], [rg("1.0.0", "1.1.0")])
        self.assertEqual((b["advisory"]["severity"], b["advisory"]["amended_day"], b["advisory"]["withdrawn_day"]),
                         (75, 5, None))
        self.assertEqual(s.get("ops", "/advisories/A1")[1], b)
        self.assertEqual(self.expo(), [])
        self.assertEqual(self.expo("&as_of=4")[0]["opened_day"], 2)
        self.assertEqual(self.expo("&as_of=5"), [])
        self.assertEqual(self.summ("?as_of=4")["open_exposures"], 1)
        # widened again: a new exposure
        st, b = s.post("feed", "/advisories/A1/amendments", {"day": 8, "ranges": [rg("1.0.0", "1.3.0")]})
        self.assertEqual((b["advisory"]["ranges"], b["advisory"]["amended_day"]), ([rg("1.0.0", "1.3.0")], 8))
        e = self.expo()
        self.assertEqual([(x["opened_day"], x["fix_by"], x["overdue"]) for x in e], [(8, 38, False)])
        self.assertEqual(self.expo("&as_of=6"), [])
        # a severity keeps the ranges, and moves fix_by for the days at and after it
        st, b = s.post("feed", "/advisories/A1/amendments", {"day": 12, "severity": 95})
        self.assertEqual((b["advisory"]["severity"], b["advisory"]["ranges"]), (95, [rg("1.0.0", "1.3.0")]))
        self.assertEqual([(x["opened_day"], x["fix_by"]) for x in self.expo()], [(8, 15)])
        self.assertEqual([(x["opened_day"], x["fix_by"]) for x in self.expo("&as_of=11")], [(8, 38)])
        self.assertEqual([(x["opened_day"], x["fix_by"]) for x in self.expo("&as_of=12")], [(8, 15)])
        self.assertEqual(self.summ()["risk"], 3 * 95)
        self.assertEqual(self.summ("?as_of=11")["risk"], 3 * 75)
        # an amendment with the same values still counts as one
        st, b = s.post("feed", "/advisories/A1/amendments", {"day": 13, "severity": 95})
        self.assertEqual((st, b["advisory"]["amended_day"]), (200, 13))
        # the overdue day moves with the new severity
        s.scan("d2", [("libz", "1.0.0")], 14)
        self.assertEqual({x["deployment_id"]: (x["fix_by"], x["overdue"]) for x in self.expo()},
                         {"d1": (15, False), "d2": (21, False)})
        s.scan("d2", [("libz", "1.0.0")], 16)
        self.assertEqual({x["deployment_id"]: x["overdue"] for x in self.expo()}, {"d1": True, "d2": False})
        # withdrawn: nothing is exposed any more, the record keeps its values
        st, b = s.post("feed", "/advisories/A1/withdrawal", {"day": 17})
        self.assertEqual(st, 200)
        self.assertEqual((b["advisory"]["withdrawn_day"], b["advisory"]["amended_day"],
                          b["advisory"]["severity"]), (17, 13, 95))
        self.assertEqual(self.expo(), [])
        self.assertEqual(len(self.expo("&as_of=16")), 2)
        self.assertEqual(self.summ()["open_exposures"], 0)
        self.assertEqual(s.get("ops", "/advisories/A1")[1], b)
        # a scan that would be exposed does not open one
        s.scan("d1", [("libz", "1.0.0")], 18)
        self.assertEqual(self.expo(), [])

    def test_amendment_to_a_package_nobody_runs_and_late_publication(self):
        s = self.s
        s.scan("d1", [("libz", "1.1.0")], 3)
        self.adv(ranges=[rg("1.2.0", None)], day=5)
        self.assertEqual(self.expo(), [])
        s.post("feed", "/advisories/A1/amendments", {"day": 6, "ranges": [rg(None, "1.2.0")]})
        self.assertEqual([(x["opened_day"]) for x in self.expo()], [6])

    def test_replay_is_byte_identical(self):
        self.adv()
        a = self.raw("POST", "/advisories/A1/amendments", {"day": 2, "severity": 5}, "feed", "same")
        self.assertEqual(a[0], 200)
        self.assertEqual(self.raw("POST", "/advisories/A1/amendments", {"day": 2, "severity": 5}, "feed", "same"), a)
        self.err(self.s.call("POST", "/advisories/A1/amendments", {"day": 2, "severity": 6}, token=TOK["feed"],
                             key="same"), 409, "idempotency_key_reuse")
        self.err(self.s.call("POST", "/advisories/A1/withdrawal", {"day": 2}, token=TOK["feed"], key="same"),
                 409, "idempotency_key_reuse")
        w = self.raw("POST", "/advisories/A1/withdrawal", {"day": 3}, "feed", "w1")
        self.assertEqual(w[0], 200)
        refused = self.raw("POST", "/advisories/A1/withdrawal", {"day": 4}, "feed", "w2")
        self.assertEqual(refused[0], 409)
        self.assertEqual(self.raw("POST", "/advisories/A1/withdrawal", {"day": 3}, "feed", "w1"), w)
        self.assertEqual(self.raw("POST", "/advisories/A1/withdrawal", {"day": 4}, "feed", "w2"), refused)
        self.s.restart()
        self.assertEqual(self.raw("POST", "/advisories/A1/amendments", {"day": 2, "severity": 5}, "feed", "same"), a)
        self.assertEqual(self.raw("POST", "/advisories/A1/withdrawal", {"day": 3}, "feed", "w1"), w)
        self.assertEqual(self.raw("POST", "/advisories/A1/withdrawal", {"day": 4}, "feed", "w2"), refused)
        self.assertEqual(self.s.get("ops", "/advisories/A1")[1]["advisory"]["withdrawn_day"], 3)


class TestSince(Case):
    def test_validation_and_409(self):
        s = self.s
        self.adv(day=5)
        s.post("feed", "/releases", {"package": "other", "version": "1.0.0", "day": 20})
        for since in (-1, 21, True, False, "3", None, 3.0, [3], {"a": 1}):
            self.err(s.post("feed", "/advisories/A1/exploited", {"day": 20, "since": since}), 422,
                     "validation_failed")
        self.err(s.post("feed", "/advisories/A1/exploited", {"day": 20, "since": 4}), 409, "before_publication")
        self.err(s.post("feed", "/advisories/A1/exploited", {"day": 20, "since": 3, "x": 1}), 422, "validation_failed")
        st, b = s.post("feed", "/advisories/A1/exploited", {"day": 20, "since": 5})
        self.assertEqual((st, b["advisory"]["exploited_day"]), (200, 5))
        self.assertEqual(s.get("ops", "/advisories/A1")[1]["advisory"]["exploited_day"], 5)
        # already flagged wins over before_publication; withdrawn wins over both
        self.err(s.post("feed", "/advisories/A1/exploited", {"day": 20, "since": 1}), 409, "already_exploited")
        self.err(s.post("feed", "/advisories/A1/exploited", {"day": 20}), 409, "already_exploited")
        self.adv("A2", day=20)
        self.assertEqual(s.post("feed", "/advisories/A2/withdrawal", {"day": 21})[0], 200)
        self.err(s.post("feed", "/advisories/A2/exploited", {"day": 21, "since": 1}), 409, "withdrawn")
        # `since` equal to the flag's day and to the publication day are fine
        self.adv("A3", day=21)
        st, b = s.post("feed", "/advisories/A3/exploited", {"day": 21, "since": 21})
        self.assertEqual((st, b["advisory"]["exploited_day"]), (200, 21))
        self.adv("A4", day=22)
        st, b = s.post("feed", "/advisories/A4/exploited", {"day": 22})
        self.assertEqual((st, b["advisory"]["exploited_day"]), (200, 22))

    def test_since_changes_the_past(self):
        s = self.s
        self.adv(sev=75, day=1)
        s.scan("d1", [("libz", "1.1.0")], 2)
        s.post("feed", "/releases", {"package": "other", "version": "1.0.0", "day": 10})
        st, b = s.post("feed", "/advisories/A1/exploited", {"day": 10, "since": 6})
        self.assertEqual(st, 200)
        self.assertEqual([x["exploited"] for x in self.expo("&as_of=5")], [False])
        self.assertEqual([x["exploited"] for x in self.expo("&as_of=6")], [True])
        self.assertEqual(self.summ("?as_of=5"), {"day": 5, "open_exposures": 1, "overdue": 0,
                                                 "exploited_open": 0, "risk": 3 * 75})
        self.assertEqual(self.summ("?as_of=6")["risk"], 3 * 75 * 10)
        self.assertEqual(self.summ("?as_of=6")["exploited_open"], 1)
        self.assertEqual(self.summ()["risk"], 3 * 75 * 10)
        # `known` before the flag does not know it; `known` from its day on does
        self.assertEqual([x["exploited"] for x in self.expo("&as_of=7&known=9")], [False])
        self.assertEqual([x["exploited"] for x in self.expo("&as_of=7&known=10")], [True])
        self.assertEqual([x["exploited"] for x in self.expo("&as_of=7")], [True])


class TestLateScans(Case):
    def test_boundary(self):
        s = self.s
        s.scan("d1", [("libz", "1.0.0")], 20)
        # 14 below the highest day is accepted, 15 below is refused and changes nothing
        self.err(s.post("scanner", "/deployments/d2/scans", {"day": 5, "packages": []}), 409, "stale_time")
        self.assertEqual(s.get("ops", "/deployments/d2")[1]["deployment"]["last_scan_day"], None)
        st, b = s.post("scanner", "/deployments/d2/scans", {"day": 6, "packages": [{"package": "libz", "version": "1.1.0"}]})
        self.assertEqual((st, b["deployment"]["last_scan_day"]), (200, 6))
        self.assertEqual(s.get("ops", "/summary")[1]["day"], 20)
        # other requests keep the rule of section 3
        self.err(s.post("feed", "/releases", {"package": "q", "version": "1.0.0", "day": 19}), 409, "stale_time")
        self.err(s.post("ops", "/deployments/d1/changes", {"day": 19, "criticality": 2}), 409, "stale_time")
        self.err(s.post("ops", "/plans", {"day": 19, "slots": 1}), 409, "stale_time")
        self.err(s.post("ops", "/freezes", {"deployment_id": "d1", "from": 30, "until": 31, "day": 19}), 409, "stale_time")
        # the boundary moves with the highest day
        s.post("feed", "/releases", {"package": "q", "version": "1.0.0", "day": 30})
        self.err(s.post("scanner", "/deployments/d2/scans", {"day": 15, "packages": []}), 409, "stale_time")
        self.assertEqual(s.post("scanner", "/deployments/d2/scans", {"day": 16, "packages": []})[0], 200)
        # a stale scan is stored for its key; a repeat is recognised before the stale check
        body = {"day": 1, "packages": []}
        first = self.raw("POST", "/deployments/d2/scans", body, "scanner", "late-key")
        self.assertEqual(first[0], 409)
        self.assertEqual(self.raw("POST", "/deployments/d2/scans", body, "scanner", "late-key"), first)

    def test_a_late_scan_changes_what_runs_only_until_the_later_scan(self):
        s = self.s
        self.adv(sev=75, day=1)           # libz below 1.2.0
        s.scan("d1", [("libz", "1.3.0")], 10)
        s.scan("d1", [("libz", "1.3.0")], 20)
        self.assertEqual(self.expo(), [])
        # a scan of day 12 saying 1.0.0 opens an exposure on day 12 and closes it at the scan of day 20
        st, b = s.post("scanner", "/deployments/d1/scans", {"day": 12, "packages": [{"package": "libz", "version": "1.0.0"}]})
        self.assertEqual(st, 200)
        self.assertEqual(b["deployment"]["last_scan_day"], 20)
        self.assertEqual(b["deployment"]["packages"], [{"ecosystem": "plain", "package": "libz", "version": "1.3.0"}])
        d = s.get("ops", "/deployments/d1")[1]["deployment"]
        self.assertEqual((d["last_scan_day"], d["packages"][0]["version"]), (20, "1.3.0"))
        self.assertEqual(self.expo(), [])
        self.assertEqual(self.summ()["open_exposures"], 0)
        # ... and the past shows it (as it is known now)
        self.assertEqual([(x["version"], x["opened_day"]) for x in self.expo("&as_of=15")], [("1.0.0", 12)])
        self.assertEqual(self.expo("&as_of=11"), [])
        self.assertEqual(self.expo("&as_of=20"), [])
        d = s.get("ops", "/deployments/d1?as_of=15")[1]["deployment"]
        self.assertEqual((d["last_scan_day"], d["packages"][0]["version"]), (12, "1.0.0"))
        d = s.get("ops", "/deployments/d1?as_of=11")[1]["deployment"]
        self.assertEqual((d["last_scan_day"], d["packages"][0]["version"]), (10, "1.3.0"))

    def test_late_scan_splits_and_opens(self):
        s = self.s
        self.adv(sev=75, day=1)
        s.scan("d1", [("libz", "1.0.0")], 2)
        s.scan("d1", [("libz", "1.0.0")], 10)
        self.assertEqual([x["opened_day"] for x in self.expo()], [2])
        # a late scan between them with a safe version splits the exposure in two
        s.scan("d1", [("libz", "1.3.0")], 6)
        self.assertEqual([x["opened_day"] for x in self.expo()], [10])
        self.assertEqual([x["opened_day"] for x in self.expo("&as_of=5")], [2])
        self.assertEqual(self.expo("&as_of=7"), [])
        self.assertEqual([x["opened_day"] for x in self.expo("&as_of=10")], [10])
        # known: before that scan was accepted the exposure was one
        self.assertEqual([x["opened_day"] for x in self.expo("&as_of=10&known=10")], [10])
        s.post("feed", "/releases", {"package": "q", "version": "1.0.0", "day": 12})
        self.assertEqual([x["opened_day"] for x in self.expo("&as_of=10&known=10")], [10])
        self.assertEqual(self.expo("&as_of=7&known=10"), [])

    def test_same_day_late_scan_wins(self):
        s = self.s
        self.adv(sev=75, day=1)
        s.scan("d1", [("libz", "1.0.0")], 10)
        s.post("feed", "/releases", {"package": "q", "version": "1.0.0", "day": 12})
        s.scan("d1", [("libz", "1.3.0")], 10)            # the later request of day 10
        self.assertEqual(self.expo(), [])
        d = s.get("ops", "/deployments/d1")[1]["deployment"]
        self.assertEqual((d["packages"][0]["version"], d["last_scan_day"]), ("1.3.0", 10))
        # on day 10 the deployment ran 1.0.0 and then 1.3.0: nothing visible at the end of day 10
        self.assertEqual(self.expo("&as_of=10"), [])
        # close then reopen on one day: a new exposure with that day
        s.scan("d2", [("libz", "1.0.0")], 12)
        s.scan("d2", [], 12)
        s.scan("d2", [("libz", "1.1.0")], 12)
        self.assertEqual([(x["deployment_id"], x["opened_day"]) for x in self.expo()], [("d2", 12)])
        s.scan("d2", [("libz", "1.3.0")], 13)
        s.scan("d2", [("libz", "1.1.0")], 14)
        self.assertEqual([(x["deployment_id"], x["opened_day"]) for x in self.expo()], [("d2", 14)])

    def test_unknown_release_is_judged_when_the_scan_comes(self):
        s = self.s
        s.post("feed", "/releases", {"package": "late", "version": "1.0.0", "day": 20})
        # released on day 20, reported by a scan dated day 10: accepted
        st, b = s.post("scanner", "/deployments/d1/scans", {"day": 10, "packages": [{"package": "late", "version": "1.0.0"}]})
        self.assertEqual(st, 200, b)
        self.err(s.post("scanner", "/deployments/d1/scans", {"day": 10, "packages": [{"package": "late", "version": "9.0.0"}]}),
                 409, "unknown_release")


class TestAcceptances(Case):
    def setUp(self):
        Case.setUp(self)
        self.adv(sev=75, day=1)
        self.s.scan("d1", [("libz", "1.0.0")], 2)

    def acc(self, who="ops", **kw):
        body = {"deployment_id": "d1", "advisory_id": "A1", "until": 40, "day": 12}
        body.update(kw)
        return self.s.post(who, "/acceptances", body)

    def test_auth_and_validation(self):
        self.assertEqual(self.s.call("POST", "/acceptances", {}, key="k")[0], 401)
        for who in ("feed", "scanner"):
            self.err(self.acc(who), 403, "forbidden")
        full = {"deployment_id": "d1", "advisory_id": "A1", "until": 40, "day": 12}
        bad = [{}, dict(full, x=1), dict(full, until=11), dict(full, until=-1), dict(full, until="40"),
               dict(full, until=True), dict(full, until=None), dict(full, until=40.0), dict(full, day=-1),
               dict(full, day="12"), dict(full, day=True), dict(full, deployment_id=1),
               dict(full, deployment_id=""), dict(full, deployment_id="a b"), dict(full, advisory_id=None),
               dict(full, advisory_id="x" * 65)]
        for k in full:
            bad.append({a: b for a, b in full.items() if a != k})
        for b in bad:
            self.err(self.s.post("ops", "/acceptances", b), 422, "validation_failed")
        self.err(self.s.call("POST", "/acceptances", full, token=TOK["ops"]), 422, "validation_failed")
        # 422 comes before 404 and 409
        self.err(self.s.post("ops", "/acceptances", dict(full, deployment_id="zz", until=1)), 422, "validation_failed")
        self.err(self.s.post("ops", "/acceptances", dict(full, deployment_id="zz")), 404, "not_found")

    def test_state_checks(self):
        s = self.s
        self.err(self.acc(deployment_id="nope"), 404, "not_found")
        self.err(self.acc("t2"), 404, "not_found")            # another team's deployment
        self.err(self.acc("t1", deployment_id="d2"), 404, "not_found")
        self.err(self.acc(deployment_id="d2"), 409, "not_exposed")   # d2 runs nothing
        self.err(self.acc(advisory_id="nope"), 409, "not_exposed")
        self.adv("A2", ranges=[rg("1.2.0", None)], day=12)
        self.err(self.acc(advisory_id="A2"), 409, "not_exposed")     # d1 runs 1.0.0
        # stale comes before the state
        s.post("feed", "/releases", {"package": "q", "version": "1.0.0", "day": 20})
        self.err(self.acc(), 409, "stale_time")
        self.err(self.acc(deployment_id="nope"), 409, "stale_time")
        st, b = self.acc("t1", day=20, until=30)
        self.assertEqual((st, b), (201, {"acceptance": {"deployment_id": "d1", "advisory_id": "A1",
                                                        "from": 20, "until": 30}}))
        st, b = self.acc("ops", day=20, until=20)
        self.assertEqual((st, b["acceptance"]["until"]), (201, 20))
        # a withdrawn advisory exposes nothing: not exposed
        s.post("feed", "/advisories/A1/withdrawal", {"day": 21})
        self.err(self.acc(day=21), 409, "not_exposed")

    def test_idempotent(self):
        body = {"deployment_id": "d1", "advisory_id": "A1", "until": 40, "day": 12}
        a = self.raw("POST", "/acceptances", body, "ops", "acc-1")
        self.assertEqual(a[0], 201)
        self.assertEqual(self.raw("POST", "/acceptances", body, "ops", "acc-1"), a)
        self.err(self.s.call("POST", "/acceptances", dict(body, until=41), token=TOK["ops"], key="acc-1"),
                 409, "idempotency_key_reuse")
        self.s.restart()
        self.assertEqual(self.raw("POST", "/acceptances", body, "ops", "acc-1"), a)
        self.assertEqual(len(self.s.call("GET", "/_test/export")[1]["acceptances"]), 1)

    def test_accepted_exposures(self):
        s = self.s
        s.post("feed", "/releases", {"package": "q", "version": "1.0.0", "day": 12})
        self.assertEqual(self.summ()["risk"], 3 * 75)
        st, b = self.acc(day=12, until=40)
        self.assertEqual(st, 201)
        e = self.expo()[0]
        self.assertEqual((e["accepted_until"], e["overdue"], e["opened_day"], e["fix_by"]), (40, False, 2, 32))
        self.assertEqual(self.summ(), {"day": 12, "open_exposures": 1, "overdue": 0, "exploited_open": 0, "risk": 0})
        # before `from` the exposure is not accepted; the past stays what it was
        e = self.expo("&as_of=11")[0]
        self.assertEqual((e["accepted_until"], e["overdue"]), (None, False))
        self.assertEqual(self.summ("?as_of=11")["risk"], 3 * 75)
        # after the fix_by day an accepted exposure is not overdue and has no weight
        s.post("feed", "/releases", {"package": "q", "version": "2.0.0", "day": 35})
        e = self.expo()[0]
        self.assertEqual((e["accepted_until"], e["overdue"]), (40, False))
        self.assertEqual(self.summ()["overdue"], 0)
        self.assertEqual(self.summ()["risk"], 0)
        # a second acceptance: the highest `until` covering the day
        self.assertEqual(self.acc(day=35, until=50)[0], 201)
        self.assertEqual(self.expo()[0]["accepted_until"], 50)
        # exploited accepted exposures still count as exploited_open
        s.post("feed", "/advisories/A1/exploited", {"day": 36})
        self.assertEqual(self.summ(), {"day": 36, "open_exposures": 1, "overdue": 0, "exploited_open": 1, "risk": 0})
        self.assertEqual(self.expo()[0]["exploited"], True)
        # when it ends the exposure is overdue again, with the x10 x5 weight
        s.post("feed", "/releases", {"package": "q", "version": "3.0.0", "day": 51})
        e = self.expo()[0]
        self.assertEqual((e["accepted_until"], e["overdue"], e["exploited"]), (None, True, True))
        self.assertEqual(self.summ()["risk"], 3 * 75 * 10 * 5)
        # the acceptance is of the pair: a later exposure of it is accepted as well
        s.scan("d1", [("libz", "1.3.0")], 52)
        self.assertEqual(self.expo(), [])
        self.assertEqual(self.acc(day=52, until=60)[0], 409)
        s.scan("d1", [("libz", "1.0.0")], 53)
        e = self.expo()[0]
        self.assertEqual((e["opened_day"], e["accepted_until"], e["overdue"]), (53, None, False))

    def test_acceptance_of_a_later_exposure_of_the_same_pair(self):
        s = self.s
        self.assertEqual(self.acc(day=12, until=100)[0], 201)
        s.scan("d1", [("libz", "1.3.0")], 13)
        s.scan("d1", [("libz", "1.1.0")], 14)
        e = self.expo()[0]
        self.assertEqual((e["opened_day"], e["accepted_until"], e["overdue"]), (14, 100, False))

    def test_plans_leave_accepted_exposures_off(self):
        s = self.s
        # d1 has windows 0 and 3: day 14 is a window (14 % 7 == 0)
        self.assertEqual(self.acc(day=12, until=14)[0], 201)
        st, b = s.post("ops", "/plans", {"day": 14, "slots": 5})
        self.assertEqual((st, b["plan"]["upgrades"]), (201, []))
        # day 17 (17 % 7 == 3) is no longer accepted: the plan upgrades
        st, b = s.post("ops", "/plans", {"day": 17, "slots": 5})
        self.assertEqual(st, 201)
        self.assertEqual(b["plan"]["upgrades"], [{"deployment_id": "d1", "ecosystem": "plain",
                                                  "package": "libz", "version": "1.2.0"}])

    def test_rule_4_does_not_count_accepted_exposures(self):
        s = self.s
        self.adv("A2", ranges=[rg("1.0.0", "1.3.0")], sev=10, day=12)
        # d1 has A1 (accepted) and A2: with one slot the plan closes A2 by moving to 1.3.0
        self.assertEqual(self.acc(day=12, until=14)[0], 201)
        st, b = s.post("ops", "/plans", {"day": 14, "slots": 1})
        self.assertEqual(b["plan"]["upgrades"], [{"deployment_id": "d1", "ecosystem": "plain",
                                                  "package": "libz", "version": "1.3.0"}])

    def test_failed_upgrade_then_the_same_plan_again(self):
        s = self.s
        st, b = s.post("ops", "/plans", {"day": 3, "slots": 2})
        up = b["plan"]["upgrades"]
        self.assertEqual(up, [{"deployment_id": "d1", "ecosystem": "plain", "package": "libz", "version": "1.2.0"}])
        # the team does not carry it out; a plan changes nothing, a scan of the same state changes nothing
        self.assertEqual([x["opened_day"] for x in self.expo()], [2])
        self.assertEqual(s.get("ops", "/deployments/d1")[1]["deployment"]["packages"][0]["version"], "1.0.0")
        st, b = s.post("scanner", "/deployments/d1/scans", {"day": 4, "packages": [{"package": "libz", "version": "1.0.0"}]})
        self.assertEqual((st, b["deployment"]["last_scan_day"]), (200, 4))
        self.assertEqual([x["opened_day"] for x in self.expo()], [2])
        st, b = s.post("ops", "/plans", {"day": 7, "slots": 2})
        self.assertEqual(b["plan"]["upgrades"], up)


class TestKnown(Case):
    def test_validation_order(self):
        s = self.s
        self.adv(day=1)
        s.scan("d1", [("libz", "1.0.0")], 2)
        s.post("feed", "/releases", {"package": "q", "version": "1.0.0", "day": 10})
        for path in ("/exposures", "/summary"):
            for q in ("known=5", "known=", "as_of=2&known=1", "as_of=2&known=11", "as_of=2&known=x",
                      "as_of=2&known=", "as_of=2&known=-1", "as_of=2&known=2.0", "as_of=2&known=true",
                      "as_of=2&known=5&known=6", "as_of=2&known=+5", "as_of=2&known=%205",
                      "as_of=9&known=3", "as_of=11&known=10"):
                self.err(s.get("ops", path + "?" + q), 422, "validation_failed")
            for q in ("as_of=2&known=2", "as_of=2&known=10", "as_of=10&known=10", "as_of=0&known=0",
                      "as_of=2&known=010", "as_of=10&known=10"):
                self.assertEqual(s.get("ops", path + "?" + q)[0], 200, q)
        # as_of is checked first, `limit` and `after` before both
        self.err(s.get("ops", "/exposures?as_of=x&known=5"), 422, "validation_failed")
        self.err(s.get("ops", "/exposures?limit=0&as_of=2&known=5"), 422, "validation_failed")
        self.err(s.get("ops", "/exposures?deployment_id=nope&as_of=x&known=5"), 404, "not_found")
        self.err(s.get("t1", "/summary?as_of=2&known=2"), 403, "forbidden")
        self.assertEqual(s.get("t1", "/exposures?as_of=2&known=3")[0], 200)
        self.assertEqual(s.call("GET", "/summary?as_of=2&known=2")[0], 401)

    def test_known_equals_plain_when_nothing_was_late(self):
        s = self.s
        self.adv(day=1)
        s.scan("d1", [("libz", "1.0.0")], 2)
        s.scan("d1", [("libz", "1.3.0")], 5)
        s.post("feed", "/releases", {"package": "q", "version": "1.0.0", "day": 10})
        plain = {a: (self.expo("&as_of=%d" % a), self.summ("?as_of=%d" % a)) for a in range(0, 11)}
        for a in range(0, 11):
            for k in range(a, 11):
                self.assertEqual((self.expo("&as_of=%d&known=%d" % (a, k)),
                                  self.summ("?as_of=%d&known=%d" % (a, k))), plain[a], (a, k))
        # as_of the highest day: the live answer
        self.assertEqual(self.expo("&as_of=10&known=10"), self.expo())
        self.assertEqual(self.summ("?as_of=10&known=10"), self.summ())

    def test_k1_k4_late_scan_and_freeze(self):
        s = self.s
        self.adv(day=1)
        s.scan("d1", [("libz", "1.0.0")], 2)
        s.scan("d2", [("libz", "1.0.0")], 3)
        s.post("feed", "/releases", {"package": "q", "version": "1.0.0", "day": 5})
        live5 = (self.expo(), self.summ())                              # captured on day 5
        s.post("feed", "/releases", {"package": "q", "version": "2.0.0", "day": 8})
        # K1: the live answer just before the first request with a day above 5
        self.assertEqual((self.expo("&as_of=5&known=5"), self.summ("?as_of=5&known=5")), live5)
        # a scan of day 4 arrives after day 8: d2 turns out to have been safe on day 4
        st, _ = s.post("scanner", "/deployments/d2/scans", {"day": 4, "packages": [{"package": "libz", "version": "1.3.0"}]})
        self.assertEqual(st, 200)
        # K2: what was known at the end of day 5 does not change
        self.assertEqual((self.expo("&as_of=5&known=5"), self.summ("?as_of=5&known=5")), live5)
        for a in range(0, 6):
            for k in range(max(a, 5), 8):
                self.assertEqual(self.summ("?as_of=%d&known=%d" % (a, k))["open_exposures"],
                                 self.summ("?as_of=%d&known=5" % a)["open_exposures"], (a, k))
        # K4: the plain read includes it (d2's scan of day 4 reported 1.3.0, then day 3's 1.0.0 ... in
        # moment order the scan of day 4 is the last one up to day 5)
        self.assertEqual([x["deployment_id"] for x in self.expo("&as_of=5")], ["d1"])
        self.assertEqual([x["deployment_id"] for x in self.expo("&as_of=5&known=7")], ["d1", "d2"])
        self.assertEqual([x["deployment_id"] for x in self.expo("&as_of=5&known=8")], ["d1"])
        self.assertEqual([x["deployment_id"] for x in self.expo("&as_of=5&known=5")], ["d1", "d2"])
        # K3: known = highest equals no known
        hi = 8
        for a in (0, 3, 4, 5, 8):
            self.assertEqual(self.expo("&as_of=%d&known=%d" % (a, hi)), self.expo("&as_of=%d" % a))
        self.assertEqual(self.summ("?as_of=8&known=8"), self.summ())
        # restart, export / import: the same answers
        qs = ["&as_of=%d&known=%d" % (a, k) for a in range(0, 9) for k in range(a, 9)]
        before = [(self.expo(q), self.summ(q.replace("&", "?", 1))) for q in qs]
        s.restart()
        self.assertEqual([(self.expo(q), self.summ(q.replace("&", "?", 1))) for q in qs], before)
        st, doc = s.call("GET", "/_test/export")
        s.reset()
        self.assertEqual(s.call("POST", "/_test/import", doc)[0], 204)
        self.assertEqual([(self.expo(q), self.summ(q.replace("&", "?", 1))) for q in qs], before)
        s.restart()
        self.assertEqual([(self.expo(q), self.summ(q.replace("&", "?", 1))) for q in qs], before)


class TestStage3Import(unittest.TestCase):
    """A document of the real stage-3 service (../stage-3) imported by this one."""

    def setUp(self):
        self.stage3 = os.path.join(os.path.dirname(ROOT), "stage-3")
        if not os.path.isdir(os.path.join(self.stage3, "app")):
            self.skipTest("stage-3 is not next to stage-4")
        self.s = Svc().start()
        self.s3 = None

    def tearDown(self):
        self.s.stop()
        if self.s3 is not None:
            self.s3.stop()

    def start_stage3(self):
        s3 = Svc()
        s3.tmp = tempfile.mkdtemp(prefix="exposure-s3-")
        s3.data_dir = os.path.join(s3.tmp, "data")
        s3.port = free_port()
        env = dict(os.environ, PORT=str(s3.port), DATA_DIR=s3.data_dir)
        s3.proc = subprocess.Popen([sys.executable, "-B", "-m", "app"], cwd=self.stage3, env=env,
                                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        deadline = time.time() + 30
        while time.time() < deadline:
            try:
                if s3.call("GET", "/health")[0] == 200:
                    break
            except OSError:
                time.sleep(0.05)
        self.s3 = s3
        return s3

    def test_import_floors_and_continue(self):
        s3 = self.start_stage3()
        s3.reset()
        raw = {}

        def post(who, path, body, key):
            r = s3.call("POST", path, body, token=TOK.get(who, who), key=key)
            raw[key] = (path, who, body, r)
            return r

        for v in ("1.0.0", "1.1.0", "1.2.0"):
            post("feed", "/releases", {"package": "libz", "version": v, "day": 0}, "r" + v)
        post("feed", "/releases", {"package": "app", "version": "1.0.0", "day": 0,
                                   "requires": [{"package": "libz", "range": rg("1.0.0", "1.2.0")}]}, "rapp")
        post("feed", "/advisories", {"advisory_id": "A1", "package": "libz", "ranges": [rg("1.0.0", "1.2.0")],
                                     "severity": 95, "likelihood": 100, "day": 1}, "a1")
        post("feed", "/advisories", {"advisory_id": "A2", "package": "libz", "ranges": [rg("1.1.0", None)],
                                     "severity": 20, "likelihood": 100, "day": 1}, "a2")
        post("feed", "/advisories/A1/exploited", {"day": 2}, "x1")
        post("scanner", "/deployments/d1/scans", {"day": 3, "packages": [
            {"package": "libz", "version": "1.0.0"}, {"package": "app", "version": "1.0.0"}]}, "s1")
        post("scanner", "/deployments/d2/scans", {"day": 3, "packages": [{"package": "libz", "version": "1.1.0"}]}, "s2")
        post("ops", "/deployments/d1/changes", {"day": 4, "criticality": 5}, "c1")
        post("ops", "/tokens", {"team_id": "t1", "token": "t1-new", "day": 4}, "tk1")
        post("ops", "/plans", {"day": 7, "slots": 5}, "p1")
        post("scanner", "/deployments/d1/scans", {"day": 7, "packages": [
            {"package": "libz", "version": "1.2.0"}, {"package": "app", "version": "1.0.0"}]}, "s3")
        post("scanner", "/deployments/d1/scans", {"day": 8, "packages": [{"package": "libz", "version": "1.0.0"}]}, "s4")
        post("feed", "/releases", {"package": "app", "version": "1.0.0", "day": 9}, "dup")      # a refusal
        post("feed", "/releases", {"package": "zz", "version": "1.0.0", "day": 1}, "stale")     # a refusal
        reads = ["/deployments/d1", "/deployments/d2", "/exposures?limit=500", "/summary"] + [
            "/exposures?limit=500&as_of=%d" % a for a in range(0, 9)] + [
            "/summary?as_of=%d" % a for a in range(0, 9)] + ["/deployments/d1?as_of=%d" % a for a in range(0, 9)]
        before = {p: s3.call("GET", p, token=TOK["ops"]) for p in reads}
        st, doc = s3.call("GET", "/_test/export")
        self.assertEqual((st, doc["format"]), (200, "exposure-stage3-state"))
        self.assertEqual(self.s.call("POST", "/_test/import", doc)[0], 204)
        # every answer is the old one plus the new fields (never in the old responses)
        for p in reads:
            st, b = self.s.get("ops", p)
            ost, ob = before[p]
            self.assertEqual(st, ost, p)
            if "exposures" in b:
                b = {"exposures": [{k: v for k, v in x.items() if k != "accepted_until"} for x in b["exposures"]],
                     "has_more": b["has_more"]}
            self.assertEqual(b, ob, p)
        # completed responses repeat byte for byte (no new fields)
        for key, (path, who, body, r) in raw.items():
            conn = http.client.HTTPConnection("127.0.0.1", self.s.port, timeout=15)
            conn.request("POST", path, body=json.dumps(body).encode(),
                         headers={"Authorization": "Bearer " + TOK.get(who, who), "Idempotency-Key": key,
                                  "Content-Type": "application/json"})
            resp = conn.getresponse()
            data = resp.read()
            conn.close()
            self.assertEqual((resp.status, json.loads(data)), r, key)
            s3conn = http.client.HTTPConnection("127.0.0.1", s3.port, timeout=15)
            s3conn.request("POST", path, body=json.dumps(body).encode(),
                           headers={"Authorization": "Bearer " + TOK.get(who, who), "Idempotency-Key": key,
                                    "Content-Type": "application/json"})
            r3 = s3conn.getresponse()
            self.assertEqual(data, r3.read(), key)
            s3conn.close()
        # floors: a scan below the highest day of the document, and `known` below it
        highest = doc["highest_day"]
        self.assertEqual(highest, 8)
        self.err(self.s.post("scanner", "/deployments/d2/scans", {"day": highest - 1, "packages": []}),
                 409, "stale_time")
        for k in range(0, highest):
            self.err(self.s.get("ops", "/exposures?as_of=%d&known=%d" % (k, k)), 422, "validation_failed")
        self.err(self.s.get("ops", "/exposures?as_of=3&known=7"), 422, "validation_failed")
        self.assertEqual(self.s.get("ops", "/exposures?as_of=3&known=8")[0], 200)
        self.assertEqual(self.s.get("ops", "/exposures?as_of=8&known=8")[0], 200)
        # the quarter goes on: a scan of the highest day, an amendment, an acceptance
        st, b = self.s.post("scanner", "/deployments/d2/scans", {"day": 8, "packages": [{"package": "libz", "version": "1.1.0"}]})
        self.assertEqual(st, 200, b)
        st, b = self.s.post("feed", "/advisories/A1/amendments", {"day": 9, "severity": 5})
        self.assertEqual((st, b["advisory"]["amended_day"]), (200, 9))
        st, b = self.s.post("ops", "/acceptances", {"deployment_id": "d1", "advisory_id": "A1", "until": 20, "day": 9})
        self.assertEqual((st, b["acceptance"]["from"]), (201, 9))
        # the floors survive a restart and an export / import of this service
        self.s.restart()
        self.err(self.s.post("scanner", "/deployments/d2/scans", {"day": 7, "packages": []}), 409, "stale_time")
        self.assertEqual(self.s.get("ops", "/exposures?as_of=3&known=8")[0], 200)
        self.err(self.s.get("ops", "/exposures?as_of=3&known=7"), 422, "validation_failed")
        st, d4 = self.s.call("GET", "/_test/export")
        self.assertEqual((d4["format"], d4["version"], d4["scan_floor"]), ("exposure-stage4-state", 4, 8))
        self.assertEqual(self.s.call("POST", "/_test/import", d4)[0], 204)
        self.err(self.s.post("scanner", "/deployments/d2/scans", {"day": 7, "packages": []}), 409, "stale_time")
        self.err(self.s.get("ops", "/exposures?as_of=3&known=7"), 422, "validation_failed")

    def err(self, resp, status, code):
        st, b = resp
        self.assertEqual(st, status, b)
        self.assertEqual(b["error"]["code"], code, b)


if __name__ == "__main__":
    unittest.main()
