"""Stage 2: ecosystems, yanks, freezes, slot-counting plans (against an independent oracle),
export/import including a document from the real stage-1 service, and the dashboard page."""
import functools
import json
import os
import random
import re
import shutil
import subprocess
import sys
import tempfile
import time
import unittest

from support import ROOT, Svc, TOK, free_port


# --------------------------------------------------------------------------------------
# An independent comparison of versions (written as cmp functions, not as sort keys).
# --------------------------------------------------------------------------------------
def sgn(a, b):
    return (a > b) - (a < b)


def cmp_plain(a, b):
    return sgn([int(x) for x in a.split(".")], [int(x) for x in b.split(".")])


def cmp_wren(a, b):
    def parts(t):
        t = t.split("+")[0]
        core, dash, pre = t.partition("-")
        return [int(x) for x in core.split(".")], (pre.split(".") if dash else None)

    (ca, pa), (cb, pb) = parts(a), parts(b)
    if ca != cb:
        return sgn(ca, cb)
    if pa is None or pb is None:
        return sgn(pa is None, pb is None)
    for x, y in zip(pa, pb):
        xn, yn = x.isdigit(), y.isdigit()
        if xn and yn:
            if int(x) != int(y):
                return sgn(int(x), int(y))
        elif xn != yn:
            return 1 if xn else -1
        elif x != y:
            return sgn(x, y)
    return sgn(len(pa), len(pb))


def cmp_heron(a, b):
    def parts(t):
        epoch = 0
        if "!" in t:
            e, t = t.split("!")
            epoch = int(e)
        m = re.fullmatch(r"([0-9.]+?)(?:(a|b|rc)([0-9]+)|\.(post|dev)([0-9]+))?", t)
        rel = [int(x) for x in m.group(1).split(".")]
        order = ["dev", "a", "b", "rc", "", "post"]
        if m.group(2):
            suf = (order.index(m.group(2)), int(m.group(3)))
        elif m.group(4):
            suf = (order.index(m.group(4)), int(m.group(5)))
        else:
            suf = (4, 0)
        return epoch, rel, suf

    (ea, ra, sa), (eb, rb, sb) = parts(a), parts(b)
    if ea != eb:
        return sgn(ea, eb)
    n = max(len(ra), len(rb))
    ra, rb = ra + [0] * (n - len(ra)), rb + [0] * (n - len(rb))
    if ra != rb:
        return sgn(ra, rb)
    return sgn(sa, sb)


def _crane_order(c):
    if c is None or c.isdigit():
        return 0
    if c == "~":
        return -1
    if c.isalpha():
        return ord(c)
    return 1000 if c == "." else 1001


def _crane_part(a, b):
    i = j = 0
    while i < len(a) or j < len(b):
        while (i < len(a) and not a[i].isdigit()) or (j < len(b) and not b[j].isdigit()):
            ac = _crane_order(a[i] if i < len(a) else None)
            bc = _crane_order(b[j] if j < len(b) else None)
            if ac != bc:
                return sgn(ac, bc)
            i += 1
            j += 1
        x = y = 0
        k = i
        while i < len(a) and a[i].isdigit():
            i += 1
        x = int(a[k:i] or "0")
        k = j
        while j < len(b) and b[j].isdigit():
            j += 1
        y = int(b[k:j] or "0")
        if x != y:
            return sgn(x, y)
    return 0


def cmp_crane(a, b):
    def parts(t):
        e = 0
        if ":" in t:
            es, t = t.split(":")
            e = int(es)
        up, _, rev = t.partition("-")
        return e, up, rev or "0"

    (ea, ua, ra), (eb, ub, rb) = parts(a), parts(b)
    return sgn(ea, eb) or _crane_part(ua, ub) or _crane_part(ra, rb)


CMP = {"plain": cmp_plain, "wren": cmp_wren, "heron": cmp_heron, "crane": cmp_crane}

POOL = {
    "plain": ["1.0.0", "1.2.0", "1.10.0", "2.0.0", "2.1.0", "3.0.0"],
    "wren": ["1.0.0-alpha", "1.0.0-rc.1", "1.0.0-rc.2", "1.0.0-1", "1.0.0", "1.0.0+b7", "1.1.0",
             "1.1.0+x", "2.0.0-rc.1", "2.0.0"],
    "heron": ["1.0", "1.0.0", "0!1.0", "1.1rc1", "1.1", "1.1.post2", "1!0.5", "2.0.dev1", "2.0",
              "2.0.0.1"],
    "crane": ["1.2~rc1", "1.2", "1.02", "1.2-3", "1.2-0", "1.10", "1.10+dfsg.1", "2:0.9~rc1-1",
              "2:0.9-1", "1.2a"],
}
ECOS = ("plain", "wren", "heron", "crane")


def same(eco, a, b):
    return CMP[eco](a, b) == 0


def sla(sev):
    return 7 if sev >= 90 else 30 if sev >= 70 else 90 if sev >= 40 else 180


class Case(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.s = Svc().start()

    @classmethod
    def tearDownClass(cls):
        cls.s.stop()

    def setUp(self):
        self.s.reset()

    def err(self, resp, status, code):
        st, b = resp
        self.assertEqual(st, status, b)
        self.assertEqual(b["error"]["code"], code)

    def rel(self, eco, pkg, ver, day=0, expect=201):
        body = {"package": pkg, "version": ver, "day": day}
        if eco is not None:
            body["ecosystem"] = eco
        st, b = self.s.post("feed", "/releases", body)
        self.assertEqual(st, expect, b)
        return b

    def adv(self, aid, eco, pkg, ranges, sev=50, day=0, expect=201):
        body = {"advisory_id": aid, "package": pkg, "ranges": ranges, "severity": sev,
                "likelihood": 1, "day": day}
        if eco is not None:
            body["ecosystem"] = eco
        st, b = self.s.post("feed", "/advisories", body)
        self.assertEqual(st, expect, b)
        return b

    def scan(self, dep, pkgs, day, expect=200):
        st, b = self.s.post("scanner", "/deployments/%s/scans" % dep, {
            "day": day, "packages": [
                dict({"package": p, "version": v}, **({"ecosystem": e} if e else {}))
                for e, p, v in pkgs]})
        self.assertEqual(st, expect, b)
        return b


class TestEcosystems(Case):
    def test_default_and_records(self):
        b = self.rel(None, "libz", "1.0.0")
        self.assertEqual(b, {"release": {"ecosystem": "plain", "package": "libz", "version": "1.0.0", "day": 0, "requires": []}})
        b = self.rel("heron", "libz", "2.0", day=1)
        self.assertEqual(b["release"], {"ecosystem": "heron", "package": "libz", "version": "2.0", "day": 1, "requires": []})
        # same package name in two ecosystems: independent releases
        self.rel("crane", "libz", "1.0.0", day=1)
        self.rel("plain", "libz", "1.0.0", day=1, expect=409)
        self.rel(None, "libz", "1.0.0", day=1, expect=409)
        a = self.adv("A1", "heron", "libz", [{"introduced": None, "fixed": "2.0"}], sev=75, day=1)
        self.assertEqual(a["advisory"]["ecosystem"], "heron")
        st, g = self.s.get("ops", "/advisories/A1")
        self.assertEqual(g["advisory"]["ecosystem"], "heron")
        a = self.adv("A2", None, "libz", [{"introduced": None, "fixed": None}], day=1)
        self.assertEqual(a["advisory"]["ecosystem"], "plain")

    def test_invalid_ecosystem_everywhere(self):
        for bad in (None, "", "PLAIN", "Plain", "npm", 1, True, [], {}, "plain "):
            for path, body in (
                    ("/releases", {"package": "a", "version": "1.0.0", "day": 0, "ecosystem": bad}),
                    ("/yanks", {"package": "a", "version": "1.0.0", "day": 0, "ecosystem": bad}),
                    ("/advisories", {"advisory_id": "X", "package": "a", "ranges": [{"introduced": None, "fixed": None}],
                                     "severity": 1, "likelihood": 1, "day": 0, "ecosystem": bad})):
                self.err(self.s.post("feed", path, body), 422, "validation_failed")
            self.err(self.s.post("scanner", "/deployments/d1/scans", {
                "day": 0, "packages": [{"package": "a", "version": "1.0.0", "ecosystem": bad}]}),
                422, "validation_failed")
        for bad in ("", "npm", "PLAIN", "wren,heron"):
            self.err(self.s.get("ops", "/exposures?ecosystem=" + bad), 422, "validation_failed")

    def test_versions_validated_in_the_records_ecosystem(self):
        self.rel("wren", "a", "1.0.0-rc.1")
        self.rel("plain", "a", "1.0.0-rc.1", expect=422)
        self.rel("heron", "a", "1.0.0-rc.1", expect=422)
        self.rel("heron", "a", "1.0rc1")
        self.rel("crane", "a", "1:1.0~rc1-1")
        self.rel("crane", "a", "1.0-rc-1", expect=422)   # a second "-"
        self.rel("heron", "a", "1" * 65, expect=422)
        self.rel("heron", "a", "1.0.0" + ".0" * 40, expect=422)
        self.rel("crane", "a", 5, expect=422)
        # range bounds are in the advisory's ecosystem; introduced must be older than fixed
        ok = [{"introduced": "1.0rc1", "fixed": "1.0"}]
        self.adv("A", "heron", "a", ok)
        self.adv("B", "plain", "a", ok, expect=422)
        self.adv("C", "heron", "a", [{"introduced": "1.0", "fixed": "1.0.0"}], expect=422)  # same version
        self.adv("D", "heron", "a", [{"introduced": "1.1", "fixed": "1.0"}], expect=422)
        self.adv("E", "wren", "a", [{"introduced": "1.0.0+a", "fixed": "1.0.0+b"}], expect=422)
        self.adv("F", "wren", "a", [{"introduced": "1.0.0-rc.2", "fixed": "1.0.0+b"}])

    def test_same_version_not_same_text(self):
        self.rel("heron", "a", "1.0")
        self.rel("heron", "a", "1.0.0", expect=409)
        self.rel("heron", "a", "0!1.0", expect=409)
        self.rel("wren", "a", "1.4.0+one")
        self.rel("wren", "a", "1.4.0+two", expect=409)
        self.rel("crane", "a", "1.2")
        self.rel("crane", "a", "1.02", expect=409)
        self.rel("crane", "a", "1.2-0", expect=409)
        # the scan names the same version in another spelling; the record keeps what was scanned
        # (the version in a scan is released by *order*, whatever its spelling)
        self.scan("d1", [("wren", "a", "1.4.0+three")], 1)
        self.scan("d1", [("wren", "a", "1.4.1")], 1, expect=409)
        b = self.scan("d1", [("heron", "a", "1.0.0"), ("crane", "a", "1.02")], 1, expect=200)
        self.assertEqual([(p["ecosystem"], p["package"], p["version"]) for p in b["deployment"]["packages"]],
                         [("crane", "a", "1.02"), ("heron", "a", "1.0.0")])
        got = self.s.get("t1", "/deployments/d1")[1]["deployment"]["packages"]
        self.assertEqual([p["version"] for p in got], ["1.02", "1.0.0"])
        self.scan("d1", [("heron", "a", "0!1.0")], 2)
        self.err(self.s.post("scanner", "/deployments/d1/scans", {"day": 3, "packages": [
            {"package": "a", "version": "1.0", "ecosystem": "heron"},
            {"package": "a", "version": "1.0.0", "ecosystem": "heron"}]}), 422, "validation_failed")
        # a package listed twice is judged by ecosystem and name, not by version
        self.scan("d1", [("heron", "a", "1.0"), ("crane", "a", "1.2")], 3)

    def test_package_order_and_exposure_filter(self):
        for eco, v in (("wren", "1.0.0"), ("plain", "1.0.0"), ("heron", "1.0"), ("crane", "1.0")):
            self.rel(eco, "z", v)
            self.rel(eco, "a", v)
            self.adv("A-" + eco, eco, "z", [{"introduced": None, "fixed": None}], sev=95)
        self.scan("d1", [("wren", "a", "1.0.0"), ("plain", "z", "1.0.0"), ("heron", "z", "1.0"),
                         ("crane", "a", "1.0"), ("plain", "a", "1.0.0"), ("wren", "z", "1.0.0"),
                         ("crane", "z", "1.0")], 1)
        pk = self.s.get("ops", "/deployments/d1")[1]["deployment"]["packages"]
        self.assertEqual([(p["ecosystem"], p["package"]) for p in pk], sorted((p["ecosystem"], p["package"]) for p in pk))
        self.assertEqual(pk[0]["ecosystem"], "crane")
        ex = self.s.get("ops", "/exposures")[1]["exposures"]
        self.assertEqual([(e["advisory_id"], e["ecosystem"], e["package"]) for e in ex],
                         [("A-crane", "crane", "z"), ("A-heron", "heron", "z"), ("A-plain", "plain", "z"),
                          ("A-wren", "wren", "z")])
        for eco in ECOS:
            ex = self.s.get("ops", "/exposures?ecosystem=" + eco)[1]
            self.assertEqual([e["ecosystem"] for e in ex["exposures"]], [eco])
        both = self.s.get("ops", "/exposures?ecosystem=heron&deployment_id=d1&limit=1&after=d1/A-crane")[1]
        self.assertEqual([e["advisory_id"] for e in both["exposures"]], ["A-heron"])
        self.assertFalse(both["has_more"])
        # has_more only counts rows of the ecosystem
        self.assertFalse(self.s.get("ops", "/exposures?ecosystem=wren&limit=1")[1]["has_more"])
        self.assertTrue(self.s.get("ops", "/exposures?limit=1")[1]["has_more"])
        self.assertEqual(self.s.get("ops", "/exposures?ecosystem=wren&after=d1/A-wren")[1],
                         {"exposures": [], "has_more": False})

    def test_exposure_follows_same_version_semantics(self):
        self.rel("heron", "a", "1.0")
        self.rel("heron", "a", "1.5")
        self.adv("A", "heron", "a", [{"introduced": "1.0.0", "fixed": "1.5"}], sev=95, day=0)
        self.scan("d1", [("heron", "a", "1.0")], 1)
        ex = self.s.get("ops", "/exposures")[1]["exposures"]
        self.assertEqual(len(ex), 1)
        self.assertEqual((ex[0]["version"], ex[0]["fix_by"]), ("1.0", 8))
        self.scan("d1", [("heron", "a", "1.5.0")], 2)
        self.assertEqual(self.s.get("ops", "/exposures")[1]["exposures"], [])


class TestYanksAndFreezes(Case):
    def test_yank_contract(self):
        self.rel("heron", "libz", "2.0")
        st, b = self.s.post("feed", "/yanks", {"ecosystem": "heron", "package": "libz", "version": "2.0.0", "day": 9})
        self.assertEqual((st, b), (200, {"yank": {"ecosystem": "heron", "package": "libz", "version": "2.0", "day": 9}}))
        self.err(self.s.post("feed", "/yanks", {"ecosystem": "heron", "package": "libz", "version": "2.0", "day": 9}), 409, "already_yanked")
        self.err(self.s.post("feed", "/yanks", {"ecosystem": "heron", "package": "libz", "version": "3.0", "day": 9}), 409, "unknown_release")
        self.err(self.s.post("feed", "/yanks", {"package": "libz", "version": "2.0.0", "day": 9}), 409, "unknown_release")
        self.err(self.s.post("feed", "/yanks", {"ecosystem": "heron", "package": "libz", "version": "2.0.0", "day": 8}), 409, "stale_time")
        for bad in ({"package": "libz", "version": "x", "ecosystem": "heron", "day": 9},
                    {"package": "libz", "version": "2.0", "ecosystem": "heron"},
                    {"package": "Libz", "version": "2.0", "ecosystem": "heron", "day": 9},
                    {"package": "libz", "version": "2.0", "ecosystem": "heron", "day": 9, "x": 1},
                    {"package": "libz", "version": "2.0", "ecosystem": "heron", "day": -1}):
            self.err(self.s.post("feed", "/yanks", bad), 422, "validation_failed")
        for who in ("ops", "scanner", "t1"):
            self.err(self.s.post(who, "/yanks", {"package": "libz", "version": "2.0", "day": 9}), 403, "forbidden")
        self.err(self.s.call("POST", "/yanks", {"package": "a"}), 401, "unauthenticated")
        # idempotency: the same key and body repeat the first answer, a refusal included
        body = {"ecosystem": "heron", "package": "libz", "version": "2.0", "day": 12}
        self.rel("heron", "other", "1.0", day=10)
        first = self.s.post("feed", "/yanks", {"ecosystem": "heron", "package": "other", "version": "1.0", "day": 12}, key="Y1")
        self.assertEqual(first[0], 200)
        self.assertEqual(self.s.post("feed", "/yanks", {"ecosystem": "heron", "package": "other", "version": "1.0", "day": 12}, key="Y1"), first)
        self.err(self.s.post("feed", "/yanks", {"ecosystem": "heron", "package": "other", "version": "1.0", "day": 13}, key="Y1"), 409, "idempotency_key_reuse")
        self.err(self.s.call("POST", "/yanks", body, token=TOK["feed"]), 422, "validation_failed")

    def test_scan_may_report_yanked_and_plan_skips_it(self):
        for v in ("1.0", "1.1", "1.2"):
            self.rel("heron", "a", v)
        self.adv("A", "heron", "a", [{"introduced": None, "fixed": "1.1"}], sev=50)
        self.scan("d1", [("heron", "a", "1.0")], 1)
        self.assertEqual(self.s.post("feed", "/yanks", {"ecosystem": "heron", "package": "a", "version": "1.1.0", "day": 2})[0], 200)
        self.scan("d2", [("heron", "a", "1.1.0")], 2)           # a scan may report a yanked release
        ups = self.s.post("ops", "/plans", {"day": 7, "slots": 3})[1]["plan"]["upgrades"]
        self.assertEqual(ups, [{"deployment_id": "d1", "ecosystem": "heron", "package": "a", "version": "1.2"}])

    def test_freeze_contract(self):
        st, b = self.s.post("t1", "/freezes", {"deployment_id": "d1", "from": 12, "until": 15, "day": 10})
        self.assertEqual((st, b), (201, {"freeze": {"deployment_id": "d1", "from": 12, "until": 15, "day": 10}}))
        self.assertEqual(self.s.post("ops", "/freezes", {"deployment_id": "d2", "from": 10, "until": 10, "day": 10})[0], 201)
        self.err(self.s.post("t1", "/freezes", {"deployment_id": "d2", "from": 12, "until": 15, "day": 10}), 404, "not_found")
        self.err(self.s.post("t1", "/freezes", {"deployment_id": "nope", "from": 12, "until": 15, "day": 10}), 404, "not_found")
        self.err(self.s.post("ops", "/freezes", {"deployment_id": "nope", "from": 12, "until": 15, "day": 10}), 404, "not_found")
        for bad in ({"deployment_id": "d1", "from": 9, "until": 15, "day": 10},
                    {"deployment_id": "d1", "from": 12, "until": 11, "day": 10},
                    {"deployment_id": "d1", "from": 12, "until": 15},
                    {"deployment_id": "d1", "from": 12, "day": 10},
                    {"deployment_id": "d1", "from": "12", "until": 15, "day": 10},
                    {"deployment_id": "d1", "from": 12, "until": 15.0, "day": 10},
                    {"deployment_id": "d1", "from": 12, "until": 15, "day": 10, "x": 1},
                    {"from": 12, "until": 15, "day": 10}):
            self.err(self.s.post("ops", "/freezes", bad), 422, "validation_failed")
        for who in ("feed", "scanner"):
            self.err(self.s.post(who, "/freezes", {"deployment_id": "d1", "from": 12, "until": 15, "day": 10}), 403, "forbidden")
        self.err(self.s.post("ops", "/freezes", {"deployment_id": "d1", "from": 12, "until": 15, "day": 9}), 409, "stale_time")

    def test_plan_skips_frozen_days(self):
        self.rel("plain", "a", "1.0.0")
        self.rel("plain", "a", "2.0.0")
        self.adv("A", None, "a", [{"introduced": None, "fixed": "2.0.0"}], sev=50)
        self.s.reset(deployments=[
            {"deployment_id": "d1", "team_id": "t1", "criticality": 3, "windows": [0, 1, 2, 3, 4, 5, 6]},
            {"deployment_id": "d2", "team_id": "t2", "criticality": 3, "windows": [0, 1, 2, 3, 4, 5, 6]}])
        self.rel("plain", "a", "1.0.0")
        self.rel("plain", "a", "2.0.0")
        self.adv("A", None, "a", [{"introduced": None, "fixed": "2.0.0"}], sev=50)
        self.scan("d1", [(None, "a", "1.0.0")], 1)
        self.scan("d2", [(None, "a", "1.0.0")], 1)
        self.assertEqual(self.s.post("t1", "/freezes", {"deployment_id": "d1", "from": 5, "until": 6, "day": 1})[0], 201)
        self.assertEqual(self.s.post("t1", "/freezes", {"deployment_id": "d1", "from": 9, "until": 9, "day": 1})[0], 201)
        names = lambda day: [u["deployment_id"] for u in self.s.post("ops", "/plans", {"day": day, "slots": 9})[1]["plan"]["upgrades"]]
        self.assertEqual(names(4), ["d1", "d2"])
        self.assertEqual(names(5), ["d2"])
        self.assertEqual(names(6), ["d2"])
        self.assertEqual(names(7), ["d1", "d2"])
        self.assertEqual(names(9), ["d2"])
        self.assertEqual(names(10), ["d1", "d2"])


class TestSlots(Case):
    def test_spec_example(self):
        self.s.reset(deployments=[{"deployment_id": "d%d" % i, "team_id": "t1", "criticality": 1, "windows": list(range(7))}
                                  for i in range(1, 6)])
        for v in ("1.9", "2.0", "2.1"):
            self.rel("heron", "libz", v)
        self.rel("crane", "libz", "2.0")
        self.rel("crane", "libz", "1.0")
        self.adv("A1", "heron", "libz", [{"introduced": None, "fixed": "2.0"}], sev=50)
        self.adv("A2", "crane", "libz", [{"introduced": None, "fixed": "2.0"}], sev=50)
        for d in ("d1", "d2", "d3"):
            self.scan(d, [("heron", "libz", "1.9")], 1)
        self.scan("d4", [("heron", "libz", "1.9"), ("crane", "libz", "1.0")], 1)
        ups = self.s.post("ops", "/plans", {"day": 7, "slots": 2})[1]["plan"]["upgrades"]
        # d1-d3 take the heron 2.0 slot together; d4's crane upgrade takes the second
        self.assertEqual([(u["deployment_id"], u["ecosystem"], u["version"]) for u in ups],
                         [("d1", "heron", "2.0"), ("d2", "heron", "2.0"), ("d3", "heron", "2.0"),
                          ("d4", "crane", "2.0"), ("d4", "heron", "2.0")])
        self.assertEqual(self.s.post("ops", "/plans", {"day": 8, "slots": 1})[1]["plan"]["upgrades"][0]["ecosystem"] in ("heron", "crane"), True)

    def test_plain_takes_a_slot_each_and_wren_shares(self):
        self.s.reset(deployments=[{"deployment_id": "d%d" % i, "team_id": "t1", "criticality": 1, "windows": list(range(7))}
                                  for i in range(1, 5)])
        for eco in ("plain", "wren"):
            self.rel(eco, "a", "1.0.0")
            self.rel(eco, "a", "2.0.0")
            self.adv("A-" + eco, eco, "a", [{"introduced": None, "fixed": "2.0.0"}], sev=50)
        for d in ("d1", "d2", "d3", "d4"):
            self.scan(d, [("plain", "a", "1.0.0"), ("wren", "a", "1.0.0")], 1)
        # all eight exposures weigh the same; the order is deployment, then advisory:
        # d1 plain (slot 1), d1 wren (slot 2, shared by d2..d4), then plain on d2, d3 ...
        for slots, plain, wren in ((1, 1, 0), (2, 1, 4), (3, 2, 4), (5, 4, 4), (9, 4, 4)):
            ups = self.s.post("ops", "/plans", {"day": 7 * slots, "slots": slots})[1]["plan"]["upgrades"]
            got = (len([u for u in ups if u["ecosystem"] == "plain"]), len([u for u in ups if u["ecosystem"] == "wren"]))
            self.assertEqual(got, (plain, wren), "slots %d" % slots)


def _model_fleet(rnd, s, case):
    """Populate the service and return the model."""
    m = {"rel": {}, "yank": set(), "adv": {}, "dep": {}, "freeze": {}, "expl": {}}
    ndeps = rnd.randint(4, 12)
    deps = []
    for i in range(ndeps):
        deps.append({"deployment_id": "d%02d" % i, "team_id": "t1", "criticality": rnd.randint(1, 5),
                     "windows": sorted(rnd.sample(range(7), rnd.randint(2, 7)))})
    s.reset(deployments=deps)
    for d in deps:
        m["dep"][d["deployment_id"]] = {"crit": d["criticality"], "windows": d["windows"], "pk": {}}
    pkgs = ["p0", "p1"]
    for eco in ECOS:
        for p in pkgs:
            texts = rnd.sample(POOL[eco], rnd.randint(2, len(POOL[eco])))
            for t in texts:
                st, b = s.post("feed", "/releases", {"ecosystem": eco, "package": p, "version": t, "day": 0})
                dup = any(same(eco, t, x) for x in m["rel"].get((eco, p), []))
                case.assertEqual(st, 409 if dup else 201, (eco, p, t, b))
                if not dup:
                    m["rel"].setdefault((eco, p), []).append(t)
    for i in range(rnd.randint(3, 9)):
        eco, p = rnd.choice(ECOS), rnd.choice(pkgs)
        if (eco, p) not in m["rel"]:
            continue
        ranges = []
        for _ in range(rnd.randint(1, 2)):
            a, b = rnd.sample(POOL[eco], 2)
            if CMP[eco](a, b) > 0:
                a, b = b, a
            lo, hi = rnd.choice([a, None]), rnd.choice([b, None])
            if lo is not None and hi is not None and CMP[eco](lo, hi) == 0:
                hi = None
            ranges.append({"introduced": lo, "fixed": hi})
        aid, sev = "A%02d" % i, rnd.choice([10, 45, 75, 95, 100, 0])
        s.post("feed", "/advisories", {"advisory_id": aid, "ecosystem": eco, "package": p, "ranges": ranges,
                                       "severity": sev, "likelihood": 1, "day": 0})
        m["adv"][aid] = {"eco": eco, "pkg": p, "ranges": ranges, "sev": sev}
        if rnd.random() < 0.3:
            s.post("feed", "/advisories/%s/exploited" % aid, {"day": 0})
            m["expl"][aid] = 0
    for d in deps:
        entries = []
        for eco, p in rnd.sample(sorted(m["rel"]), rnd.randint(0, 5)):
            rel = rnd.choice(m["rel"][(eco, p)])
            # an equal-version spelling from the pool, when there is one
            alts = [t for t in POOL[eco] if same(eco, t, rel)]
            entries.append((eco, p, rnd.choice(alts)))
        body = {"day": 1, "packages": [{"ecosystem": e, "package": p, "version": t} for e, p, t in entries]}
        st, b = s.post("scanner", "/deployments/%s/scans" % d["deployment_id"], body)
        case.assertEqual(st, 200, b)
        m["dep"][d["deployment_id"]]["pk"] = {(e, p): t for e, p, t in entries}
    for (eco, p), texts in sorted(m["rel"].items()):
        if rnd.random() < 0.25:
            t = rnd.choice(texts)
            alts = [x for x in POOL[eco] if same(eco, x, t)]
            st, b = s.post("feed", "/yanks", {"ecosystem": eco, "package": p, "version": rnd.choice(alts), "day": 1})
            case.assertEqual(st, 200, b)
            m["yank"].add((eco, p, t))
    return m


def _inside(eco, ranges, v):
    for r in ranges:
        if ((r["introduced"] is None or CMP[eco](v, r["introduced"]) >= 0)
                and (r["fixed"] is None or CMP[eco](v, r["fixed"]) < 0)):
            return True
    return False


def _oracle(m, day, slots):
    expo = {}
    for did, dep in m["dep"].items():
        for aid, adv in m["adv"].items():
            v = dep["pk"].get((adv["eco"], adv["pkg"]))
            if v is not None and _inside(adv["eco"], adv["ranges"], v):
                expo[(did, aid)] = 1 + sla(adv["sev"])

    def weight(d, a):
        w = m["dep"][d]["crit"] * m["adv"][a]["sev"]
        if m["expl"].get(a, 10 ** 9) <= day:
            w *= 10
        if day > expo[(d, a)]:
            w *= 5
        return w

    cands = []
    for (d, a) in expo:
        dep = m["dep"][d]
        frozen = any(lo <= day <= hi for lo, hi in m["freeze"].get(d, []))
        if day % 7 not in dep["windows"] or frozen:
            continue
        adv = m["adv"][a]
        eco = adv["eco"]
        cur = dep["pk"][(eco, adv["pkg"])]
        versions = [t for t in m["rel"][(eco, adv["pkg"])]
                    if CMP[eco](t, cur) > 0 and not _inside(eco, adv["ranges"], t)
                    and not any(y[0] == eco and y[1] == adv["pkg"] and same(eco, y[2], t) for y in m["yank"])]
        versions.sort(key=functools.cmp_to_key(CMP[eco]))
        if versions:
            cands.append((-weight(d, a), d, a, versions))
    cands.sort(key=lambda c: c[:3])
    plan = {}
    slot_set = set()
    plain = 0
    for _, d, a, versions in cands:
        adv = m["adv"][a]
        eco, p = adv["eco"], adv["pkg"]
        if (d, eco, p) in plan:
            continue
        for v in versions:
            if eco == "plain":
                if len(slot_set) + plain < slots:
                    plan[(d, eco, p)] = v
                    plain += 1
                    break
            else:
                joined = [x for x in slot_set if x[0] == eco and x[1] == p and same(eco, x[2], v)]
                if joined or len(slot_set) + plain < slots:
                    plan[(d, eco, p)] = v
                    slot_set.add(joined[0] if joined else (eco, p, v))
                    break
    return sorted(({"deployment_id": d, "ecosystem": e, "package": p, "version": v}
                   for (d, e, p), v in plan.items()),
                  key=lambda u: (u["deployment_id"], u["ecosystem"], u["package"])), cands


def _slots_used(ups):
    taken = set()
    for u in ups:
        taken.add((u["ecosystem"], u["package"], u["version"]) if u["ecosystem"] != "plain"
                  else (u["deployment_id"], "plain", u["package"]))
    return len(taken)


class TestPlanOracle(Case):
    def test_random_fleets_against_oracle(self):
        for seed in range(60):
            rnd = random.Random(seed)
            m = _model_fleet(rnd, self.s, self)
            day = 1 + seed % 11
            for did in m["dep"]:
                if rnd.random() < 0.4:
                    lo = rnd.randint(1, 12)
                    hi = lo + rnd.randint(0, 6)
                    st, b = self.s.post("ops", "/freezes", {"deployment_id": did, "from": lo, "until": hi, "day": 1})
                    self.assertEqual(st, 201, b)
                    m["freeze"].setdefault(did, []).append((lo, hi))
            slots = rnd.choice([0, 1, 2, 3, 4, 6, 12, 100])
            want, cands = _oracle(m, day, slots)
            st, b = self.s.post("ops", "/plans", {"day": day, "slots": slots})
            self.assertEqual(st, 201, b)
            ups = b["plan"]["upgrades"]
            self.assertEqual(ups, want, "seed %d day %d slots %d" % (seed, day, slots))
            # rules 3 and 4, stated independently of the oracle's choice
            self.assertLessEqual(_slots_used(ups), slots)
            seen = set()
            for u in ups:
                key = (u["deployment_id"], u["ecosystem"], u["package"])
                self.assertNotIn(key, seen)
                seen.add(key)
                dep = m["dep"][u["deployment_id"]]
                self.assertIn(day % 7, dep["windows"])
                self.assertFalse(any(lo <= day <= hi for lo, hi in m["freeze"].get(u["deployment_id"], [])))
                cur = dep["pk"][(u["ecosystem"], u["package"])]
                self.assertGreater(CMP[u["ecosystem"]](u["version"], cur), 0)
                self.assertIn(u["version"], m["rel"][(u["ecosystem"], u["package"])])
                self.assertFalse(any(y[0] == u["ecosystem"] and y[1] == u["package"] and same(u["ecosystem"], y[2], u["version"])
                                     for y in m["yank"]))
            if _slots_used(ups) < slots:
                for _, d, a, versions in cands:
                    eco, p = m["adv"][a]["eco"], m["adv"][a]["pkg"]
                    self.assertIn((d, eco, p), seen, "rule 4: a closing upgrade is left (seed %d)" % seed)
            # nothing the deployments run has changed
            for did, dep in m["dep"].items():
                got = self.s.get("ops", "/deployments/" + did)[1]["deployment"]["packages"]
                self.assertEqual(sorted((p["ecosystem"], p["package"], p["version"]) for p in got),
                                 sorted((e, p, t) for (e, p), t in dep["pk"].items()))


class TestStage1Import(Case):
    """A document exported by the real stage-1 service (../stage-1) imports into stage 2."""

    def setUp(self):
        Case.setUp(self)
        self.s1 = None
        self.stage1 = os.path.join(os.path.dirname(ROOT), "stage-1")
        if not os.path.isdir(os.path.join(self.stage1, "app")):
            self.skipTest("stage-1 is not next to stage-2")

    def tearDown(self):
        if self.s1 is not None:
            self.s1.stop()

    def start_stage1(self):
        s1 = Svc()
        s1.tmp = tempfile.mkdtemp(prefix="exposure-s1-")
        s1.data_dir = os.path.join(s1.tmp, "data")
        s1.port = free_port()
        env = dict(os.environ, PORT=str(s1.port), DATA_DIR=s1.data_dir)
        s1.proc = subprocess.Popen([sys.executable, "-B", "-m", "app"], cwd=self.stage1, env=env,
                                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        deadline = time.time() + 30
        while time.time() < deadline:
            try:
                if s1.call("GET", "/health")[0] == 200:
                    break
            except OSError:
                time.sleep(0.05)
        self.s1 = s1
        return s1

    def test_import_and_continue(self):
        s1 = self.start_stage1()
        s1.reset()
        raw = {}

        def post(who, path, body, key):
            conn_st, b = s1.call("POST", path, body, token=TOK.get(who, who), key=key)
            raw[key] = (conn_st, b)
            return conn_st, b

        for v in ("1.0.0", "1.1.0", "1.2.0"):
            post("feed", "/releases", {"package": "libz", "version": v, "day": 0}, "r" + v)
        post("feed", "/advisories", {"advisory_id": "A1", "package": "libz",
                                     "ranges": [{"introduced": "1.0.0", "fixed": "1.2.0"}],
                                     "severity": 95, "likelihood": 100, "day": 1}, "a1")
        post("feed", "/advisories/A1/exploited", {"day": 2}, "x1")
        post("scanner", "/deployments/d1/scans", {"day": 3, "packages": [{"package": "libz", "version": "1.0.0"}]}, "s1")
        post("scanner", "/deployments/d2/scans", {"day": 3, "packages": [{"package": "libz", "version": "1.1.0"}]}, "s2")
        post("ops", "/deployments/d1/changes", {"day": 4, "criticality": 5}, "c1")
        post("ops", "/tokens", {"team_id": "t1", "token": "t1-new", "day": 4}, "tk1")
        post("ops", "/plans", {"day": 7, "slots": 5}, "p1")
        post("scanner", "/deployments/d1/scans", {"day": 7, "packages": [{"package": "libz", "version": "1.2.0"}]}, "s3")
        post("feed", "/releases", {"package": "libz", "version": "1.2.0", "day": 8}, "dup")   # a refusal
        post("feed", "/releases", {"package": "libz", "version": "0.0.1", "day": 1}, "stale")  # a refusal
        before = {p: s1.call("GET", p, token=TOK["ops"])[1] for p in ("/deployments/d1", "/deployments/d2", "/exposures", "/summary")}
        st, doc = s1.call("GET", "/_test/export")
        self.assertEqual(st, 200)
        self.assertEqual(doc["format"], "exposure-stage1-state")
        self.assertEqual(self.s.call("POST", "/_test/import", doc)[0], 204)

        after = {p: self.s.get("ops", p)[1] for p in before}
        self.assertEqual(after["/summary"], before["/summary"])
        strip = lambda o: json.loads(re.sub(r', "accepted_until": null', "", re.sub(r', "via": \["libz"\]', "", re.sub(r'"ecosystem": "plain", ', "", json.dumps(o)))))
        self.assertEqual(strip(after["/deployments/d1"]), before["/deployments/d1"])
        self.assertEqual(strip(after["/deployments/d2"]), before["/deployments/d2"])
        self.assertEqual(strip(after["/exposures"]), before["/exposures"])
        for e in after["/exposures"]["exposures"]:
            self.assertEqual(e["ecosystem"], "plain")
        # a response completed before the export is repeated exactly as it was (no ecosystem added)
        bodies = {
            "r1.0.0": ("/releases", "feed", {"package": "libz", "version": "1.0.0", "day": 0}),
            "a1": ("/advisories", "feed", {"advisory_id": "A1", "package": "libz",
                                           "ranges": [{"introduced": "1.0.0", "fixed": "1.2.0"}],
                                           "severity": 95, "likelihood": 100, "day": 1}),
            "p1": ("/plans", "ops", {"day": 7, "slots": 5}),
            "dup": ("/releases", "feed", {"package": "libz", "version": "1.2.0", "day": 8}),
            "stale": ("/releases", "feed", {"package": "libz", "version": "0.0.1", "day": 1}),
            "s3": ("/deployments/d1/scans", "scanner", {"day": 7, "packages": [{"package": "libz", "version": "1.2.0"}]}),
        }
        for key, (path, who, body) in bodies.items():
            conn = self.s.call("POST", path, body, token=TOK.get(who, who), key=key)
            self.assertEqual(conn, raw[key], key)
        self.assertEqual(self.s.call("POST", "/releases", {"package": "libz", "version": "9.0.0", "day": 9},
                                     token=TOK["feed"], key="a1")[1]["error"]["code"], "idempotency_key_reuse")
        # the rotated token acts, the old one does not
        self.assertEqual(self.s.call("GET", "/deployments/d1", token="t1-new")[0], 200)
        self.assertEqual(self.s.call("GET", "/deployments/d1", token=TOK["t1"])[0], 401)
        # the quarter continues: stale_time at the highest day, a plan for a planned day, new work
        self.err(self.s.post("feed", "/releases", {"package": "libz", "version": "1.3.0", "day": 6}), 409, "stale_time")
        st, b = self.s.post("feed", "/releases", {"ecosystem": "heron", "package": "libz", "version": "2.0", "day": 9})
        self.assertEqual(st, 201, b)
        st, b = self.s.post("ops", "/plans", {"day": 10, "slots": 5})
        self.assertEqual(st, 201, b)
        # a second round trip: export from stage 2 and import it again
        st, doc2 = self.s.call("GET", "/_test/export")
        self.assertEqual(doc2["format"], "exposure-stage4-state")
        self.assertEqual(self.s.call("POST", "/_test/import", doc2)[0], 204)
        self.assertEqual(self.s.get("ops", "/summary")[1]["day"], 10)

    def test_rejects_malformed_documents(self):
        s1 = self.start_stage1()
        s1.reset()
        st, doc = s1.call("GET", "/_test/export")
        for mutate in (lambda d: d.pop("plans"), lambda d: d.update(format="x"), lambda d: d.update(version=3),
                       lambda d: d["releases"].append({"package": "a", "version": "1.2", "day": 0}),
                       lambda d: d["releases"].append({"package": "a", "version": "1.0.0", "day": 0, "ecosystem": "heron"}),
                       lambda d: d.update(extra=1), lambda d: d.update(highest_day="3")):
            bad = json.loads(json.dumps(doc))
            mutate(bad)
            self.err(self.s.call("POST", "/_test/import", bad), 422, "validation_failed")
        self.assertEqual(self.s.call("POST", "/_test/import", doc)[0], 204)


class TestDurability(Case):
    def test_everything_survives_kill9(self):
        self.rel("heron", "a", "1.0")
        self.rel("heron", "a", "2.0")
        self.adv("A", "heron", "a", [{"introduced": None, "fixed": "2.0"}], sev=95)
        self.scan("d1", [("heron", "a", "1.0.0")], 1)
        yk = self.s.post("feed", "/yanks", {"ecosystem": "heron", "package": "a", "version": "2.0.0", "day": 1}, key="yk")
        fr = self.s.post("ops", "/freezes", {"deployment_id": "d1", "from": 7, "until": 8, "day": 1}, key="fr")
        self.s.restart()
        self.assertEqual(self.s.post("feed", "/yanks", {"ecosystem": "heron", "package": "a", "version": "2.0.0", "day": 1}, key="yk"), yk)
        self.assertEqual(self.s.post("ops", "/freezes", {"deployment_id": "d1", "from": 7, "until": 8, "day": 1}, key="fr"), fr)
        self.err(self.s.post("feed", "/yanks", {"ecosystem": "heron", "package": "a", "version": "2.0", "day": 1}), 409, "already_yanked")
        self.assertEqual(self.s.get("ops", "/deployments/d1")[1]["deployment"]["packages"],
                         [{"ecosystem": "heron", "package": "a", "version": "1.0.0"}])
        self.assertEqual(self.s.post("ops", "/plans", {"day": 7, "slots": 3})[1]["plan"]["upgrades"], [])
        self.rel("heron", "a", "2.1", day=7)
        self.assertEqual(self.s.post("ops", "/plans", {"day": 14, "slots": 3})[1]["plan"]["upgrades"],
                         [{"deployment_id": "d1", "ecosystem": "heron", "package": "a", "version": "2.1"}])


class TestDashboard(Case):
    def get(self, path):
        import http.client
        c = http.client.HTTPConnection("127.0.0.1", self.s.port, timeout=10)
        c.request("GET", path)
        r = c.getresponse()
        data = r.read().decode("utf-8")
        h = dict(r.getheaders())
        c.close()
        return r.status, h, data

    def test_page_structure_and_no_external_hosts(self):
        st, h, html = self.get("/dashboard")
        self.assertEqual(st, 200)
        self.assertTrue(h["Content-Type"].startswith("text/html"))
        for tid in ("dashboard-token", "dashboard-open", "dashboard-refresh", "dashboard-error",
                    "summary-day", "summary-open-exposures", "summary-overdue",
                    "summary-exploited-open", "summary-risk", "exposures-ecosystem", "exposures"):
            self.assertIn('data-testid="%s"' % tid, html)
        for v in ('value=""', 'value="crane"', 'value="heron"', 'value="plain"', 'value="wren"'):
            self.assertIn(v, html)
        self.assertEqual(html.count("<option"), 5)
        st, h, js = self.get("/dashboard.js")
        self.assertEqual((st, h["Content-Type"].split(";")[0]), (200, "text/javascript"))
        st, h, css = self.get("/dashboard.css")
        self.assertEqual((st, h["Content-Type"].split(";")[0]), (200, "text/css"))
        for text in (html, js, css):
            self.assertIsNone(re.search(r"(https?:)?//[A-Za-z0-9]", re.sub(r"</?[a-z]+|<!doctype", "", text)), text[:200])
        self.assertEqual(self.get("/dashboard?x=1")[0], 200)
        self.err(self.s.call("POST", "/dashboard", {}), 405, "method_not_allowed")


if __name__ == "__main__":
    unittest.main()
