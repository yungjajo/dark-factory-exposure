"""Independent reference implementation of the Stage-2 version syntax/order, written from stage-2.md only."""
import re
from functools import cmp_to_key

NUM = r"(?:0|[1-9][0-9]{0,8})"
_num = re.compile(NUM)


def _isnum(s):
    return bool(_num.fullmatch(s))


def _cmp(a, b):
    return (a > b) - (a < b)


class Bad(ValueError):
    pass


# ---------------- plain
def parse_plain(s):
    p = s.split(".")
    if len(p) != 3 or not all(_isnum(x) for x in p):
        raise Bad(s)
    return tuple(int(x) for x in p)


def cmp_plain(a, b):
    return _cmp(parse_plain(a), parse_plain(b))


# ---------------- wren
_ident = re.compile(r"[0-9A-Za-z-]+")


def parse_wren(s):
    build = None
    if "+" in s:
        s, build = s.split("+", 1)
        ids = build.split(".")
        if not all(_ident.fullmatch(i) for i in ids):
            raise Bad(s)
    pre = None
    if "-" in s:
        s, pre = s.split("-", 1)
        ids = pre.split(".")
        for i in ids:
            if not _ident.fullmatch(i):
                raise Bad(i)
            if i.isdigit() and not _isnum(i):
                raise Bad(i)
        pre = ids
    core = parse_plain(s)
    return core, pre


def cmp_wren(a, b):
    (ca, pa), (cb, pb) = parse_wren(a), parse_wren(b)
    if ca != cb:
        return _cmp(ca, cb)
    if pa is None and pb is None:
        return 0
    if pa is None:
        return 1
    if pb is None:
        return -1
    for x, y in zip(pa, pb):
        if x == y:
            continue
        xn, yn = x.isdigit(), y.isdigit()
        if xn and yn:
            return _cmp(int(x), int(y))
        if xn:
            return 1
        if yn:
            return -1
        return _cmp(x, y)
    return _cmp(len(pa), len(pb))


# ---------------- heron
_her = re.compile(r"(?:(" + NUM + r")!)?(" + NUM + r"(?:\." + NUM + r"){0,4})(?:(a|b|rc)(" + NUM + r")|\.(post|dev)(" + NUM + r"))?")
_SUF = {"dev": 0, "a": 1, "b": 2, "rc": 3, None: 4, "post": 5}


def parse_heron(s):
    m = _her.fullmatch(s)
    if not m:
        raise Bad(s)
    epoch = int(m.group(1) or 0)
    rel = [int(x) for x in m.group(2).split(".")]
    kind = m.group(3) or m.group(5)
    n = int(m.group(4) or m.group(6) or 0)
    return epoch, rel, kind, n


def cmp_heron(a, b):
    ea, ra, ka, na = parse_heron(a)
    eb, rb, kb, nb = parse_heron(b)
    if ea != eb:
        return _cmp(ea, eb)
    L = max(len(ra), len(rb))
    ra = ra + [0] * (L - len(ra))
    rb = rb + [0] * (L - len(rb))
    if ra != rb:
        return _cmp(ra, rb)
    if ka != kb:
        return _cmp(_SUF[ka], _SUF[kb])
    return _cmp(na, nb)


# ---------------- crane
_cr = re.compile(r"[0-9A-Za-z.+~]+")


def _digit_runs_ok(s):
    return all(len(r) <= 9 for r in re.findall(r"[0-9]+", s))


def parse_crane(s):
    epoch = 0
    if ":" in s:
        e, s = s.split(":", 1)
        if not _isnum(e):
            raise Bad(e)
        epoch = int(e)
    rev = "0"
    if "-" in s:
        s, rev = s.split("-", 1)
    if not s or not s[0].isdigit() or not _cr.fullmatch(s) or not _digit_runs_ok(s):
        raise Bad(s)
    if not rev or not _cr.fullmatch(rev) or not _digit_runs_ok(rev):
        raise Bad(rev)
    return epoch, s, rev


def _w(c):
    if c is None:
        return 0
    if c == "~":
        return -1
    if c == ".":
        return 1000
    if c == "+":
        return 1001
    return 1 + ord(c)  # letters, by string order


def _runs(s):
    return re.findall(r"([^0-9]*)([0-9]*)", s)[:-1] or [("", "")]


def _cmp_part(a, b):
    ra, rb = _runs(a), _runs(b)
    for i in range(max(len(ra), len(rb))):
        na, da = ra[i] if i < len(ra) else ("", "")
        nb, db = rb[i] if i < len(rb) else ("", "")
        for k in range(max(len(na), len(nb))):
            x = _w(na[k]) if k < len(na) else 0
            y = _w(nb[k]) if k < len(nb) else 0
            if x != y:
                return _cmp(x, y)
        x, y = int(da or 0), int(db or 0)
        if x != y:
            return _cmp(x, y)
    return 0


def cmp_crane(a, b):
    ea, ua, ra = parse_crane(a)
    eb, ub, rb = parse_crane(b)
    if ea != eb:
        return _cmp(ea, eb)
    c = _cmp_part(ua, ub)
    return c or _cmp_part(ra, rb)


CMP = {"plain": cmp_plain, "wren": cmp_wren, "heron": cmp_heron, "crane": cmp_crane}
PARSE = {"plain": parse_plain, "wren": parse_wren, "heron": parse_heron, "crane": parse_crane}


def valid(eco, s):
    if not isinstance(s, str) or len(s) > 64:
        return False
    try:
        PARSE[eco](s)
        return True
    except Bad:
        return False


def cmp(eco, a, b):
    return CMP[eco](a, b)


def sort_versions(eco, vs):
    return sorted(vs, key=cmp_to_key(CMP[eco]))
