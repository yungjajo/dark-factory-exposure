"""Strict request validation helpers (spec sections 3 and 4).

Integers only for integer fields: booleans, floats (even 3.0) and strings are refused.
Everything raises ``Invalid`` which the service maps to ``422 validation_failed``.
"""
import json
import re

VERSION_RE = re.compile(r"(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})")
NAME_RE = re.compile(r"[a-z0-9][a-z0-9-]{0,63}")
ID_RE = re.compile(r"[A-Za-z0-9_.:-]{1,64}")

MAX_TOKEN_LEN = 4096


class Invalid(Exception):
    pass


def fail(message):
    raise Invalid(message)


def _bad_constant(name):
    raise ValueError("bad json constant " + name)


def _bad_float(text):
    raise ValueError("floats are not accepted")


def _pairs(pairs):
    obj = {}
    for k, v in pairs:
        if k in obj:
            raise ValueError("duplicate key")
        obj[k] = v
    return obj


def parse_json(raw):
    """Parse bytes into JSON; raises Invalid on anything unusual."""
    try:
        text = raw.decode("utf-8")
        return json.loads(
            text,
            parse_float=_bad_float,
            parse_constant=_bad_constant,
            object_pairs_hook=_pairs,
        )
    except (ValueError, RecursionError, UnicodeDecodeError) as exc:  # JSONDecodeError is a ValueError
        raise Invalid("malformed JSON body: %s" % (exc,))


def check_fields(obj, required, optional=(), what="body"):
    if type(obj) is not dict:
        fail("%s must be a JSON object" % what)
    for k in obj:
        if k not in required and k not in optional:
            fail("%s has unknown field %r" % (what, k))
    for k in required:
        if k not in obj:
            fail("%s is missing field %r" % (what, k))


def req_int(value, name, lo=None, hi=None):
    if type(value) is not int:
        fail("%s must be an integer" % name)
    if lo is not None and value < lo:
        fail("%s is out of range" % name)
    if hi is not None and value > hi:
        fail("%s is out of range" % name)
    return value


def req_day(value, name="day"):
    return req_int(value, name, lo=0)


def req_str(value, name):
    if type(value) is not str:
        fail("%s must be a string" % name)
    return value


def parse_version(value, name="version"):
    if type(value) is not str:
        fail("%s must be a string" % name)
    m = VERSION_RE.fullmatch(value)
    if not m:
        fail("%s is not a valid MAJOR.MINOR.PATCH version" % name)
    return (int(m.group(1)), int(m.group(2)), int(m.group(3)))


def fmt_version(t):
    return "%d.%d.%d" % t


def req_package(value, name="package"):
    if type(value) is not str or not NAME_RE.fullmatch(value):
        fail("%s is not a valid package name" % name)
    return value


def req_id(value, name):
    if type(value) is not str or not ID_RE.fullmatch(value):
        fail("%s is not a valid id" % name)
    return value


def req_token(value, name="token"):
    if type(value) is not str or not value or len(value) > MAX_TOKEN_LEN:
        fail("%s must be a non-empty string" % name)
    return value


def req_criticality(value):
    return req_int(value, "criticality", 1, 5)


def req_windows(value):
    if type(value) is not list or not value:
        fail("windows must be a non-empty list")
    seen = set()
    for w in value:
        req_int(w, "windows entry", 0, 6)
        if w in seen:
            fail("windows must be distinct")
        seen.add(w)
    return list(value)


def parse_ranges(value):
    """Return (ranges_out, ranges_internal)."""
    if type(value) is not list or not 1 <= len(value) <= 10:
        fail("ranges must hold 1 to 10 ranges")
    out = []
    internal = []
    for r in value:
        check_fields(r, ("introduced", "fixed"), what="range")
        lo = hi = None
        if r["introduced"] is not None:
            lo = parse_version(r["introduced"], "introduced")
        if r["fixed"] is not None:
            hi = parse_version(r["fixed"], "fixed")
        if lo is not None and hi is not None and not lo < hi:
            fail("introduced must be older than fixed")
        out.append({"introduced": None if lo is None else fmt_version(lo),
                    "fixed": None if hi is None else fmt_version(hi)})
        internal.append((lo, hi))
    return out, internal


def idem_key_valid(key):
    if key is None:
        return False
    if not 1 <= len(key) <= 200:
        return False
    for ch in key:
        o = ord(ch)
        if o < 0x20 or o > 0x7E:
            return False
    return True


def severity_sla(severity):
    if severity >= 90:
        return 7
    if severity >= 70:
        return 30
    if severity >= 40:
        return 90
    return 180
