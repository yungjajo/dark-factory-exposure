"""Version syntax and total order for the four ecosystems (stage-2 spec "Versions").

``parse(ecosystem, text)`` returns a *key*: a tuple of ints/tuples such that two texts are the
same version exactly when their keys are equal, and one is older exactly when its key is
smaller.  Keys of one ecosystem are only ever compared with keys of the same ecosystem.
Any text that is not a version of the ecosystem (or is longer than 64 characters, or is not
a string) raises ``ValueError``.
"""
import re

ECOSYSTEMS = ("crane", "heron", "plain", "wren")   # in name order
MAX_LEN = 64

_N = r"(?:0|[1-9][0-9]{0,8})"
_NUM = re.compile(_N)
_PLAIN = re.compile(r"(%s)\.(%s)\.(%s)" % (_N, _N, _N))
_IDENT = r"[0-9A-Za-z-]+"
_WREN = re.compile(r"(%s)\.(%s)\.(%s)(?:-(%s(?:\.%s)*))?(?:\+(%s(?:\.%s)*))?"
                   % (_N, _N, _N, _IDENT, _IDENT, _IDENT, _IDENT))
_HERON = re.compile(r"(?:(%s)!)?(%s(?:\.%s){0,4})(?:(a|b|rc)(%s)|\.(post|dev)(%s))?"
                    % (_N, _N, _N, _N, _N))
_CRANE_CHARS = re.compile(r"[0-9A-Za-z.+~]+")
_DIGITS = re.compile(r"[0-9]+")


def _bad(eco, text):
    raise ValueError("not a %s version" % eco)


def _plain(text):
    m = _PLAIN.fullmatch(text)
    if not m:
        _bad("plain", text)
    return (int(m.group(1)), int(m.group(2)), int(m.group(3)))


def _wren(text):
    m = _WREN.fullmatch(text)
    if not m:
        _bad("wren", text)
    pre = m.group(4)
    if pre is None:
        key = (1,)                              # no pre-release: newer than any pre-release
    else:
        idents = []
        for ident in pre.split("."):
            if ident.isdigit() and ident.isascii():
                if not _NUM.fullmatch(ident):
                    _bad("wren", text)
                idents.append((1, int(ident)))  # numeric: newer than alphanumeric
            else:
                idents.append((0, ident))
        key = (0, tuple(idents))
    return (int(m.group(1)), int(m.group(2)), int(m.group(3)), key)


_SUFFIX_RANK = {"dev": 0, "a": 1, "b": 2, "rc": 3, "post": 5}


def _heron(text):
    m = _HERON.fullmatch(text)
    if not m:
        _bad("heron", text)
    epoch = int(m.group(1)) if m.group(1) is not None else 0
    rel = [int(x) for x in m.group(2).split(".")]
    while rel and rel[-1] == 0:
        rel.pop()
    if m.group(3) is not None:
        suffix = (_SUFFIX_RANK[m.group(3)], int(m.group(4)))
    elif m.group(5) is not None:
        suffix = (_SUFFIX_RANK[m.group(5)], int(m.group(6)))
    else:
        suffix = (4, 0)
    return (epoch, tuple(rel), suffix)


def _char_key(c):
    if c == "~":
        return (0,)
    if c == ".":
        return (3,)
    if c == "+":
        return (4,)
    return (2, ord(c))          # a letter


_PAD = (((1,),), 0)             # what follows the end of a part: an empty run, then 0


def _part_key(s):
    pairs = []
    i = 0
    n = len(s)
    while i < n:
        j = i
        while j < n and not s[j].isdigit():
            j += 1
        k = j
        while k < n and s[k].isdigit():
            k += 1
        nd = tuple(_char_key(c) for c in s[i:j]) + ((1,),)
        pairs.append((nd, int(s[j:k]) if k > j else 0))
        i = k
    pairs.append(_PAD)
    return tuple(pairs)


def _crane_part(s, what):
    if not s or not _CRANE_CHARS.fullmatch(s):
        _bad("crane", s)
    for run in _DIGITS.findall(s):
        if len(run) > 9:
            _bad("crane", s)
    return s


def _crane(text):
    epoch = 0
    rest = text
    if ":" in text:
        e, rest = text.split(":", 1)
        if not _NUM.fullmatch(e) or ":" in rest:
            _bad("crane", text)
        epoch = int(e)
    revision = "0"
    if "-" in rest:
        rest, revision = rest.split("-", 1)
        if "-" in revision:
            _bad("crane", text)
    _crane_part(rest, text)
    if rest[0] not in "0123456789":
        _bad("crane", text)
    _crane_part(revision, text)
    return (epoch, _part_key(rest), _part_key(revision))


_PARSERS = {"plain": _plain, "wren": _wren, "heron": _heron, "crane": _crane}


def parse(eco, text):
    if type(text) is not str or len(text) > MAX_LEN:
        raise ValueError("not a %s version" % eco)
    return _PARSERS[eco](text)
