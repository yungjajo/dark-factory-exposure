"""Transport-independent request handling: routing, auth, validation order, commit protocol.

Check order (spec section 4, architect decision D4):
  route -> 401 token -> 403 caller -> 404 path ids -> 422 body/header -> idempotent repeat
  -> 409 stale_time -> state checks.
All of it runs under one global lock, so check-replay-then-apply is atomic.  A mutation's
entry (state change + idempotency record + highest day) is made durable *before* the response
text is handed back to the transport.
"""
import hmac
import json
import os
import re
import threading
from urllib.parse import parse_qsl, unquote

from . import dashboard, planner
from .state import LATE_DAYS, State, fingerprint
from .store import Store
from .validate import (
    ID_RE, Invalid, check_fields, fail, idem_key_valid, parse_json, parse_ranges,
    parse_requires, parse_version, req_criticality, req_day, req_ecosystem, req_ecosystem_value, req_id, req_int,
    req_package, req_token, req_windows,
)

ALL_CALLERS = ("ops", "feed", "scanner", "team")
CACHED_READS = ("exposures", "summary", "get_deployment")


class Refusal(Exception):
    def __init__(self, status, code, message):
        Exception.__init__(self, message)
        self.status = status
        self.code = code
        self.message = message


def err_text(code, message):
    return json.dumps({"error": {"code": code, "message": message}})


def _route(method, pattern, name, roles, idem=False):
    return (method, re.compile(pattern), name, roles, idem)


ROUTES = [
    _route("GET", r"/health", "health", None),
    _route("GET", r"/dashboard", "dashboard", None),
    _route("GET", r"/dashboard\.js", "dashboard_js", None),
    _route("GET", r"/dashboard\.css", "dashboard_css", None),
    _route("POST", r"/_test/reset", "reset", None),
    _route("POST", r"/_test/import", "import", None),
    _route("GET", r"/_test/export", "export", None),
    _route("POST", r"/tokens", "tokens", ("ops",), True),
    _route("POST", r"/releases", "releases", ("feed",), True),
    _route("POST", r"/yanks", "yanks", ("feed",), True),
    _route("POST", r"/freezes", "freezes", ("team", "ops"), True),
    _route("POST", r"/advisories", "advisories", ("feed",), True),
    _route("GET", r"/advisories/([^/]*)", "get_advisory", ("ops",)),
    _route("POST", r"/advisories/([^/]*)/exploited", "exploited", ("feed",), True),
    _route("POST", r"/advisories/([^/]*)/amendments", "amendments", ("feed",), True),
    _route("POST", r"/advisories/([^/]*)/withdrawal", "withdrawal", ("feed",), True),
    _route("POST", r"/acceptances", "acceptances", ("team", "ops"), True),
    _route("POST", r"/deployments/([^/]*)/scans", "scans", ("scanner",), True),
    _route("GET", r"/deployments/([^/]*)", "get_deployment", ("team", "ops")),
    _route("POST", r"/deployments/([^/]*)/changes", "changes", ("ops",), True),
    _route("GET", r"/exposures", "exposures", ("team", "ops")),
    _route("POST", r"/plans", "plans", ("ops",), True),
    _route("GET", r"/summary", "summary", ("ops",)),
]


class Service(object):
    def __init__(self, data_dir, admin_token=None):
        self.admin_token = admin_token
        self.lock = threading.Lock()
        self.store = Store(data_dir)
        self.state = State()
        self.ready = False
        self.rcache = {}        # (route, scope, ids, query) -> response text of a read; cleared on any change

    def load(self):
        doc, entries = self.store.load()
        if doc is not None:
            self.state = State.from_doc(doc)
        for e in entries:
            self.state.apply(e)
        self.state.warm()
        self.state.live = True
        if self.store.entries_since_snapshot > 5000:
            self.store.write_snapshot(self.state.to_doc())
        self.ready = True

    def admin_allowed(self, headers):
        """Whether a request may use /_test/*: always without an ADMIN_TOKEN (the specification
        leaves these calls open), else only with it as the bearer token."""
        if self.admin_token is None:
            return True
        scheme, _, token = (headers.get("Authorization") or "").partition(" ")
        return scheme.lower() == "bearer" and hmac.compare_digest(
            token.encode("latin-1"), os.fsencode(self.admin_token))     # both as raw bytes

    # ---------------------------------------------------------------- entry
    def handle(self, method, target, headers, raw):
        """Return (status, body_text_or_None)."""
        try:
            return self._handle(method, target, headers, raw)
        except Refusal as r:
            return r.status, err_text(r.code, r.message)
        except Invalid as exc:
            return 422, err_text("validation_failed", str(exc))
        except Exception as exc:  # pragma: no cover - last resort
            return 500, err_text("internal_error", "internal error: %s" % type(exc).__name__)

    def _handle(self, method, target, headers, raw):
        path, _, query = target.partition("?")
        matched = None
        path_seen = False
        for r in ROUTES:
            m = r[1].fullmatch(path)
            if m:
                path_seen = True
                if r[0] == method:
                    matched = (r, m)
                    break
        if matched is None:
            if path_seen:
                raise Refusal(405, "method_not_allowed", "method not allowed")
            raise Refusal(404, "not_found", "no such route")
        (rmethod, _rx, name, roles, idem), m = matched
        if name == "health":
            if not self.ready:
                return 503, err_text("not_ready", "service is loading")
            return 200, json.dumps({"status": "ok"})
        if name in ("dashboard", "dashboard_js", "dashboard_css"):
            return 200, dashboard.asset(name)
        if not self.ready:
            return 503, err_text("not_ready", "service is loading")
        # JSON parse has no state dependence; do it before taking the lock, report it late.
        body = None
        body_error = None
        if method == "POST":
            try:
                body = parse_json(raw)
            except Invalid as exc:
                body_error = exc
        if name == "reset":
            if body_error:
                raise body_error
            return self._reset(body)
        if name == "import":
            if body_error:
                raise body_error
            return self._import(body)
        if name == "export":
            with self.lock:
                return 200, json.dumps(self.state.to_doc())
        with self.lock:
            st = self.state
            caller = self._authenticate(st, headers)
            kind = caller.split(":", 1)[0]
            if kind not in roles:
                raise Refusal(403, "forbidden", "caller may not make this call")
            ids = [unquote(g) for g in m.groups()]
            if name in CACHED_READS:
                key = (name, caller if kind == "team" else kind, tuple(ids), query)
                hit = self.rcache.get(key)
                if hit is not None:
                    return hit
                res = getattr(self, "_do_" + name)(st, caller, kind, ids, body, body_error,
                                                   headers, query)
                if res[0] == 200:
                    if len(self.rcache) >= 256:
                        self.rcache.clear()
                    self.rcache[key] = res
                return res
            return getattr(self, "_do_" + name)(st, caller, kind, ids, body, body_error,
                                                headers, query)

    # ----------------------------------------------------------------- auth
    @staticmethod
    def _authenticate(st, headers):
        h = headers.get("Authorization")
        if not h:
            raise Refusal(401, "unauthenticated", "missing token")
        parts = h.split(" ", 1)
        if len(parts) != 2 or parts[0].lower() != "bearer":
            raise Refusal(401, "unauthenticated", "expected a Bearer token")
        tok = parts[1]
        owner = st.token_owner.get(tok)
        if owner is None:
            try:
                owner = st.token_owner.get(tok.encode("latin-1").decode("utf-8"))
            except (UnicodeEncodeError, UnicodeDecodeError):
                owner = None
        if owner is None:
            raise Refusal(401, "unauthenticated", "unknown token")
        return owner

    # ------------------------------------------------------- reset / import
    def _reset(self, body):
        new = State.from_reset(body)
        new.live = True
        with self.lock:
            self.store.write_snapshot(new.to_doc())
            self.state = new
            self.rcache.clear()
        return 204, None

    def _import(self, body):
        new = State.from_doc(body)
        new.live = True
        with self.lock:
            self.store.write_snapshot(new.to_doc())
            self.state = new
            self.rcache.clear()
        return 204, None

    # ---------------------------------------------------------- mutation core
    def _mutate(self, st, scope, method, path, body, body_error, headers, validate, run, lag=0):
        """validate(body) -> parsed or raises Invalid; run(parsed) -> (entry, status, response).
        `lag`: how many days below the highest accepted day the request's day may be (scans:
        stage 4, "Late scans"); after an import of an older document a scan below the
        document's highest day is stale as well."""
        if body_error is not None:
            raise body_error
        parsed = validate(body)
        key = headers.get("Idempotency-Key")
        if not idem_key_valid(key):
            raise Invalid("Idempotency-Key header must be 1 to 200 printable characters")
        fp = fingerprint(method, path, body)
        rec = st.idem.get((scope, key))
        if rec is not None:
            if rec[0] == fp:
                return rec[1], rec[2]
            raise Refusal(409, "idempotency_key_reuse",
                          "idempotency key was used with a different request")
        day = body["day"]
        try:
            if day < (st.highest if not lag else max(st.highest - lag, st.scan_floor)):
                raise Refusal(409, "stale_time", "day is lower than the highest accepted day")
            entry, status, resp = run(parsed)
            text = json.dumps(resp)
        except Refusal as r:
            entry, status, text = {"t": "idem"}, r.status, err_text(r.code, r.message)
        entry["i"] = [scope, key, fp, status, text]
        if status in (200, 201):
            entry["hd"] = day
        self.store.append(entry)
        st.apply(entry)
        if entry["t"] != "idem":
            self.rcache.clear()
        return status, text

    @staticmethod
    def _scope(caller):
        return caller

    # --------------------------------------------------------------- tokens
    def _do_tokens(self, st, caller, kind, ids, body, body_error, headers, query):
        def validate(b):
            if type(b) is not dict:
                fail("body must be a JSON object")
            for k in b:
                if k not in ("token", "day", "team_id", "role", "feed", "scanner"):
                    fail("unknown field %r" % (k,))
            if "token" not in b or "day" not in b:
                fail("token and day are required")
            tok = req_token(b["token"])
            day = req_day(b["day"])
            sel = tuple(k for k in ("team_id", "role", "feed", "scanner") if k in b)
            if sel == ("team_id",) or (sel == ("team_id", "role") and b["role"] == "team"):
                return ("team", req_id(b["team_id"], "team_id"), tok, day)
            if sel == ("feed",) and b["feed"] is True:
                return ("feed", None, tok, day)
            if sel == ("scanner",) and b["scanner"] is True:
                return ("scanner", None, tok, day)
            if sel == ("role",) and b["role"] in ("feed", "scanner"):
                return (b["role"], None, tok, day)
            fail("body must name exactly one target: team_id, feed or scanner")

        def run(p):
            tkind, team_id, tok, day = p
            if tkind == "team" and team_id not in st.teams:
                raise Refusal(404, "not_found", "unknown team")
            if tok in st.held:
                raise Refusal(409, "token_taken", "token is or was held")
            entry = {"t": "token", "kind": tkind, "token": tok, "day": day}
            if tkind == "team":
                entry["team_id"] = team_id
                resp = {"token": {"team_id": team_id, "day": day}}
            else:
                resp = {"token": {tkind: True, "day": day}}
            return entry, 200, resp

        return self._mutate(st, caller, "POST", "/tokens", body, body_error, headers, validate, run)

    # ------------------------------------------------------------- releases
    def _do_releases(self, st, caller, kind, ids, body, body_error, headers, query):
        def validate(b):
            check_fields(b, ("package", "version", "day"), ("ecosystem", "requires"))
            eco = req_ecosystem(b)
            pkg = req_package(b["package"])
            key = parse_version(eco, b["version"])
            day = req_day(b["day"])
            req_out = []
            if "requires" in b:
                req_out, _ = parse_requires(eco, pkg, b["requires"])
            return (eco, pkg, key, b["version"], day, req_out)

        def run(p):
            eco, pkg, key, text, day, req_out = p
            if st.is_released((eco, pkg), key):
                raise Refusal(409, "already_released", "package and version already released")
            return ({"t": "release", "eco": eco, "package": pkg, "version": text, "day": day,
                     "requires": req_out}, 201,
                    {"release": {"ecosystem": eco, "package": pkg, "version": text, "day": day,
                                 "requires": req_out}})

        return self._mutate(st, caller, "POST", "/releases", body, body_error, headers, validate, run)

    # ---------------------------------------------------------------- yanks
    def _do_yanks(self, st, caller, kind, ids, body, body_error, headers, query):
        def validate(b):
            check_fields(b, ("package", "version", "day"), ("ecosystem",))
            eco = req_ecosystem(b)
            pkg = req_package(b["package"])
            return (eco, pkg, parse_version(eco, b["version"]), req_day(b["day"]))

        def run(p):
            eco, pkg, key, day = p
            pk = (eco, pkg)
            if not st.is_released(pk, key):
                raise Refusal(409, "unknown_release", "package and version are not released")
            if (pk, key) in st.yanked:
                raise Refusal(409, "already_yanked", "release is already yanked")
            text = st.rel_text[pk][key]
            return ({"t": "yank", "eco": eco, "package": pkg, "version": text, "day": day}, 200,
                    {"yank": {"ecosystem": eco, "package": pkg, "version": text, "day": day}})

        return self._mutate(st, caller, "POST", "/yanks", body, body_error, headers, validate, run)

    # -------------------------------------------------------------- freezes
    def _do_freezes(self, st, caller, kind, ids, body, body_error, headers, query):
        def validate(b):
            check_fields(b, ("deployment_id", "from", "until", "day"))
            dep_id = req_id(b["deployment_id"], "deployment_id")
            day = req_day(b["day"])
            lo = req_day(b["from"], "from")
            hi = req_day(b["until"], "until")
            if lo < day:
                fail("from must be at least day")
            if hi < lo:
                fail("until must be at least from")
            return dep_id, lo, hi, day

        def run(p):
            dep_id, lo, hi, day = p
            dep = st.deployments.get(dep_id)
            if dep is None or (kind == "team" and caller != "team:" + dep.team):
                raise Refusal(404, "not_found", "unknown deployment")
            return ({"t": "freeze", "dep": dep.id, "from": lo, "until": hi, "day": day}, 201,
                    {"freeze": {"deployment_id": dep.id, "from": lo, "until": hi, "day": day}})

        return self._mutate(st, caller, "POST", "/freezes", body, body_error, headers, validate, run)

    # ----------------------------------------------------------- advisories
    def _do_advisories(self, st, caller, kind, ids, body, body_error, headers, query):
        def validate(b):
            check_fields(b, ("advisory_id", "package", "ranges", "severity", "likelihood", "day"),
                         ("ecosystem",))
            aid = req_id(b["advisory_id"], "advisory_id")
            eco = req_ecosystem(b)
            pkg = req_package(b["package"])
            ranges_out, _ = parse_ranges(eco, b["ranges"])
            sev = req_int(b["severity"], "severity", 0, 100)
            lik = req_int(b["likelihood"], "likelihood", 0, 1000)
            return (aid, eco, pkg, ranges_out, sev, lik, req_day(b["day"]))

        def run(p):
            aid, eco, pkg, ranges_out, sev, lik, day = p
            if aid in st.advisories:
                raise Refusal(409, "already_exists", "advisory already exists")
            view = {"advisory_id": aid, "ecosystem": eco, "package": pkg, "ranges": ranges_out,
                    "severity": sev, "likelihood": lik, "published_day": day,
                    "exploited_day": None, "amended_day": None, "withdrawn_day": None}
            entry = {"t": "advisory", "day": day,
                     "adv": {"advisory_id": aid, "ecosystem": eco, "package": pkg,
                             "ranges": ranges_out, "severity": sev, "likelihood": lik}}
            return entry, 201, {"advisory": view}

        return self._mutate(st, caller, "POST", "/advisories", body, body_error, headers, validate, run)

    def _do_get_advisory(self, st, caller, kind, ids, body, body_error, headers, query):
        adv = st.advisories.get(ids[0]) if ID_RE.fullmatch(ids[0]) else None
        if adv is None:
            raise Refusal(404, "not_found", "unknown advisory")
        return 200, json.dumps({"advisory": adv.view()})

    def _adv_or_404(self, st, adv_id):
        adv = st.advisories.get(adv_id) if ID_RE.fullmatch(adv_id) else None
        if adv is None:
            raise Refusal(404, "not_found", "unknown advisory")
        return adv

    def _do_exploited(self, st, caller, kind, ids, body, body_error, headers, query):
        adv = self._adv_or_404(st, ids[0])

        def validate(b):
            check_fields(b, ("day",), ("since",))
            day = req_day(b["day"])
            since = None
            if "since" in b:
                since = req_int(b["since"], "since", 0, day)
            return day, since

        def run(p):
            day, since = p
            if adv.withdrawn is not None:
                raise Refusal(409, "withdrawn", "advisory is withdrawn")
            if adv.exploited_day is not None:
                raise Refusal(409, "already_exploited", "advisory already flagged exploited")
            if since is not None and since < adv.published_day:
                raise Refusal(409, "before_publication", "since is before the advisory's publication")
            view = adv.view()
            view["exploited_day"] = day if since is None else since
            entry = {"t": "exploited", "id": adv.id, "day": day}
            if since is not None:
                entry["since"] = since
            return entry, 200, {"advisory": view}

        return self._mutate(st, caller, "POST", "/advisories/%s/exploited" % adv.id, body,
                            body_error, headers, validate, run)

    def _do_amendments(self, st, caller, kind, ids, body, body_error, headers, query):
        adv = self._adv_or_404(st, ids[0])

        def validate(b):
            check_fields(b, ("day",), ("ranges", "severity"))
            day = req_day(b["day"])
            if "ranges" not in b and "severity" not in b:
                fail("an amendment needs ranges or severity")
            ranges_out = sev = None
            if "ranges" in b:
                ranges_out, _ = parse_ranges(adv.package[0], b["ranges"])
            if "severity" in b:
                sev = req_int(b["severity"], "severity", 0, 100)
            return day, ranges_out, sev

        def run(p):
            day, ranges_out, sev = p
            if adv.withdrawn is not None:
                raise Refusal(409, "withdrawn", "advisory is withdrawn")
            view = adv.view()
            if ranges_out is not None:
                view["ranges"] = ranges_out
            if sev is not None:
                view["severity"] = sev
            view["amended_day"] = day
            entry = {"t": "amend", "id": adv.id, "day": day, "ranges": ranges_out, "severity": sev}
            return entry, 200, {"advisory": view}

        return self._mutate(st, caller, "POST", "/advisories/%s/amendments" % adv.id, body,
                            body_error, headers, validate, run)

    def _do_withdrawal(self, st, caller, kind, ids, body, body_error, headers, query):
        adv = self._adv_or_404(st, ids[0])

        def validate(b):
            check_fields(b, ("day",))
            return req_day(b["day"])

        def run(day):
            if adv.withdrawn is not None:
                raise Refusal(409, "withdrawn", "advisory is withdrawn")
            view = adv.view()
            view["withdrawn_day"] = day
            return {"t": "withdraw", "id": adv.id, "day": day}, 200, {"advisory": view}

        return self._mutate(st, caller, "POST", "/advisories/%s/withdrawal" % adv.id, body,
                            body_error, headers, validate, run)

    # ---------------------------------------------------------- acceptances
    def _do_acceptances(self, st, caller, kind, ids, body, body_error, headers, query):
        def validate(b):
            check_fields(b, ("deployment_id", "advisory_id", "until", "day"))
            dep_id = req_id(b["deployment_id"], "deployment_id")
            adv_id = req_id(b["advisory_id"], "advisory_id")
            day = req_day(b["day"])
            until = req_day(b["until"], "until")
            if until < day:
                fail("until must be at least day")
            return dep_id, adv_id, until, day

        def run(p):
            dep_id, adv_id, until, day = p
            dep = st.deployments.get(dep_id)
            if dep is None or (kind == "team" and caller != "team:" + dep.team):
                raise Refusal(404, "not_found", "unknown deployment")
            if adv_id not in st.exp[dep.id]:
                raise Refusal(409, "not_exposed", "the deployment has no open exposure to the advisory")
            return ({"t": "accept", "dep": dep.id, "adv": adv_id, "until": until, "day": day}, 201,
                    {"acceptance": {"deployment_id": dep.id, "advisory_id": adv_id, "from": day,
                                    "until": until}})

        return self._mutate(st, caller, "POST", "/acceptances", body, body_error, headers,
                            validate, run)

    # ---------------------------------------------------------- deployments
    def _dep_or_404(self, st, dep_id, kind, caller):
        dep = st.deployments.get(dep_id) if ID_RE.fullmatch(dep_id) else None
        if dep is None or (kind == "team" and caller != "team:" + dep.team):
            raise Refusal(404, "not_found", "unknown deployment")
        return dep

    def _do_get_deployment(self, st, caller, kind, ids, body, body_error, headers, query):
        dep = self._dep_or_404(st, ids[0], kind, caller)
        as_of = None
        if query:
            params = self._params(query, ("as_of",))
            if "as_of" in params:
                as_of = self._as_of(st, params["as_of"])
        if as_of is not None and as_of < st.highest:
            return 200, json.dumps({"deployment": st.dep_view_at(dep, as_of)})
        return 200, json.dumps({"deployment": st.dep_view(dep)})

    @staticmethod
    def _params(query, known):
        """Known query parameters -> value; a repeated one is 422."""
        out = {}
        for k, v in parse_qsl(query, keep_blank_values=True):
            if k in known:
                if k in out:
                    fail("repeated query parameter")
                out[k] = v
        return out

    @staticmethod
    def _known(st, text, as_of):
        """known: a day from `as_of` (and from the lowest the state can show) up to the highest
        accepted day."""
        if not re.fullmatch(r"[0-9]{1,1000}", text):
            fail("known must be a day")
        day = int(text)
        if day > st.highest or day < max(as_of, st.scan_floor):
            fail("known must be a day from %d to %d" % (max(as_of, st.scan_floor), st.highest))
        return day

    @staticmethod
    def _as_of(st, text):
        """as_of: a day from the lowest the state can show to the highest accepted day."""
        if not re.fullmatch(r"[0-9]{1,1000}", text):
            fail("as_of must be a day")
        day = int(text)
        if day > st.highest or day < st.floor:
            fail("as_of must be a day from %d to %d" % (st.floor, st.highest))
        return day

    def _do_scans(self, st, caller, kind, ids, body, body_error, headers, query):
        dep = self._dep_or_404(st, ids[0], kind, caller)

        def validate(b):
            check_fields(b, ("day", "packages"))
            day = req_day(b["day"])
            if type(b["packages"]) is not list:
                fail("packages must be a list")
            pk = {}
            for p in b["packages"]:
                check_fields(p, ("package", "version"), ("ecosystem",), what="package entry")
                eco = req_ecosystem(p)
                name = req_package(p["package"])
                if (eco, name) in pk:
                    fail("package listed twice")
                pk[(eco, name)] = (parse_version(eco, p["version"]), p["version"])
            return day, pk

        def run(p):
            day, pk = p
            for pkg, (key, _text) in pk.items():
                if not st.is_released(pkg, key):
                    raise Refusal(409, "unknown_release", "package and version are not released")
            pkgs = sorted(pk.items())
            entry = {"t": "scan", "dep": dep.id, "day": day,
                     "packages": [[n[0], n[1], t] for n, (_k, t) in pkgs]}
            view = st.dep_view(dep)
            if dep.last_scan_day is None or day >= dep.last_scan_day:
                # what the deployment runs is what its last scan (in moment order) reported; a
                # late scan changes that only until the later scan
                view["packages"] = [{"ecosystem": n[0], "package": n[1], "version": t}
                                    for n, (_k, t) in pkgs]
                view["last_scan_day"] = day
            return entry, 200, {"deployment": view}

        return self._mutate(st, caller, "POST", "/deployments/%s/scans" % dep.id, body,
                            body_error, headers, validate, run, lag=LATE_DAYS)

    def _do_changes(self, st, caller, kind, ids, body, body_error, headers, query):
        dep = self._dep_or_404(st, ids[0], kind, caller)

        def validate(b):
            check_fields(b, ("day",), ("criticality", "windows"))
            if "criticality" not in b and "windows" not in b:
                fail("a change needs criticality or windows")
            out = {"day": req_day(b["day"])}
            if "criticality" in b:
                out["criticality"] = req_criticality(b["criticality"])
            if "windows" in b:
                out["windows"] = req_windows(b["windows"])
            return out

        def run(p):
            entry = {"t": "change", "dep": dep.id}
            entry.update(p)
            view = st.dep_view(dep)
            if "criticality" in p:
                view["criticality"] = p["criticality"]
            if "windows" in p:
                view["windows"] = list(p["windows"])
            return entry, 200, {"deployment": view}

        return self._mutate(st, caller, "POST", "/deployments/%s/changes" % dep.id, body,
                            body_error, headers, validate, run)

    # ------------------------------------------------------------ exposures
    def _do_exposures(self, st, caller, kind, ids, body, body_error, headers, query):
        params = {}
        for k, v in parse_qsl(query, keep_blank_values=True):
            if k in ("deployment_id", "limit", "after", "ecosystem", "as_of", "known"):
                if k in params:
                    # a repeated parameter: its 404/422 is decided below, in order
                    params[k] = (params[k][0], True)
                    continue
                params[k] = (v, False)
        dep_filter = None
        if "deployment_id" in params:
            dep_id = params["deployment_id"][0]
            self._dep_or_404(st, dep_id, kind, caller)
            dep_filter = dep_id
        if any(dup for _, dup in params.values()):
            fail("repeated query parameter")
        limit = 100
        if "limit" in params:
            text = params["limit"][0]
            if not re.fullmatch(r"[0-9]{1,6}", text) or not 1 <= int(text) <= 500:
                fail("limit must be an integer from 1 to 500")
            limit = int(text)
        after = None
        if "after" in params:
            parts = params["after"][0].split("/")
            if len(parts) != 2 or not ID_RE.fullmatch(parts[0]) or not ID_RE.fullmatch(parts[1]):
                fail("after must be <deployment_id>/<advisory_id>")
            after = (parts[0], parts[1])
        eco = None
        if "ecosystem" in params:
            eco = req_ecosystem_value(params["ecosystem"][0], "ecosystem")
        as_of = None
        if "as_of" in params:
            as_of = self._as_of(st, params["as_of"][0])
        known = self._known_param(st, params, as_of)
        team = caller[5:] if kind == "team" else None
        if as_of is not None and as_of < st.highest:
            rows, more = st.list_exposures_at(as_of, known, team, dep_filter, limit, after, eco)
        else:
            rows, more = st.list_exposures(team, dep_filter, limit, after, eco)
        return 200, json.dumps({"exposures": rows, "has_more": more})

    def _known_param(self, st, params, as_of):
        """`known` (stage 4) once `as_of` has been checked; None when absent or when it is the
        highest accepted day (that view is the plain one)."""
        if "known" not in params:
            return None
        text = params["known"]
        text = text[0] if type(text) is tuple else text
        if as_of is None:
            fail("known needs as_of")
        known = self._known(st, text, as_of)
        return None if known >= st.highest else known

    def _do_summary(self, st, caller, kind, ids, body, body_error, headers, query):
        params = self._params(query, ("as_of", "known")) if query else {}
        as_of = None
        if "as_of" in params:
            as_of = self._as_of(st, params["as_of"])
        known = self._known_param(st, params, as_of)
        if as_of is not None and as_of < st.highest:
            return 200, json.dumps(st.summary_at(as_of, known))
        return 200, json.dumps(st.summary())

    # ---------------------------------------------------------------- plans
    def _do_plans(self, st, caller, kind, ids, body, body_error, headers, query):
        def validate(b):
            check_fields(b, ("day", "slots"))
            return req_day(b["day"]), req_int(b["slots"], "slots", 0, 1000)

        def run(p):
            day, slots = p
            if day in st.plans:
                raise Refusal(409, "already_planned", "a plan already exists for this day")
            ups = planner.make_plan(st, day, slots)
            plan = {"day": day, "slots": slots, "upgrades": ups}
            return {"t": "plan", "day": day, "slots": slots, "upgrades": ups}, 201, {"plan": plan}

        return self._mutate(st, caller, "POST", "/plans", body, body_error, headers, validate, run)
