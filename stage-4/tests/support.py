"""Test support: run the service as a real subprocess and talk to it over HTTP."""
import errno
import http.client
import json
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

TOK = {"ops": "ops-tok", "feed": "feed-tok", "scanner": "scan-tok", "t1": "t1-tok", "t2": "t2-tok"}


def free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


def connect(port, timeout=15, patience=45):
    """A connected HTTPConnection.  The suites open one connection per request, and macOS has only
    16,384 ports for them: when all are waiting to be closed (EADDRNOTAVAIL), wait for one."""
    deadline = time.time() + patience
    while True:
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=timeout)
        try:
            conn.connect()
            return conn
        except OSError as exc:
            conn.close()
            if exc.errno != errno.EADDRNOTAVAIL or time.time() > deadline:
                raise
            time.sleep(0.5)


class Svc(object):
    """A service process with its own data dir; restart() kills it hard (no shutdown hook)."""

    def __init__(self, data_dir=None, env=None):
        self.tmp = None
        if data_dir is None:
            self.tmp = tempfile.mkdtemp(prefix="exposure-test-")
            data_dir = os.path.join(self.tmp, "data")
        self.data_dir = data_dir
        self.env = env or {}
        self.proc = None
        self.port = None
        self._conns = {}

    def start(self, timeout=30):
        self.port = free_port()
        env = dict(os.environ)
        env.update({"PORT": str(self.port), "DATA_DIR": self.data_dir})
        env.update(self.env)
        self.proc = subprocess.Popen([sys.executable, "-B", "-m", "app"], cwd=ROOT, env=env,
                                     stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        deadline = time.time() + timeout
        while time.time() < deadline:
            try:
                st, _ = self.call("GET", "/health")
                if st == 200:
                    return self
            except (OSError, http.client.HTTPException):
                pass
            time.sleep(0.05)
        raise RuntimeError("service did not become healthy")

    def kill(self):
        if self.proc is not None:
            self.proc.kill()
            self.proc.wait()
            self.proc = None
        self._conns = {}

    def restart(self):
        self.kill()
        return self.start()

    def stop(self):
        self.kill()
        if self.tmp:
            shutil.rmtree(self.tmp, ignore_errors=True)

    def call(self, method, path, body=None, token=None, key=None, raw=None, headers=None):
        """Return (status, parsed_json_or_None)."""
        conn = connect(self.port)
        h = dict(headers or {})
        if token is not None:
            h["Authorization"] = "Bearer " + token
        if key is not None:
            h["Idempotency-Key"] = key
        data = raw
        if data is None and body is not None:
            data = json.dumps(body).encode()
        if data is not None:
            h["Content-Type"] = "application/json"
        try:
            conn.request(method, path, body=data, headers=h)
            resp = conn.getresponse()
            payload = resp.read()
        finally:
            conn.close()
        return resp.status, (json.loads(payload) if payload else None)

    # convenience --------------------------------------------------------
    def reset(self, deployments=None, teams=None):
        body = {
            "teams": teams if teams is not None else [
                {"team_id": "t1", "token": TOK["t1"]}, {"team_id": "t2", "token": TOK["t2"]}],
            "deployments": deployments if deployments is not None else [
                {"deployment_id": "d1", "team_id": "t1", "criticality": 3, "windows": [0, 3]},
                {"deployment_id": "d2", "team_id": "t2", "criticality": 1, "windows": [1]}],
            "feed_token": TOK["feed"], "scanner_token": TOK["scanner"], "ops_token": TOK["ops"],
        }
        st, _ = self.call("POST", "/_test/reset", body)
        assert st == 204, st

    _k = 0

    def post(self, who, path, body, key=None):
        Svc._k += 1
        return self.call("POST", path, body, token=TOK.get(who, who),
                         key=key if key is not None else "k%d" % Svc._k)

    def get(self, who, path):
        return self.call("GET", path, token=TOK.get(who, who))

    def release(self, pkg, ver, day=0):
        st, b = self.post("feed", "/releases", {"package": pkg, "version": ver, "day": day})
        assert st == 201, (st, b)

    def advisory(self, aid, pkg, ranges, sev=50, lik=100, day=0):
        st, b = self.post("feed", "/advisories", {"advisory_id": aid, "package": pkg, "ranges": ranges,
                                                  "severity": sev, "likelihood": lik, "day": day})
        assert st == 201, (st, b)
        return b

    def scan(self, dep, pkgs, day):
        st, b = self.post("scanner", "/deployments/%s/scans" % dep, {
            "day": day, "packages": [{"package": p, "version": v} for p, v in pkgs]})
        assert st == 200, (st, b)
        return b
