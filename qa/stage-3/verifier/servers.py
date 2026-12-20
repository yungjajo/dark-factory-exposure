"""Start/kill a service subprocess (python -m app) from a stage directory; used for the real stage-1/stage-2 services
(import checks) and for kill -9 durability of the candidate. Requires only python."""
import os
import socket
import subprocess
import sys
import tempfile
import time
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.abspath(os.path.join(HERE, "..", "..", ".."))
S1_DIR = os.environ.get("S1_DIR", os.path.join(REPO, "stage-1"))
S2_DIR = os.environ.get("S2_DIR", os.path.join(REPO, "stage-2"))


def free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


class Svc:
    def __init__(self, cwd, data_dir=None, port=None):
        self.cwd = cwd
        self.port = port or free_port()
        self.data = data_dir or tempfile.mkdtemp(prefix="vf3-svc-")
        self.proc = None
        self.base = "http://127.0.0.1:%d" % self.port

    def start(self, wait=60):
        env = dict(os.environ, PORT=str(self.port), DATA_DIR=self.data, PYTHONDONTWRITEBYTECODE="1")
        self.proc = subprocess.Popen([sys.executable, "-B", "-m", "app"], cwd=self.cwd, env=env,
                                     stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        t0 = time.time()
        while time.time() - t0 < wait:
            try:
                with urllib.request.urlopen(self.base + "/health", timeout=2) as r:
                    if r.status == 200:
                        return time.time() - t0
            except Exception:
                time.sleep(0.2)
        raise RuntimeError("service did not become healthy")

    def kill9(self):
        """Hard kill: no chance to shut down (TerminateProcess on Windows, SIGKILL elsewhere)."""
        if self.proc and self.proc.poll() is None:
            self.proc.kill()
            self.proc.wait()

    def stop(self):
        self.kill9()
