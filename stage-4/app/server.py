"""HTTP/1.1 transport (stdlib only): threaded, keep-alive, no logging."""
import gc
import os
import signal
import socket
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from .service import Service, err_text

MAX_BODY = 512 * 1024 * 1024


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = "exposure"
    sys_version = ""
    timeout = 300

    def setup(self):
        BaseHTTPRequestHandler.setup(self)
        try:
            self.connection.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        except OSError:
            pass

    def log_message(self, fmt, *args):
        pass

    def _read_body(self):
        te = (self.headers.get("Transfer-Encoding") or "").lower()
        if "chunked" in te:
            chunks = []
            total = 0
            while True:
                line = self.rfile.readline(65537)
                size = int(line.split(b";", 1)[0].strip() or b"0", 16)
                if size == 0:
                    while True:  # trailers
                        t = self.rfile.readline(65537)
                        if t in (b"\r\n", b"\n", b""):
                            break
                    break
                total += size
                if total > MAX_BODY:
                    raise ValueError("body too large")
                chunks.append(self.rfile.read(size))
                self.rfile.readline(65537)
            return b"".join(chunks)
        length = self.headers.get("Content-Length")
        if length is None:
            return b""
        n = int(length)
        if n < 0 or n > MAX_BODY:
            raise ValueError("bad content length")
        return self.rfile.read(n) if n else b""

    def _respond(self, status, text):
        if status == 204 or text is None:
            data = b""
        else:
            data = text.encode("utf-8")
        ctype = getattr(text, "ctype", None)
        self.send_response(status)
        if ctype:
            self.send_header("Content-Type", ctype)
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Content-Security-Policy",
                             "default-src 'none'; script-src 'self'; style-src 'self'; "
                             "connect-src 'self'; base-uri 'none'; form-action 'none'; "
                             "frame-ancestors 'none'")
        elif status != 204:
            self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        if data:
            self.wfile.write(data)

    def _serve(self):
        try:
            raw = self._read_body()
        except (ValueError, OSError):
            self.close_connection = True
            self._respond(422, err_text("validation_failed", "malformed request body"))
            return
        status, text = self.server.service.handle(self.command, self.path, self.headers, raw)
        self._respond(status, text)

    def do_GET(self):
        self._serve()

    def do_POST(self):
        self._serve()

    def do_PUT(self):
        self._serve()

    def do_DELETE(self):
        self._serve()

    def do_PATCH(self):
        self._serve()


class Server(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True
    request_queue_size = 256


def main():
    port = int(os.environ.get("PORT", "8080"))
    data_dir = os.environ.get("DATA_DIR", "/data")
    # With the default 5 ms a thread that holds the service lock and computes is made to wait
    # for the GIL by every thread that parses a request, and with 50 clients in flight a 10 ms
    # request took up to a second; at 0.5 ms the worst of 50 in flight went from 1.0 s to 0.4 s.
    sys.setswitchinterval(0.0005)
    signal.signal(signal.SIGTERM, lambda *_: os._exit(0))  # every response is already durable
    service = Service(data_dir)
    httpd = Server(("0.0.0.0", port), Handler)
    httpd.service = service
    t = threading.Thread(target=httpd.serve_forever, daemon=True)
    t.start()
    service.load()  # /health answers 503 until the journal has been replayed
    # The state is a large, long-lived heap without cycles: a full collection of it pauses every
    # request for hundreds of milliseconds, so what was loaded is left out of it and the
    # collector runs rarely (reference counting frees what requests allocate).
    gc.collect()
    gc.freeze()
    gc.set_threshold(100000, 100, 1000)
    sys.stdout.write("exposure service ready on port %d\n" % port)
    sys.stdout.flush()
    try:
        t.join()
    except KeyboardInterrupt:
        pass
