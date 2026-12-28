"""Request framing, body limits, the admin token of /_test/* and the size of a day."""
import json
import os
import socket
import unittest

from support import Svc, TOK

BLOCK = b"x" * (1 << 20)


class Base(unittest.TestCase):
    ENV = {}

    @classmethod
    def setUpClass(cls):
        cls.s = Svc(env=cls.ENV).start()

    @classmethod
    def tearDownClass(cls):
        cls.s.stop()


def exchange(port, data, blocks=0, wait=10):
    """Send `data` and then up to `blocks` MiB on one connection; return (MiB the service let us
    send, the status of its answer or None when it closed or reset the connection)."""
    with socket.create_connection(("127.0.0.1", port), timeout=wait) as c:
        sent = 0
        try:
            c.sendall(data)
            for _ in range(blocks):
                c.sendall(BLOCK)
                sent += 1
        except OSError:
            pass
        try:
            head = c.recv(4096)
        except OSError:
            head = b""
        return sent, int(head.split(b" ", 2)[1]) if head.startswith(b"HTTP/") else None


class TestFraming(Base):
    def setUp(self):
        self.s.reset()

    def post(self, headers, body=b"", blocks=0, path=b"/plans"):
        head = b"POST " + path + b" HTTP/1.1\r\nHost: x\r\n"
        return exchange(self.s.port, head + headers + b"\r\n" + body, blocks)

    def refused_early(self, res):
        sent, status = res
        self.assertLess(sent, 64, "the service kept reading an endless body")
        self.assertIn(status, (422, None))

    def test_negative_chunk_size_is_not_read_to_the_end(self):
        self.refused_early(self.post(b"Transfer-Encoding: chunked\r\n", b"-1\r\n", 200))

    def test_body_over_the_limit_is_not_read(self):
        self.refused_early(self.post(b"Content-Length: 400000000\r\n", b"", 200))
        self.refused_early(self.post(b"Transfer-Encoding: chunked\r\n", b"FFFFFFF\r\n", 200))

    def test_malformed_framing_is_422(self):
        for headers, body in (
                (b"Transfer-Encoding: chunked\r\n", b"-1\r\n"),
                (b"Transfer-Encoding: chunked\r\n", b"0x2\r\n{}\r\n0\r\n\r\n"),
                (b"Transfer-Encoding: chunked\r\n", b"\r\n\r\n"),
                (b"Transfer-Encoding: gzip, chunked\r\n", b"0\r\n\r\n"),
                (b"Transfer-Encoding: chunked\r\nContent-Length: 5\r\n", b"0\r\n\r\n"),
                (b"Content-Length: -1\r\n", b""),
                (b"Content-Length: +2\r\n", b"{}"),
                (b"Content-Length: 2\r\nContent-Length: 3\r\n", b"{} ")):
            with self.subTest(headers=headers, body=body):
                self.assertEqual(self.post(headers, body)[1], 422)

    def test_chunked_body_still_works(self):
        body = json.dumps({"day": 0, "slots": 1}).encode()
        chunks = b"".join(b"%x;ext=1\r\n%s\r\n" % (len(p), p) for p in (body[:7], body[7:]))
        head = (b"Transfer-Encoding: chunked\r\nAuthorization: Bearer " + TOK["ops"].encode()
                + b"\r\nIdempotency-Key: chunked\r\n")
        self.assertEqual(self.post(head, chunks + b"0\r\n\r\n")[1], 201)

    def test_large_state_document_is_accepted(self):
        teams = [{"team_id": "t%d" % i, "token": "%d-" % i + "x" * 4000} for i in range(400)]
        self.s.reset(deployments=[], teams=teams)       # about 1.6 MB, over the ordinary limit
        self.assertEqual(self.s.get("ops", "/summary")[0], 200)


class TestAdminToken(Base):
    ENV = {"ADMIN_TOKEN": "admin-secret"}
    RESET = {"teams": [], "deployments": [], "feed_token": "f", "scanner_token": "s",
             "ops_token": "o"}

    def test_state_calls_need_the_admin_token(self):
        call = self.s.call
        self.assertEqual(call("POST", "/_test/reset", self.RESET, token="admin-secret")[0], 204)
        for token in (None, "", "wrong", "o", "admin-secre", "admin-secret "):
            with self.subTest(token=token):
                for method, path, body in (("GET", "/_test/export", None),
                                           ("GET", "/_test/export?x=1", None),
                                           ("POST", "/_test/reset", self.RESET),
                                           ("POST", "/_test/import", {})):
                    status, answer = call(method, path, body, token=token)
                    self.assertEqual(status, 401, path)
                    self.assertEqual(answer["error"]["code"], "unauthenticated")
        status, doc = call("GET", "/_test/export", token="admin-secret")
        self.assertEqual((status, doc["ops_token"]), (200, "o"))
        self.assertEqual(call("POST", "/_test/import", doc, token="admin-secret")[0], 204)

    def test_admin_token_opens_nothing_else(self):
        self.assertEqual(self.s.call("GET", "/health")[0], 200)
        self.assertEqual(self.s.call("GET", "/summary", token="admin-secret")[0], 401)

    def test_body_of_a_refused_call_is_not_read(self):
        sent, status = exchange(self.s.port, b"POST /_test/import HTTP/1.1\r\nHost: x\r\n"
                                             b"Content-Length: 400000000\r\n\r\n", 200)
        self.assertLess(sent, 64)
        self.assertIn(status, (401, None))


@unittest.skipIf(os.name == "nt", "Windows has no file modes")
class TestDataFiles(Base):
    def test_files_with_tokens_are_for_the_service_user_only(self):
        self.s.reset()
        for name in ("snapshot.json", "journal.log"):
            mode = os.stat(os.path.join(self.s.data_dir, name)).st_mode & 0o777
            self.assertEqual(mode, 0o600, name)


class TestHugeDay(Base):
    def test_a_team_cannot_break_every_read_with_a_huge_day(self):
        s = self.s
        s.reset()
        s.release("libz", "1.0.0")
        s.release("libz", "1.0.1")
        s.scan("d1", [("libz", "1.0.0")], 0)

        def freeze(day):
            return s.post("t1", "/freezes", {"deployment_id": "d1", "from": day, "until": day,
                                             "day": day})[0]
        self.assertEqual(freeze(10 ** 4299), 422)
        self.assertEqual(freeze(10 ** 1000), 422)
        top = 10 ** 1000 - 1                            # the largest day: everything still answers
        self.assertEqual(freeze(top), 201)
        s.advisory("A", "libz", [{"introduced": None, "fixed": "1.0.1"}], day=top)
        for path in ("/exposures", "/summary", "/exposures?as_of=%d" % top):
            self.assertEqual(s.get("ops", path)[0], 200, path[:20])
        s.restart()
        self.assertEqual(s.get("ops", "/exposures")[1]["exposures"][0]["fix_by"], top + 90)


if __name__ == "__main__":
    unittest.main()
