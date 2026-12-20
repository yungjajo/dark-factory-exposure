"""Version syntax and order for the four ecosystems (unit level, spec "Versions")."""
import unittest

from app import versions as V


def key(eco, text):
    return V.parse(eco, text)


class VersionVectors(unittest.TestCase):
    def assertOrder(self, eco, *texts):
        """Strictly increasing chain."""
        for a, b in zip(texts, texts[1:]):
            self.assertLess(key(eco, a), key(eco, b), "%s: %s < %s" % (eco, a, b))
            self.assertGreater(key(eco, b), key(eco, a))

    def assertSame(self, eco, a, b):
        self.assertEqual(key(eco, a), key(eco, b), "%s: %s == %s" % (eco, a, b))

    def assertBad(self, eco, *texts):
        for t in texts:
            with self.assertRaises(ValueError, msg="%s %r" % (eco, t)):
                key(eco, t)

    # ---------------------------------------------------------------- plain
    def test_plain(self):
        self.assertOrder("plain", "0.0.0", "0.0.1", "0.1.0", "1.9.0", "1.10.0", "2.0.0")
        self.assertEqual(key("plain", "999999999.0.0"), (999999999, 0, 0))
        self.assertBad("plain", "1.2", "1.2.3.4", "01.2.3", "1.2.3-rc1", "1.2.3+b", "1.2.x", "",
                       "1.2.1234567890", "-1.0.0", "1.2.3 ", "1.2.3\n", "\uff11.2.3", 5, None,
                       "1.0.0" + "0" * 70)

    # ----------------------------------------------------------------- wren
    def test_wren(self):
        self.assertOrder("wren", "1.0.0-A", "1.0.0-a", "1.0.0-a.b", "1.0.0-a.1", "1.0.0-b",
                         "1.0.0-rc", "1.0.0-rc.1", "1.0.0-rc.2", "1.0.0-rc.10", "1.0.0-0",
                         "1.0.0-1", "1.0.0-2", "1.0.0-10", "1.0.0", "1.0.1-rc.1", "1.0.1",
                         "1.10.0")
        # a numeric identifier is NEWER than an alphanumeric one (unlike SemVer)
        self.assertOrder("wren", "1.0.0-alpha", "1.0.0-1")
        self.assertOrder("wren", "1.0.0-alpha.9", "1.0.0-alpha.9.1")
        self.assertOrder("wren", "1.0.0-x.beta", "1.0.0-x.1")
        self.assertSame("wren", "1.4.0", "1.4.0+exp.7")
        self.assertSame("wren", "1.4.0-rc.2", "1.4.0-rc.2+exp.7")
        self.assertSame("wren", "1.4.0+a", "1.4.0+b.c-d")
        self.assertSame("wren", "1.0.0-0a", "1.0.0-0a+001")
        self.assertOrder("wren", "1.0.0-0a", "1.0.0-0b")
        self.assertBad("wren", "1.0", "1.0.0-", "1.0.0+", "1.0.0-rc..1", "1.0.0-01", "1.0.0-rc.01",
                       "1.0.0-1234567890", "1.0.0-r_c", "1.0.0-rc+", "01.0.0", "1.0.0.0", "1.0.0 ",
                       "1.0.0-rc.1+", "v1.0.0", "1.0.0+\u00e9", None)
        self.assertEqual(key("wren", "1.0.0-0"), key("wren", "1.0.0-0+x"))
        key("wren", "1.0.0+001")         # build identifiers may have leading zeros

    # ---------------------------------------------------------------- heron
    def test_heron(self):
        self.assertOrder("heron", "0.9", "1.0.dev0", "1.0.dev5", "1.0a0", "1.0a1", "1.0b0",
                         "1.0rc0", "1.0rc1", "1.0", "1.0.post0", "1.0.post1", "1.0.0.1", "1.1",
                         "1.10", "2", "1!0.1", "2!0")
        self.assertSame("heron", "1.0", "1.0.0")
        self.assertSame("heron", "1.0", "0!1.0")
        self.assertSame("heron", "1", "1.0.0.0.0")
        self.assertSame("heron", "1.0.post0", "1.0.0.post0")
        self.assertOrder("heron", "1.0.0.0.1", "1.0.0.1")
        self.assertOrder("heron", "1.0.post3", "1.0.1.dev0")
        self.assertOrder("heron", "2.0rc1", "2.0")
        self.assertBad("heron", "1.0.0.0.0.0", "1.0.dev", "1.0a", "1.0.a1", "1.0c1", "1.0.rc1",
                       "1.0.post", "01.0", "1.0.dev1.post1", "1.0a1b2", "1.0-1", "1.0+x", "!1.0",
                       "1!", "01!1.0", "1.0 ", "1..0", "1.0.", "1!2!3", "", None, "v1.0",
                       "1.0.dev01", "1.0rc01")

    # ---------------------------------------------------------------- crane
    def test_crane(self):
        self.assertOrder("crane", "1.2~rc1", "1.2~rc2", "1.2", "1.2-1", "1.2-2", "1.2-10", "1.2a",
                         "1.2b", "1.2.0", "1.2+dfsg", "1.2+dfsg.1", "1.3", "1.10", "1:0.1", "2:0.0")
        self.assertSame("crane", "1.02", "1.2")
        self.assertSame("crane", "1.2", "1.2-0")
        self.assertSame("crane", "1.2", "0:1.2")
        self.assertSame("crane", "1.2-0", "1.2-00")
        self.assertSame("crane", "1.", "1.0")
        self.assertOrder("crane", "1.2~~", "1.2~", "1.2")
        self.assertOrder("crane", "2:0.9~rc1-1", "2:0.9-1", "2:0.9-2")
        self.assertOrder("crane", "1.A", "1.a")
        self.assertOrder("crane", "1.Z", "1.a")
        self.assertOrder("crane", "1.z", "1..")
        self.assertOrder("crane", "1..", "1.+")
        self.assertOrder("crane", "1.2-1~x", "1.2-1")
        self.assertOrder("crane", "1.2", "1.2-1")
        self.assertBad("crane", "a1", "1.2-", "-1", "1.2-3-4", "1:2:3", ":1.2", "1.2 ", "1.2_3",
                       "1234567890", "1.1234567890", "1.2-1234567890", "01:1.2", "1.2:3", "",
                       "1:", "1.2\n", None, "1.2-a b")
        key("crane", "999999999:1.000000001-000000009")

    def test_length_limit(self):
        ok = "1.0.0-" + "a" * 58           # 64 characters
        self.assertEqual(len(ok), 64)
        key("wren", ok)
        self.assertBad("wren", ok + "a")
        self.assertBad("crane", "1." + "a" * 63)


if __name__ == "__main__":
    unittest.main()
