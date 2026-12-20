"""R12: GET /dashboard (stage-2.md "Dashboard"). Static/HTTP checks always run; browser checks need Playwright
(run with the WSL venv python; SHOT_DIR selects where screenshots go).
"""
import os
import re
import unittest

from lib import *

SHOT_DIR = os.environ.get("SHOT_DIR", os.path.join(os.path.dirname(os.path.abspath(__file__)), "shots"))
TESTIDS = ["dashboard-token", "dashboard-open", "dashboard-refresh", "dashboard-error", "summary-day",
           "summary-open-exposures", "summary-overdue", "summary-exploited-open", "summary-risk",
           "exposures-ecosystem", "exposures"]

try:
    from playwright.sync_api import sync_playwright
except Exception:  # pragma: no cover
    sync_playwright = None


class TestStatic(unittest.TestCase):
    def test_served_without_token_and_self_contained(self):
        r = call("GET", "/dashboard")
        self.assertEqual(r.status, 200, r)
        self.assertIn("text/html", r.headers.get("Content-Type", ""))
        html = r.raw
        self.assertTrue(len(html) > 200)
        # no reference to any other host
        for m in re.finditer(r"""(?:src|href|action|poster|data)\s*=\s*["']?\s*([^"'\s>]+)""", html, re.I):
            u = m.group(1)
            self.assertFalse(re.match(r"(?i)(https?:)?//", u), ("external reference", u))
        self.assertNotRegex(html, r"(?i)@import\s+url\(\s*['\"]?(https?:)?//")
        self.assertNotRegex(html, r"(?i)url\(\s*['\"]?(https?:)?//")
        # every same-origin resource it loads must be served, without a token, and be self-contained too
        blobs = [html]
        for m in re.finditer(r"""(?:src|href)\s*=\s*["']([^"']+)["']""", html, re.I):
            u = m.group(1)
            if u.startswith("#") or u.startswith("data:") or u.startswith("mailto:"):
                continue
            path = u if u.startswith("/") else "/" + u
            rr = call("GET", path.split("#")[0])
            self.assertEqual(rr.status, 200, ("resource not served", u, rr.status))
            blobs.append(rr.raw)
        everything = "\n".join(blobs)
        self.assertNotRegex(everything, r"""(?i)["'`]\s*(https?:)?//[a-z0-9.-]+\.[a-z]{2,}""", "external host named in page/script")
        for t in TESTIDS:
            self.assertIn(t, everything, ("testid missing from page+scripts", t))
        for opt in ("plain", "wren", "heron", "crane"):
            self.assertIn(opt, everything)

    def test_does_not_leak_or_require_auth_on_other_paths(self):
        # the dashboard must not open the API: still needs tokens
        self.assertEqual(call("GET", "/summary").status, 401)
        self.assertEqual(call("GET", "/exposures").status, 401)

    def test_post_to_dashboard_is_not_a_state_change(self):
        r = call("POST", "/dashboard", {})
        self.assertIn(r.status, (404, 405, 401, 403, 422))


@unittest.skipIf(sync_playwright is None, "playwright not installed (run in the WSL venv)")
class TestBrowser(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        os.makedirs(SHOT_DIR, exist_ok=True)
        cls.pw = sync_playwright().start()
        cls.browser = cls.pw.chromium.launch()
        cls.build_world()

    @classmethod
    def tearDownClass(cls):
        cls.browser.close()
        cls.pw.stop()

    @classmethod
    def build_world(cls):
        deps = [{"deployment_id": f"dep{i:03d}", "team_id": "t1", "criticality": 1 + i % 5, "windows": [0, 3]}
                for i in range(70)]
        deps.append({"deployment_id": "dep.x:Y_z-1", "team_id": "t2", "criticality": 5, "windows": [1]})
        reset(base_reset(deployments=deps))
        assert release("libz", "1.0.0", 0).status == 201
        assert release("libz", "1.0", 0, eco="heron").status == 201
        assert release("libz", "2.0.0", 0, eco="wren").status == 201
        assert release("libz", "1.0", 0, eco="crane").status == 201
        assert advisory("PL-1", "libz", [{"introduced": None, "fixed": None}], 95, 0, lik=10).status == 201
        assert advisory("HE-1", "libz", [{"introduced": None, "fixed": None}], 50, 0, eco="heron").status == 201
        assert advisory("HE-2", "libz", [{"introduced": None, "fixed": None}], 95, 0, eco="heron").status == 201
        assert advisory("WR:1.x", "libz", [{"introduced": None, "fixed": None}], 10, 0, eco="wren").status == 201
        assert advisory("CR-1", "libz", [{"introduced": None, "fixed": None}], 95, 0, eco="crane").status == 201
        assert exploited("HE-2", 1).status == 200
        for i in range(70):
            assert scan(f"dep{i:03d}", 1, [("plain", "libz", "1.0.0")]).status == 200
        assert scan("dep000", 2, [("plain", "libz", "1.0.0"), ("heron", "libz", "1.0"), ("wren", "libz", "2.0.0"),
                                  ("crane", "libz", "1.0")]).status == 200
        assert scan("dep.x:Y_z-1", 2, [("heron", "libz", "1.0.0"), ("wren", "libz", "2.0.0")]).status == 200
        assert release("later", "1.0.0", 11).status == 201   # highest day 11 > fix_by(9) of the severity>=90 ones
        cls.api_summary = summary().body
        cls.api_all = all_exposures()

    def page(self, w=1280, h=900):
        ctx = self.browser.new_context(viewport={"width": w, "height": h})
        pg = ctx.new_page()
        self.requests = []
        pg.on("request", lambda rq: self.requests.append(rq.url))
        pg.goto(BASE + "/dashboard")
        return ctx, pg

    @staticmethod
    def wait_js(pg, fn, arg=None, timeout=8.0):
        """poll with page.evaluate (works under a strict CSP; wait_for_function needs unsafe-eval)."""
        import time
        end = time.time() + timeout
        last = None
        while time.time() < end:
            last = pg.evaluate(fn, arg)
            if last:
                return last
            time.sleep(0.1)
        raise AssertionError(f"condition not met in {timeout}s: {fn[:120]}")

    @staticmethod
    def tid(pg, t):
        return pg.locator(f'[data-testid="{t}"]')

    def open_with(self, pg, token):
        self.tid(pg, "dashboard-token").fill(token)
        self.tid(pg, "dashboard-open").click()

    def wait_fleet(self, pg):
        self.tid(pg, "summary-day").wait_for(state="visible", timeout=8000)

    def expected_rows(self, eco=""):
        qs = "?limit=50" + (f"&ecosystem={eco}" if eco else "")
        return exposures(OPS, qs).body["exposures"]

    def row_state(self, e):
        return "exploited" if e["exploited"] else ("overdue" if e["overdue"] else "open")

    def test_initial_state_hides_the_fleet(self):
        ctx, pg = self.page()
        try:
            for t in ("dashboard-token", "dashboard-open", "dashboard-refresh", "exposures-ecosystem"):
                self.assertTrue(self.tid(pg, t).first.is_visible(), t) if t != "dashboard-refresh" else None
            for t in ("summary-day", "summary-open-exposures", "summary-overdue", "summary-exploited-open", "summary-risk"):
                self.assertFalse(self.tid(pg, t).first.is_visible() if self.tid(pg, t).count() else False, t)
            self.assertEqual(pg.locator('[data-testid^="exposure-"]:visible').count(), 0)
            self.assertFalse(self.tid(pg, "dashboard-error").first.is_visible() if self.tid(pg, "dashboard-error").count() else False)
            opts = pg.locator('[data-testid="exposures-ecosystem"] option')
            self.assertEqual(sorted(o.get_attribute("value") for o in opts.element_handles()), sorted(["", "plain", "wren", "heron", "crane"]))
            pg.screenshot(path=os.path.join(SHOT_DIR, "initial-1280.png"), full_page=True)
        finally:
            ctx.close()

    def test_open_shows_summary_and_first_50_rows_in_order(self):
        ctx, pg = self.page()
        try:
            self.open_with(pg, OPS)
            self.wait_fleet(pg)
            s = summary().body
            for k, t in (("day", "summary-day"), ("open_exposures", "summary-open-exposures"), ("overdue", "summary-overdue"),
                         ("exploited_open", "summary-exploited-open"), ("risk", "summary-risk")):
                txt = self.tid(pg, t).inner_text().strip()
                self.assertRegex(txt, r"^[0-9]+$", (t, txt))
                self.assertEqual(int(txt), s[k], t)
            self.assertGreater(s["open_exposures"], 50)
            self.assertFalse(self.tid(pg, "dashboard-error").count() and self.tid(pg, "dashboard-error").first.is_visible())
            exp = self.expected_rows()
            self.assertEqual(len(exp), 50)
            kids = pg.locator('[data-testid="exposures"] > *')
            self.assertEqual(kids.count(), 50)
            ids = [k.get_attribute("data-testid") for k in kids.element_handles()]
            self.assertEqual(ids, [f"exposure-{e['deployment_id']}/{e['advisory_id']}" for e in exp])
            for e in exp[:50]:
                base = f"exposure-{e['deployment_id']}/{e['advisory_id']}"
                self.assertEqual(self.tid(pg, base + "-package").inner_text().strip(), f"{e['ecosystem']} {e['package']}")
                self.assertEqual(self.tid(pg, base + "-version").inner_text().strip(), e["version"])
                due = self.tid(pg, base + "-due").inner_text().strip()
                self.assertRegex(due, r"^[0-9]+$")
                self.assertEqual(int(due), e["fix_by"])
                self.assertEqual(self.tid(pg, base + "-state").inner_text().strip(), self.row_state(e), base)
            pg.screenshot(path=os.path.join(SHOT_DIR, "open-1280.png"), full_page=True)
            # every request stayed on the service's own origin
            for u in self.requests:
                self.assertTrue(u.startswith(BASE) or u.startswith("data:") or u.startswith("blob:"), ("external request", u))
        finally:
            ctx.close()

    def test_state_labels_cover_exploited_overdue_open(self):
        # exploited & overdue -> exploited ; overdue only -> overdue ; open : fix_by in the future
        e = self.api_all
        self.assertTrue(any(x["exploited"] and x["overdue"] for x in e))
        self.assertTrue(any((not x["exploited"]) and x["overdue"] for x in e))
        # make an "open" one: a late scan opens an exposure whose fix_by is after day 11
        self.day_now = summary().body["day"]
        self.assertEqual(scan("dep001", self.day_now, [("plain", "libz", "1.0.0"), ("wren", "libz", "2.0.0")]).status, 200)
        ctx, pg = self.page()
        try:
            self.open_with(pg, OPS)
            self.wait_fleet(pg)
            self.tid(pg, "exposures-ecosystem").select_option("wren")
            self.wait_js(pg, "() => document.querySelectorAll('[data-testid^=\"exposure-\"][data-testid$=\"-state\"]').length > 0")
            exp = self.expected_rows("wren")
            states = {self.row_state(x) for x in exp}
            self.assertIn("open", states)
            for x in exp:
                base = f"exposure-{x['deployment_id']}/{x['advisory_id']}"
                self.assertEqual(self.tid(pg, base + "-state").inner_text().strip(), self.row_state(x))
        finally:
            ctx.close()
            # restore deterministic world for the other tests
            scan("dep001", summary().body["day"], [("plain", "libz", "1.0.0")])

    def test_ecosystem_filter_each_value(self):
        ctx, pg = self.page()
        try:
            self.open_with(pg, OPS)
            self.wait_fleet(pg)
            for eco in ("heron", "crane", "wren", "plain", ""):
                self.tid(pg, "exposures-ecosystem").select_option(eco)
                exp = self.expected_rows(eco)
                want = [f"exposure-{e['deployment_id']}/{e['advisory_id']}" for e in exp]
                self.wait_js(pg,
                    "(want) => { const k=[...document.querySelectorAll('[data-testid=\"exposures\"] > *')]"
                    ".map(x=>x.getAttribute('data-testid')); return JSON.stringify(k)===JSON.stringify(want); }", want)
                if eco:
                    for e in exp:
                        base = f"exposure-{e['deployment_id']}/{e['advisory_id']}"
                        self.assertTrue(self.tid(pg, base + "-package").inner_text().strip().startswith(eco + " "), (eco, base))
        finally:
            ctx.close()

    def test_wrong_token_shows_error_and_no_fleet(self):
        ctx, pg = self.page()
        try:
            for bad in (T1, "nope-nope", FEED, SCAN):
                self.open_with(pg, bad)
                err = self.tid(pg, "dashboard-error")
                err.first.wait_for(state="visible", timeout=8000)
                self.assertGreater(len(err.first.inner_text().strip()), 0)
                self.assertEqual(pg.locator('[data-testid^="summary-"]:visible').count(), 0)
                self.assertEqual(pg.locator('[data-testid^="exposure-"]:visible').count(), 0)
                body = pg.inner_text("body")
                self.assertNotIn("PL-1", body)
                self.assertNotIn("dep001", body)
            pg.screenshot(path=os.path.join(SHOT_DIR, "error-1280.png"), full_page=True)
            # recover with the real token, the error goes away
            self.open_with(pg, OPS)
            self.wait_fleet(pg)
            self.assertFalse(self.tid(pg, "dashboard-error").count() and self.tid(pg, "dashboard-error").first.is_visible())
            # and a later bad token takes the fleet away again
            self.open_with(pg, "nope-again")
            self.tid(pg, "dashboard-error").first.wait_for(state="visible", timeout=8000)
            self.wait_js(pg, "() => document.querySelectorAll('[data-testid^=\"exposure-dep\"]').length === 0 || "
                         "[...document.querySelectorAll('[data-testid^=\"exposure-dep\"]')].every(e => e.offsetParent === null)")
            self.assertEqual(pg.locator('[data-testid^="summary-"]:visible').count(), 0)
            self.assertEqual(pg.locator('[data-testid^="exposure-"]:visible').count(), 0)
        finally:
            ctx.close()

    def test_refresh_keeps_token_and_filter_and_reads_again(self):
        ctx, pg = self.page()
        try:
            self.open_with(pg, OPS)
            self.wait_fleet(pg)
            self.tid(pg, "exposures-ecosystem").select_option("heron")
            before = self.expected_rows("heron")
            self.wait_js(pg, "() => document.querySelectorAll('[data-testid=\"exposures\"] > *').length === %d" % len(before))
            # new data behind the page's back
            day = summary().body["day"] + 1
            r = scan("dep005", day, [("plain", "libz", "1.0.0"), ("heron", "libz", "1.0")])
            self.assertEqual(r.status, 200)
            after = self.expected_rows("heron")
            self.assertEqual(len(after), len(before) + 2)
            self.tid(pg, "dashboard-refresh").click()
            self.wait_js(pg, "() => document.querySelectorAll('[data-testid=\"exposures\"] > *').length === %d" % len(after))
            self.assertEqual(self.tid(pg, "exposures-ecosystem").input_value(), "heron")
            self.assertEqual(self.tid(pg, "dashboard-token").input_value(), OPS)
            self.assertEqual(int(self.tid(pg, "summary-day").inner_text().strip()), day)
            want = [f"exposure-{e['deployment_id']}/{e['advisory_id']}" for e in after]
            got = [k.get_attribute("data-testid") for k in pg.locator('[data-testid="exposures"] > *').element_handles()]
            self.assertEqual(got, want)
        finally:
            ctx.close()

    def test_token_not_in_url_or_storage(self):
        ctx, pg = self.page()
        try:
            self.open_with(pg, OPS)
            self.wait_fleet(pg)
            self.assertNotIn(OPS, pg.url)
            st = pg.evaluate("JSON.stringify([Object.entries(localStorage), Object.entries(sessionStorage), document.cookie])")
            self.assertNotIn(OPS, st, "token persisted in browser storage (not forbidden by the spec; flagged)")
            self.assertTrue(all(OPS not in u for u in self.requests), "token in a URL")
        finally:
            ctx.close()

    def test_responsive_and_accessible(self):
        for (w, h, name) in ((1280, 900, "desktop"), (768, 1024, "tablet"), (375, 740, "phone")):
            ctx, pg = self.page(w, h)
            try:
                self.open_with(pg, OPS)
                self.wait_fleet(pg)
                pg.screenshot(path=os.path.join(SHOT_DIR, f"responsive-{name}-{w}.png"), full_page=True)
                over = pg.evaluate("document.documentElement.scrollWidth - document.documentElement.clientWidth")
                self.assertLessEqual(over, 2, f"horizontal overflow at {w}px: {over}px")
                self.assertTrue(self.tid(pg, "dashboard-open").is_visible())
                self.assertTrue(self.tid(pg, "summary-risk").is_visible())
                bb = self.tid(pg, "dashboard-open").bounding_box()
                self.assertGreaterEqual(bb["height"], 24)
                # accessibility: names for the controls
                names = pg.evaluate("""() => {
                  const out = {};
                  for (const id of ['dashboard-token','exposures-ecosystem','dashboard-open','dashboard-refresh']) {
                    const el = document.querySelector('[data-testid="'+id+'"]');
                    let n = el.getAttribute('aria-label') || '';
                    const lb = el.getAttribute('aria-labelledby');
                    if (!n && lb) n = lb.split(/\\s+/).map(i => (document.getElementById(i)||{}).textContent||'').join(' ');
                    if (!n && el.id) { const l = document.querySelector('label[for="'+el.id+'"]'); if (l) n = l.textContent; }
                    if (!n) { const l = el.closest('label'); if (l) n = l.textContent; }
                    if (!n && (el.tagName === 'BUTTON')) n = el.textContent;
                    if (!n) n = el.getAttribute('title') || el.getAttribute('placeholder') || '';
                    out[id] = [el.tagName, n.trim(), el.type || ''];
                  }
                  return out; }""")
                for k, (tag, n, typ) in names.items():
                    self.assertTrue(n, ("no accessible name", k, tag))
                self.assertEqual(names["dashboard-open"][0], "BUTTON")
                self.assertEqual(names["exposures-ecosystem"][0], "SELECT")
                self.assertEqual(names["dashboard-token"][0], "INPUT")
                self.assertEqual(pg.evaluate("document.documentElement.lang !== ''"), True, "html lang missing")
                self.assertEqual(pg.evaluate("!!document.querySelector('meta[name=viewport]')"), True, "viewport meta missing")
                self.assertTrue(pg.title().strip() != "")
            finally:
                ctx.close()

    def test_keyboard_flow(self):
        ctx, pg = self.page()
        try:
            self.tid(pg, "dashboard-token").focus()
            pg.keyboard.type(OPS)
            pg.keyboard.press("Tab")
            focused = pg.evaluate("document.activeElement && document.activeElement.getAttribute('data-testid')")
            self.assertIn(focused, ("dashboard-open", "dashboard-refresh", "exposures-ecosystem"), focused)
        finally:
            ctx.close()


@unittest.skipIf(sync_playwright is None, "playwright not installed (run in the WSL venv)")
class TestBrowserLargeDays(unittest.TestCase):
    """Days are exact integers of any size (stage-1 §1): the page must not round them (JS Number loses > 2**53)."""

    def test_large_day_and_fix_by_are_rendered_exactly(self):
        big = 2 ** 53 + 1
        reset()
        self.assertEqual(release("libz", "1.0.0", big).status, 201)
        self.assertEqual(advisory("A1", "libz", [{"introduced": None, "fixed": None}], 95, big).status, 201)
        self.assertEqual(scan("d1", big + 2, [("plain", "libz", "1.0.0")]).status, 200)
        ex = all_exposures()
        self.assertEqual(ex[0]["fix_by"], big + 2 + 7)
        with sync_playwright() as pw:
            b = pw.chromium.launch()
            try:
                pg = b.new_page()
                pg.goto(BASE + "/dashboard")
                pg.locator('[data-testid="dashboard-token"]').fill(OPS)
                pg.locator('[data-testid="dashboard-open"]').click()
                pg.locator('[data-testid="summary-day"]').wait_for(state="visible", timeout=8000)
                self.assertEqual(pg.locator('[data-testid="summary-day"]').inner_text().strip(), str(big + 2))
                self.assertEqual(pg.locator('[data-testid="exposure-d1/A1-due"]').inner_text().strip(), str(big + 9))
                self.assertEqual(pg.locator('[data-testid="summary-risk"]').inner_text().strip(), str(summary().body["risk"]))
            finally:
                b.close()


if __name__ == "__main__":
    unittest.main()
