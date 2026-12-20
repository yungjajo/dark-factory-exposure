"""R12 Dashboard (S2 'Dashboard'). Needs playwright (python) + chromium. Env: EXPOSURE_BASE, SHOT_DIR (screenshots)."""
import json
import os
import re
import time
import unittest
from urllib.parse import urlparse
from common import *

try:
    from playwright.sync_api import sync_playwright
except Exception:  # pragma: no cover
    sync_playwright = None

SHOT = os.environ.get("SHOT_DIR", os.path.join(os.path.dirname(__file__), "shots"))
TID = lambda t: '[data-testid="%s"]' % t
DEPS = ["dep.1", "dep:2", "dep-3", "dep_4"]
ECO_V = {"plain": "1.0.0", "wren": "1.0.0", "heron": "1.0", "crane": "1.0"}


def seed(many=True):
    deps = [{"deployment_id": d, "team_id": "t1", "criticality": 1 + i, "windows": [0, 1, 2, 3, 4, 5, 6]} for i, d in enumerate(DEPS)]
    std_reset(deployments=deps)
    plan = [("wren", "w%02d" % i) for i in range(20 if many else 2)] + [("heron", "h%d" % i) for i in range(5)] + \
           [("crane", "c%d" % i) for i in range(3)] + [("plain", "p%d" % i) for i in range(2)]
    for e, p in plan:
        assert release(p, ECO_V[e], 0, eco=e)[0] == 201
        sev = 95 if p in ("w00", "w01", "h0") else 10
        assert advisory("A-" + p, p, [rng(None, {"plain": "2.0.0", "wren": "2.0.0", "heron": "2.0", "crane": "2.0"}[e])], sev=sev, eco=e)[0] == 201
    for d in DEPS:
        assert scan(d, [(e, p, ECO_V[e]) for e, p in plan], 1)[0] == 200
    assert post("/advisories/A-w00/exploited", FEED, {"day": 2})[0] == 200
    assert release("raise-day", "1.0.0", 20)[0] == 201   # day 20 > fix_by (8) of the sev-95 exposures


@unittest.skipIf(sync_playwright is None, "playwright not installed")
class Dashboard(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        os.makedirs(SHOT, exist_ok=True)
        cls.pw = sync_playwright().start()
        cls.br = cls.pw.chromium.launch()
        seed()

    @classmethod
    def tearDownClass(cls):
        cls.br.close(); cls.pw.stop()

    def newpage(self, w=1280, h=900):
        ctx = self.br.new_context(viewport={"width": w, "height": h})
        pg = ctx.new_page()
        self.reqs, self.console = [], []
        pg.on("request", lambda r: self.reqs.append(r.url))
        pg.on("console", lambda m: self.console.append((m.type, m.text)) if m.type in ("error",) else None)
        pg.on("pageerror", lambda e: self.console.append(("pageerror", str(e))))
        self.ctx = ctx
        return pg

    def vis(self, pg, tid):
        loc = pg.locator(TID(tid))
        return loc.count() > 0 and loc.first.is_visible()

    def open_dash(self, pg, token=OPS):
        pg.goto(BASE + "/dashboard")
        pg.locator(TID("dashboard-token")).fill(token)
        pg.locator(TID("dashboard-open")).click()

    def rows(self, pg):
        out = []
        for r in pg.locator(TID("exposures") + " > *").all():
            tid = r.get_attribute("data-testid")
            out.append(tid)
        return out

    def api_rows(self, eco=""):
        j = expos(OPS, "?limit=50" + ("&ecosystem=" + eco if eco else ""))
        return ["exposure-%s/%s" % (e["deployment_id"], e["advisory_id"]) for e in j["exposures"]], j["exposures"]

    # ---- D1 served, no token, no external host
    def test_D1_served_without_token_and_self_contained(self):
        s, j, _ = call("GET", "/dashboard")
        self.assertEqual(s, 200)
        raw = rawcall(BASE, "GET", "/dashboard")
        self.assertEqual(raw[0], 200)
        html = raw[1].decode("utf-8", "replace")
        self.assertIn("data-testid", html + (open(__file__).read() if False else ""))
        pg = self.newpage()
        pg.goto(BASE + "/dashboard")
        pg.locator(TID("dashboard-token")).fill(OPS)
        pg.locator(TID("dashboard-open")).click()
        pg.wait_for_selector(TID("summary-day"))
        host = urlparse(BASE).netloc
        for u in self.reqs:
            if u.startswith("data:") or u.startswith("blob:"):
                continue
            self.assertEqual(urlparse(u).netloc, host, "external request: " + u)
        self.assertEqual([c for c in self.console], [], "console errors")
        # no external hosts even textually in the served page
        for m in re.findall(r"(?:https?:)?//[A-Za-z0-9.-]+\.[a-z]{2,}", html):
            if "w3.org" in m:
                continue  # xmlns namespace URI, not a request
            self.assertIn(host.split(":")[0], m, "external reference in HTML: " + m)

    # ---- D2 initial state
    def test_D2_initial_state_and_select_options(self):
        pg = self.newpage()
        pg.goto(BASE + "/dashboard")
        for t in ["dashboard-token", "dashboard-open", "dashboard-refresh", "exposures-ecosystem"]:
            self.assertEqual(pg.locator(TID(t)).count(), 1, t)
            self.assertTrue(self.vis(pg, t), t + " visible from start")
        for t in ["summary-day", "summary-open-exposures", "summary-overdue", "summary-exploited-open", "summary-risk"]:
            self.assertFalse(self.vis(pg, t), t)
        self.assertEqual([r for r in pg.locator('[data-testid^="exposure-"]').all() if r.is_visible()], [])
        self.assertFalse(self.vis(pg, "dashboard-error"))
        opts = pg.locator(TID("exposures-ecosystem") + " option")
        self.assertEqual(opts.count(), 5)
        self.assertEqual(sorted(o.get_attribute("value") for o in opts.all()), sorted(["", "plain", "wren", "heron", "crane"]))
        self.assertEqual(pg.locator(TID("exposures-ecosystem")).evaluate("e => e.tagName"), "SELECT")
        pg.screenshot(path=os.path.join(SHOT, "d2-initial-1280.png"), full_page=True)

    # ---- D3 open success: summary + rows
    def test_D3_open_shows_summary_and_exposures_in_api_order(self):
        pg = self.newpage()
        self.open_dash(pg)
        pg.wait_for_selector(TID("summary-day"))
        sm = get("/summary", OPS)[1]
        for k, t in [("day", "summary-day"), ("open_exposures", "summary-open-exposures"), ("overdue", "summary-overdue"),
                     ("exploited_open", "summary-exploited-open"), ("risk", "summary-risk")]:
            txt = pg.locator(TID(t)).inner_text().strip()
            self.assertEqual(txt, str(sm[k]), t)
            self.assertRegex(txt, r"^(0|[1-9][0-9]*)$")
        want, items = self.api_rows()
        self.assertEqual(self.rows(pg), want)
        self.assertEqual(len(want), 50)
        self.assertFalse(self.vis(pg, "dashboard-error"))
        for e in items[:50]:
            base = "exposure-%s/%s" % (e["deployment_id"], e["advisory_id"])
            self.assertEqual(pg.locator(TID(base + "-package")).inner_text().strip(), "%s %s" % (e["ecosystem"], e["package"]))
            self.assertEqual(pg.locator(TID(base + "-version")).inner_text().strip(), e["version"])
            due = pg.locator(TID(base + "-due")).inner_text().strip()
            self.assertEqual(due, str(e["fix_by"]))
            self.assertRegex(due, r"^(0|[1-9][0-9]*)$")
            st = "exploited" if e["exploited"] else "overdue" if e["overdue"] else "open"
            self.assertEqual(pg.locator(TID(base + "-state")).inner_text().strip(), st, base)
        states = {pg.locator(TID("exposure-%s/%s-state" % (e["deployment_id"], e["advisory_id"]))).inner_text().strip() for e in items}
        self.assertEqual(states, {"exploited", "overdue", "open"}, "scenario must show all three states")
        pg.screenshot(path=os.path.join(SHOT, "d3-open-1280.png"), full_page=True)
        self.assertEqual(self.console, [])

    # ---- D4 filter
    def test_D4_ecosystem_filter_and_refresh_keeps_token_and_filter(self):
        pg = self.newpage()
        self.open_dash(pg)
        pg.wait_for_selector(TID("summary-day"))
        for eco in ["heron", "crane", "plain", "wren", ""]:
            pg.locator(TID("exposures-ecosystem")).select_option(eco)
            want, _ = self.api_rows(eco)
            pg.wait_for_function("([w]) => document.querySelectorAll('[data-testid=\"exposures\"] > *').length === w", arg=[len(want)])
            self.assertEqual(self.rows(pg), want, eco)
        pg.locator(TID("exposures-ecosystem")).select_option("crane")
        want, _ = self.api_rows("crane")
        pg.wait_for_function("() => document.querySelectorAll('[data-testid=\"exposures\"] > *').length === 12")
        # new crane advisory + refresh (no token retyping, filter kept)
        self.assertEqual(release("cnew", "1.0", 20, eco="crane")[0], 201)
        self.assertEqual(advisory("A-cnew", "cnew", [rng(None, "2.0")], eco="crane", day=20)[0], 201)
        self.assertEqual(scan("dep.1", [("crane", "cnew", "1.0")] + [(e, p, ECO_V[e]) for e, p in
                                                                    [("crane", "c0"), ("crane", "c1"), ("crane", "c2")]], 20)[0], 200)
        pg.locator(TID("dashboard-refresh")).click()
        want, _ = self.api_rows("crane")
        pg.wait_for_function("([n]) => document.querySelectorAll('[data-testid=\"exposures\"] > *').length === n", arg=[len(want)])
        self.assertEqual(self.rows(pg), want)
        self.assertEqual(pg.locator(TID("exposures-ecosystem")).input_value(), "crane")
        sm = get("/summary", OPS)[1]
        self.assertEqual(pg.locator(TID("summary-open-exposures")).inner_text().strip(), str(sm["open_exposures"]))
        self.assertEqual(pg.locator(TID("dashboard-token")).input_value(), OPS)
        # restore dep.1 for later tests
        scan("dep.1", [(e, p, ECO_V[e]) for e, p in [("crane", "c0"), ("crane", "c1"), ("crane", "c2")]], 20)

    # ---- D5 error behaviours
    def test_D5_non_ops_token_error_and_no_fleet(self):
        for tok in ["wrong-token", T1, FEED, SCAN, ""]:
            pg = self.newpage()
            self.open_dash(pg, tok)
            pg.wait_for_selector(TID("dashboard-error"), state="visible", timeout=5000)
            self.assertTrue(len(pg.locator(TID("dashboard-error")).inner_text().strip()) > 0)
            for t in ["summary-day", "summary-open-exposures", "summary-overdue", "summary-exploited-open", "summary-risk"]:
                self.assertFalse(self.vis(pg, t), "%s visible with token %r" % (t, tok))
            self.assertEqual([x for x in pg.locator('[data-testid^="exposure-"]').all() if x.is_visible()], [])
            pg.screenshot(path=os.path.join(SHOT, "d5-error-%s.png" % (tok or "empty")), full_page=True)
            self.ctx.close()

    def test_D6_error_after_success_removes_fleet_and_recovery_hides_error(self):
        pg = self.newpage()
        self.open_dash(pg)
        pg.wait_for_selector(TID("summary-day"))
        pg.locator(TID("dashboard-token")).fill("bad")
        pg.locator(TID("dashboard-open")).click()
        pg.wait_for_selector(TID("dashboard-error"), state="visible")
        self.assertFalse(self.vis(pg, "summary-day"))
        self.assertEqual([x for x in pg.locator('[data-testid^="exposure-"]').all() if x.is_visible()], [])
        # refresh with the bad token keeps failing
        pg.locator(TID("dashboard-refresh")).click()
        time.sleep(0.5)
        self.assertTrue(self.vis(pg, "dashboard-error")); self.assertFalse(self.vis(pg, "summary-day"))
        pg.locator(TID("dashboard-token")).fill(OPS)
        pg.locator(TID("dashboard-open")).click()
        pg.wait_for_selector(TID("summary-day"), state="visible")
        self.assertFalse(self.vis(pg, "dashboard-error"))
        # refresh -> failure when token invalidated on the server side (rotate ops? use team token typed then refresh)
        pg.screenshot(path=os.path.join(SHOT, "d6-recovered.png"), full_page=True)

    def test_D7_network_failure_shows_error_no_fleet(self):
        pg = self.newpage()
        self.open_dash(pg)
        pg.wait_for_selector(TID("summary-day"))
        pg.route("**/summary*", lambda r: r.abort())
        pg.locator(TID("dashboard-refresh")).click()
        pg.wait_for_selector(TID("dashboard-error"), state="visible", timeout=5000)
        self.assertFalse(self.vis(pg, "summary-day"))
        self.assertEqual([x for x in pg.locator('[data-testid^="exposure-"]').all() if x.is_visible()], [])

    # ---- D8 last request wins
    def test_D8_filter_race_last_choice_wins(self):
        pg = self.newpage()
        self.open_dash(pg)
        pg.wait_for_selector(TID("summary-day"))

        def slow(route):
            time.sleep(1.5)
            route.continue_()
        pg.route("**/exposures?*ecosystem=wren*", slow)
        pg.locator(TID("exposures-ecosystem")).select_option("wren")
        time.sleep(0.2)
        pg.locator(TID("exposures-ecosystem")).select_option("heron")
        time.sleep(3.5)
        want, _ = self.api_rows("heron")
        self.assertEqual(self.rows(pg), want)
        self.assertEqual(pg.locator(TID("exposures-ecosystem")).input_value(), "heron")

    # ---- D9 token handling
    def test_D9_token_not_leaked_to_url_storage_or_cookies(self):
        pg = self.newpage()
        self.open_dash(pg)
        pg.wait_for_selector(TID("summary-day"))
        self.assertNotIn(OPS, pg.url)
        self.assertEqual(pg.evaluate("JSON.stringify([Object.entries(localStorage),Object.entries(sessionStorage),document.cookie])").count(OPS), 0)
        for u in self.reqs:
            self.assertNotIn(OPS, u)
        self.assertEqual([c for c in self.ctx.cookies() if OPS in json.dumps(c)], [])

    # ---- D10 empty fleet
    def test_D10_zero_state(self):
        std_reset()
        pg = self.newpage()
        self.open_dash(pg)
        pg.wait_for_selector(TID("summary-day"))
        for t in ["summary-day", "summary-open-exposures", "summary-overdue", "summary-exploited-open", "summary-risk"]:
            self.assertEqual(pg.locator(TID(t)).inner_text().strip(), "0", t)
        self.assertEqual(pg.locator(TID("exposures") + " > *").count(), 0)
        seed()

    # ---- D11 responsive + a11y + interaction states
    def test_D11_responsive_layout_and_screenshots(self):
        for (w, h) in [(1280, 800), (768, 1024), (375, 667), (320, 568)]:
            pg = self.newpage(w, h)
            self.open_dash(pg)
            pg.wait_for_selector(TID("summary-day"))
            pg.wait_for_selector(TID("exposures") + " > *")
            ov = pg.evaluate("() => [document.documentElement.scrollWidth, document.documentElement.clientWidth]")
            self.assertLessEqual(ov[0], ov[1] + 1, "horizontal page overflow at %dx%d: %s" % (w, h, ov))
            for t in ["dashboard-token", "dashboard-open", "dashboard-refresh", "exposures-ecosystem", "summary-risk"]:
                bb = pg.locator(TID(t)).bounding_box()
                self.assertIsNotNone(bb, t)
                self.assertGreaterEqual(bb["x"], -1, t); self.assertLessEqual(bb["x"] + bb["width"], w + 1, "%s overflows at %d" % (t, w))
            for t in ["dashboard-open", "dashboard-refresh"]:
                bb = pg.locator(TID(t)).bounding_box()
                self.assertGreaterEqual(bb["height"], 24, "%s too small to tap at %d" % (t, w))
            pg.screenshot(path=os.path.join(SHOT, "d11-%dx%d.png" % (w, h)), full_page=True)
            self.ctx.close()

    def test_D12_accessibility_basics(self):
        pg = self.newpage()
        pg.goto(BASE + "/dashboard")
        self.assertTrue(pg.evaluate("document.documentElement.lang") not in ("", None), "html lang")
        self.assertTrue(pg.title().strip(), "title")
        names = pg.evaluate("""() => ['dashboard-token','dashboard-open','dashboard-refresh','exposures-ecosystem'].map(t => {
            const e = document.querySelector('[data-testid="'+t+'"]');
            const lab = e.labels && e.labels.length ? e.labels[0].innerText : '';
            return [t, (e.getAttribute('aria-label')||'') + (e.getAttribute('aria-labelledby')?'L':'') + lab + (e.innerText||'') + (e.getAttribute('title')||'') + (e.getAttribute('placeholder')||'')];})""")
        for t, n in names:
            self.assertTrue(n.strip(), "no accessible name for " + t)
        tok = pg.locator(TID("dashboard-token"))
        self.assertTrue(pg.evaluate("e => (e.labels && e.labels.length>0) || !!e.getAttribute('aria-label') || !!e.getAttribute('aria-labelledby')", tok.element_handle()), "token input needs a real label (placeholder alone is not)")
        self.assertTrue(pg.evaluate("e => (e.labels && e.labels.length>0) || !!e.getAttribute('aria-label') || !!e.getAttribute('aria-labelledby')", pg.locator(TID("exposures-ecosystem")).element_handle()))
        self.assertIn(tok.get_attribute("type"), ("password", "text", None))
        # keyboard operation: tab to token, type, tab to open, Enter
        tok.focus()
        pg.keyboard.type(OPS)
        seen = []
        for _ in range(6):
            pg.keyboard.press("Tab")
            seen.append(pg.evaluate("document.activeElement && document.activeElement.getAttribute('data-testid')"))
            if seen[-1] == "dashboard-open":
                break
        self.assertIn("dashboard-open", seen, "open reachable by keyboard: %s" % seen)
        pg.keyboard.press("Enter")
        pg.wait_for_selector(TID("summary-day"), state="visible", timeout=5000)
        # focus visible style (outline not removed entirely)
        pg.locator(TID("dashboard-refresh")).focus()
        outline = pg.evaluate("e => { const s = getComputedStyle(e); return [s.outlineStyle, s.outlineWidth, s.boxShadow]; }", pg.locator(TID("dashboard-refresh")).element_handle())
        self.assertFalse(outline[0] == "none" and outline[2] == "none", "no visible focus indicator: %s" % outline)
        pg.screenshot(path=os.path.join(SHOT, "d12-focus.png"), full_page=True)

    def test_D13_text_content_not_html_injection_and_typography(self):
        pg = self.newpage()
        self.open_dash(pg)
        pg.wait_for_selector(TID("summary-day"))
        fs = pg.evaluate("() => parseFloat(getComputedStyle(document.querySelector('[data-testid=\"summary-day\"]')).fontSize)")
        self.assertGreaterEqual(fs, 12)
        # no <script>/<img> in text of rows (all server values are plain text)
        self.assertEqual(pg.locator(TID("exposures") + " script").count(), 0)

    def test_D14_dashboard_unaffected_by_auth_header_rules(self):
        # no token needed, any method other than GET is not 200; unknown sub-path 404
        self.assertEqual(rawcall(BASE, "GET", "/dashboard")[0], 200)
        self.assertEqual(rawcall(BASE, "GET", "/dashboard", token="garbage")[0], 200)
        self.assertEqual(rawcall(BASE, "GET", "/dashboard/nope")[0], 404)


if __name__ == "__main__":
    unittest.main()
