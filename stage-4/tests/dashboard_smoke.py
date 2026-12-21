"""Browser check of /dashboard (optional dev check; needs `playwright` and a browser).

    python tests/dashboard_smoke.py http://127.0.0.1:8080 /path/to/new-screenshot-dir

The service must be running and is reset and seeded by this script (it uses the test
endpoints).  Prints one line per check and exits non-zero on the first failure.
"""
import json
import os
import sys
import urllib.request

from playwright.sync_api import sync_playwright

BASE = sys.argv[1].rstrip("/")
OUT = sys.argv[2]
os.makedirs(OUT, exist_ok=True)
TOK = {"ops": "ops-tok", "feed": "feed-tok", "scanner": "scan-tok", "t1": "t1-tok"}
_k = [0]


def call(method, path, body=None, tok=None):
    req = urllib.request.Request(BASE + path, method=method,
                                 data=None if body is None else json.dumps(body).encode())
    if tok:
        req.add_header("Authorization", "Bearer " + TOK.get(tok, tok))
        _k[0] += 1
        req.add_header("Idempotency-Key", "smoke-%d" % _k[0])
    try:
        r = urllib.request.urlopen(req)
    except urllib.error.HTTPError as e:
        r = e
    data = r.read()
    return r.status, (json.loads(data) if data else None)


def check(name, cond):
    print(("ok   " if cond else "FAIL ") + name)
    if not cond:
        sys.exit(1)


def seed():
    st, _ = call("POST", "/_test/reset", {
        "teams": [{"team_id": "t1", "token": TOK["t1"]}],
        "deployments": [{"deployment_id": "d%02d" % i, "team_id": "t1", "criticality": 3,
                         "windows": [0, 3]} for i in range(60)],
        "feed_token": TOK["feed"], "scanner_token": TOK["scanner"], "ops_token": TOK["ops"]})
    assert st == 204
    for eco, ver in (("heron", "1.9"), ("wren", "1.0.0"), ("plain", "1.0.0"), ("crane", "1.0")):
        call("POST", "/releases", {"ecosystem": eco, "package": "libz", "version": ver, "day": 0}, "feed")
        call("POST", "/advisories", {"advisory_id": "A-" + eco, "ecosystem": eco, "package": "libz",
                                     "ranges": [{"introduced": None, "fixed": None}],
                                     "severity": 95 if eco == "heron" else 50, "likelihood": 1,
                                     "day": 0}, "feed")
    call("POST", "/advisories/A-wren/exploited", {"day": 0}, "feed")
    for i in range(60):
        call("POST", "/deployments/d%02d/scans" % i, {"day": 1, "packages": [
            {"ecosystem": e, "package": "libz", "version": v}
            for e, v in (("heron", "1.9"), ("wren", "1.0.0"), ("plain", "1.0.0"), ("crane", "1.0"))]},
            "scanner")
    call("POST", "/plans", {"day": 9, "slots": 0}, "ops")      # moves the day: 7-day exposures overdue


def main():
    seed()
    with sync_playwright() as p:
        b = p.chromium.launch()
        external = []
        for size, name in (({"width": 1280, "height": 900}, "desktop"), ({"width": 375, "height": 800}, "mobile")):
            page = b.new_page(viewport=size)
            page.on("request", lambda r: external.append(r.url) if not r.url.startswith(BASE) else None)
            page.goto(BASE + "/dashboard")
            t = lambda tid: page.locator('[data-testid="%s"]' % tid)
            check(name + ": fleet hidden before open", not t("summary-day").is_visible()
                  and t("exposures").locator("> *").count() == 0 and not t("dashboard-error").is_visible())
            page.screenshot(path=os.path.join(OUT, name + "-1-initial.png"))
            t("dashboard-token").fill("t1-tok")
            t("dashboard-open").click()
            t("dashboard-error").wait_for(state="visible")
            check(name + ": non-ops token -> error, no fleet", not t("summary-day").is_visible()
                  and t("exposure-d00/A-heron").count() == 0 or not t("exposure-d00/A-heron").is_visible())
            page.screenshot(path=os.path.join(OUT, name + "-2-error.png"))
            t("dashboard-token").fill("nope")
            t("dashboard-open").click()
            page.wait_for_timeout(300)
            check(name + ": unknown token -> error", t("dashboard-error").is_visible())
            t("dashboard-token").fill("ops-tok")
            t("dashboard-open").click()
            t("summary-day").wait_for(state="visible")
            check(name + ": error hidden after success", not t("dashboard-error").is_visible())
            s = call("GET", "/summary", tok="ops")[1]
            for k, tid in (("day", "summary-day"), ("open_exposures", "summary-open-exposures"),
                           ("overdue", "summary-overdue"), ("exploited_open", "summary-exploited-open"),
                           ("risk", "summary-risk")):
                check(name + ": " + tid, t(tid).inner_text().strip() == str(s[k]))
            rows = t("exposures").locator("> *")
            check(name + ": 50 rows", rows.count() == 50)
            first = call("GET", "/exposures?limit=50", tok="ops")[1]["exposures"]
            ids = [r.get_attribute("data-testid") for r in rows.all()]
            check(name + ": row order", ids == ["exposure-%s/%s" % (e["deployment_id"], e["advisory_id"]) for e in first])
            e = first[0]
            pre = "exposure-%s/%s" % (e["deployment_id"], e["advisory_id"])
            check(name + ": package/version/due/state", (
                t(pre + "-package").inner_text() == e["ecosystem"] + " " + e["package"]
                and t(pre + "-version").inner_text() == e["version"]
                and t(pre + "-due").inner_text() == str(e["fix_by"])
                and t(pre + "-state").inner_text() == "exploited" if e["exploited"] else True))
            page.screenshot(path=os.path.join(OUT, name + "-3-fleet.png"), full_page=True)
            sel = t("exposures-ecosystem")
            check(name + ": five options", sel.locator("option").evaluate_all("o => o.map(x => x.value)")
                  == ["", "crane", "heron", "plain", "wren"])
            for eco in ("heron", "wren", "plain", "crane"):
                sel.select_option(eco)
                page.wait_for_function("(e) => [...document.querySelectorAll('[data-testid=exposures] > *')].length > 0 && "
                                       "[...document.querySelectorAll('[data-testid=exposures] > * [data-testid$=\"-package\"]')]"
                                       ".every(x => x.textContent.startsWith(e + ' '))", arg=eco)
                want = call("GET", "/exposures?limit=50&ecosystem=" + eco, tok="ops")[1]["exposures"]
                got = [r.get_attribute("data-testid") for r in t("exposures").locator("> *").all()]
                check(name + ": filter " + eco, got == ["exposure-%s/%s" % (x["deployment_id"], x["advisory_id"]) for x in want])
            sel.select_option("heron")
            page.wait_for_timeout(300)
            heron = call("GET", "/exposures?limit=1&ecosystem=heron", tok="ops")[1]["exposures"][0]
            check(name + ": overdue label", t("exposure-%s/%s-state" % (heron["deployment_id"], heron["advisory_id"])).inner_text() == "overdue")
            sel.select_option("wren")
            page.wait_for_timeout(300)
            w = call("GET", "/exposures?limit=1&ecosystem=wren", tok="ops")[1]["exposures"][0]
            check(name + ": exploited label", t("exposure-%s/%s-state" % (w["deployment_id"], w["advisory_id"])).inner_text() == "exploited")
            sel.select_option("plain")
            page.wait_for_timeout(300)
            pl = call("GET", "/exposures?limit=1&ecosystem=plain", tok="ops")[1]["exposures"][0]
            check(name + ": open label", t("exposure-%s/%s-state" % (pl["deployment_id"], pl["advisory_id"])).inner_text() == "open")
            call("POST", "/advisories", {"advisory_id": "A-new", "ecosystem": "plain", "package": "libz",
                                         "ranges": [{"introduced": None, "fixed": None}], "severity": 1,
                                         "likelihood": 1, "day": 9}, "feed")
            t("dashboard-refresh").click()
            page.wait_for_function("() => document.querySelector('[data-testid=summary-open-exposures]').textContent === '%d'"
                                   % call("GET", "/summary", tok="ops")[1]["open_exposures"])
            check(name + ": refresh keeps the filter", sel.input_value() == "plain")
            page.screenshot(path=os.path.join(OUT, name + "-4-filtered.png"), full_page=True)
            # a failing refresh removes the fleet
            call("POST", "/tokens", {"role": "feed", "token": "feed-2", "day": 9}, "ops")
            t("dashboard-token").fill("feed-tok")
            t("dashboard-refresh").click()
            t("dashboard-error").wait_for(state="visible")
            check(name + ": refresh with a bad token hides the fleet", not t("summary-risk").is_visible())
            if size["width"] < 400:
                check("mobile: no horizontal scroll", page.evaluate("document.documentElement.scrollWidth <= window.innerWidth"))
            page.close()
        check("nothing loaded from another host", external == [])
        b.close()


main()
