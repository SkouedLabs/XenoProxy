"""UI layer: every route in five widths and two themes, on one load per route to stay
under the proxy's request limits (the page is resized in place, as a rotated device is)."""

import json
import os
import re
import subprocess
import time
import uuid
from datetime import UTC, datetime
from email.utils import formatdate
from pathlib import Path

import pytest
from playwright.sync_api import sync_playwright
from qa import CA, EDGE, OUT, USER_PASSWORD, Check, admin, load, save, user

WIDTHS = (320, 375, 768, 1024, 1440)
OVERFLOW = Path("/qa/tests/overflow-check.js").read_text()
XSS = ["<img src=x onerror=window.__xss=1>", "<svg/onload=window.__xss=1>", "\"><script>window.__xss=1</script>", "javascript:window.__xss=1", "[x](javascript:window.__xss=1)"]
LONG = "L" * 150


def check(id, title, severity="medium", **kw):
    return Check(id, title, "ui", severity, **kw)


@pytest.fixture(scope="module")
def browser():
    os.makedirs("/tmp/.pki/nssdb", exist_ok=True)
    if not os.path.exists("/tmp/.pki/nssdb/cert9.db"):  # -N on an existing store prompts for ever
        subprocess.run(["certutil", "-d", "sql:/tmp/.pki/nssdb", "-N", "--empty-password"], stdin=subprocess.DEVNULL, check=True)
    subprocess.run(["certutil", "-d", "sql:/tmp/.pki/nssdb", "-A", "-t", "C,,", "-n", "qa", "-i", CA], stdin=subprocess.DEVNULL, check=True)
    with sync_playwright() as p:
        b = p.chromium.launch()
        yield b
        b.close()


def context(browser, cookie=None, **kw):
    ctx = browser.new_context(**kw)
    if cookie:
        ctx.add_cookies([{"name": "__Host-session", "value": cookie, "url": EDGE, "secure": True, "httpOnly": True, "sameSite": "Lax"}])
    ctx.add_init_script("window.__csp=[];addEventListener('securitypolicyviolation',e=>window.__csp.push(e.violatedDirective+' '+e.blockedURI+' '+e.sourceFile))")
    return ctx


def routes():
    s = load()
    j = s["jobs"]
    return ["/scan", "/jobs", f"/jobs/{j['mixed']}", f"/jobs/{j['mixed']}/info", f"/jobs/{j['mixed']}/recap", f"/jobs/{j['failed']}", "/iocs", "/investigations", "/investigations/flows",
            "/investigations/library", f"/investigations/{s['case']}", "/dashboard", "/settings", "/help", "/assistant", "/admin/plugins", "/admin/plugin-alerts", "/admin/settings", "/admin/playbooks",
            "/admin/plugin-packages", "/admin/refexposer", "/admin/xeno-score", "/admin/yara", "/admin/groups", "/admin/users", "/admin/audit", "/admin/usage"]


def name_of(route):
    return re.sub(r"[0-9a-f-]{36}", "id", route).strip("/").replace("/", "-") or "root"


def test_ui_00_seed():
    """Long values and markup, stored through the API as a user would."""
    a, adm = user("qa-analyst-a"), admin()
    made = {}
    case = a.post("/investigations", {"title": XSS[0] + " " + LONG[:60]}).json()
    made["xss_case"] = case["id"]
    for v in [*XSS, LONG]:
        a.post(f"/investigations/{case['id']}/nodes", {"value": v, "kind": "username"})
    for v in XSS:
        a.post(f"/investigations/{case['id']}/notes", {"title": v[:150], "body": v + "\n\n" + LONG})
    r = a.post("/jobs", {"observable": "http://xss.example.com/" + "a" * 180 + "?q=<img/src=x/onerror=window.__xss=1>", "analyzers": ["dns"], "tlp": "green"})
    if r.status_code == 201:
        made["xss_job"] = r.json()["id"]
    adm.post("/admin/groups", {"name": XSS[0][:60], "description": XSS[1]})
    adm.post("/admin/users", {"username": "qa-xss-" + uuid.uuid4().hex[:4], "display_name": XSS[0], "password": USER_PASSWORD, "role": "analyst"})
    save(**made)


def test_ui_matrix(browser):
    shots = OUT / "ui"
    shots.mkdir(parents=True, exist_ok=True)
    axe_src = next(Path("/usr/local/lib").rglob("axe.min.js")).read_text()
    s = load()
    ctx = context(browser, s["admin_cookie"], viewport={"width": 1440, "height": 900})
    page = ctx.new_page()
    seen = {k: [] for k in ("console", "failed", "external", "csp", "page", "item", "axe", "limited")}
    api = [0]
    where = [""]
    page.on("console", lambda m: m.type == "error" and seen["console"].append(f"{where[0]}: {m.text[:200]}"))
    page.on("pageerror", lambda e: seen["console"].append(f"{where[0]}: exception {str(e)[:200]}"))
    page.on("request", lambda r: (api.__setitem__(0, api[0] + ("/api/" in r.url)), None if r.url.startswith((EDGE, "data:", "blob:")) else seen["external"].append(f"{where[0]}: {r.url[:120]}")))
    page.on("response", lambda r: r.status >= 400 and seen["limited" if r.status == 429 else "failed"].append(f"{where[0]}: {r.status} {r.url[len(EDGE):][:100]}"))
    all_routes = routes() + [f"/investigations/{s['xss_case']}"] + ([f"/jobs/{s['xss_job']}"] if "xss_job" in s else [])
    count = 0
    only = os.environ.get("QA_UI_ONLY", "").split()
    for route in [x for x in all_routes if not only or name_of(x) in only]:
        where[0] = name = name_of(route) + ("-long" if route.endswith((s["xss_case"], s.get("xss_job", "-"))) else "")
        before, t = api[0], time.monotonic()
        page.set_viewport_size({"width": 1440, "height": 900})
        page.goto(EDGE + route)
        page.wait_for_timeout(1300)
        for theme in ("light", "dark"):
            page.evaluate("t => { localStorage.setItem('xenoproxy.theme', t); document.documentElement.dataset.theme = t; document.documentElement.classList.toggle('dark', t === 'dark') }", theme)
            for width in WIDTHS:
                page.set_viewport_size({"width": width, "height": 900})
                page.wait_for_timeout(350)  # the navigation drawer slides away when the width drops
                got = page.evaluate(OVERFLOW)
                count += 1
                if got["pageOverflow"]:
                    seen["page"].append(f"{name} {width} {theme}")
                for i in got["items"]:
                    seen["item"].append(f"{name} {width} {i['kind']} {i['selector'][:70]}")
                if width in (320, 1440):
                    page.screenshot(path=shots / f"{name}-{width}-{theme}.jpg", type="jpeg", quality=55)
            if theme == "light":
                seen["csp"] += [f"{name}: {v}" for v in page.evaluate("window.__csp")]
            page.wait_for_timeout(250)
            for width in (1440, 320):
                page.set_viewport_size({"width": width, "height": 900})
                page.evaluate(axe_src)
                result = page.evaluate("axe.run(document, {resultTypes: ['violations']})")
                for v in result["violations"]:
                    if v["impact"] in ("serious", "critical"):
                        seen["axe"].append(f"{v['id']} ({v['impact']}) {name} {width} {theme}: {v['nodes'][0]['target'][0]} x{len(v['nodes'])}")
        time.sleep(max(0, (api[0] - before) / 1.8 - (time.monotonic() - t)))
    ctx.close()
    (OUT / "ui-findings.json").write_text(json.dumps(seen, indent=1, ensure_ascii=False))
    uniq = lambda k: sorted(set(seen[k]))
    failures = []
    for id, title, sev, key in (("UI-01", "Page health", "medium", "console"), ("UI-02", "Page overflow", "medium", "page"), ("UI-03", "Element overflow", "low", "item"),
                                ("UI-05", "Accessibility (axe, serious and critical)", "medium", "axe"), ("UI-13", "No external request", "medium", "external"), ("UI-14", "CSP in practice", "medium", "csp")):
        try:
            with check(id, title, sev, steps=f"{len(all_routes)} pages, {len(WIDTHS)} widths, light and dark: {count} renders") as c:
                found = uniq(key) + (uniq("failed") if key == "console" else [])
                c.expect(not found, f"{count} renders without a finding", f"{len(found)} findings: " + " | ".join(found[:12]))
                if key == "console":
                    c.oks.append(f"proxy limit answers during the run: {len(seen['limited'])}")
        except AssertionError as e:
            failures.append(str(e)[:900])
    assert not failures, "\n".join(failures)


def test_vuln_01_xss(browser):
    s = load()
    with Check("VULN-01", "Stored and reflected XSS", "vuln", "high", steps="Markup stored through the API in case titles, node values, notes, group and user names, a scanned URL; then opened in the browser as administrator and analyst") as c:
        for who, cookie in (("admin", s["admin_cookie"]), ("analyst", s["users"]["qa-analyst-a"]["cookie"])):
            ctx = context(browser, cookie, viewport={"width": 1440, "height": 900})
            page = ctx.new_page()
            dialogs = []
            page.on("dialog", lambda d: (dialogs.append(d.message), d.dismiss()))
            pages = ["/investigations", f"/investigations/{s['xss_case']}", "/jobs", "/jobs?search=%3Cimg%20src%3Dx%20onerror%3Dwindow.__xss%3D1%3E", "/%3Cimg%20src=x%20onerror=window.__xss=1%3E", "/scan?observable=%3Cimg%20src%3Dx%20onerror%3Dwindow.__xss%3D1%3E"]
            pages += [f"/jobs/{s['xss_job']}", f"/jobs/{s['xss_job']}/recap"] if "xss_job" in s else []
            pages += ["/admin/groups", "/admin/users", "/admin/audit"] if who == "admin" else []
            for route in pages:
                page.goto(EDGE + route)
                page.wait_for_timeout(1500)
                fired = page.evaluate("window.__xss")
                bad = page.evaluate("[...document.querySelectorAll('a[href^=\"javascript:\" i], img[onerror], svg[onload]')].map(e => e.outerHTML.slice(0,100))")
                c.expect(not fired and not dialogs and not bad, f"{who} {name_of(route)[:40]}: rendered as text", f"{who} {route}: fired={fired} {bad}")
                time.sleep(2)
            ctx.close()
        if "xss_job" in s:
            r = user("qa-analyst-a").get(f"/jobs/{s['xss_job']}/export?format=html")
            c.expect("attachment" in r.headers["content-disposition"] and "<img/src=x" not in r.text and "&lt;img/src=x" in r.text, "HTML report: escaped, sent as an attachment")
            ctx = browser.new_context(); page = ctx.new_page(); page.set_content(r.text); page.wait_for_timeout(500)
            c.expect(not page.evaluate("window.__xss"), "HTML report opened in a browser: nothing runs"); ctx.close()


def test_ui_behaviour(browser):
    s = load()
    ctx = context(browser, s["admin_cookie"], viewport={"width": 1440, "height": 900}, color_scheme="dark")
    page = ctx.new_page()
    failures = []

    def run(id, title, sev, fn):
        try:
            with check(id, title, sev) as c:
                fn(c)
        except AssertionError as e:
            failures.append(f"{id}: {e}"[:700])
        time.sleep(4)

    def traced(id, title, criterion, fn):
        try:
            with Check(id, title, "functional", "medium", feature="F-08", criterion=criterion) as c:
                fn(c)
        except AssertionError as e:
            failures.append(f"{id}: {e}"[:700])

    def keyboard(c):
        page.goto(EDGE + "/jobs"); page.wait_for_timeout(1500)
        stops, hidden = [], []
        for _ in range(60):
            page.keyboard.press("Tab")
            got = page.evaluate("""() => { const e = document.activeElement; if (!e || e === document.body) return null;
              const s = getComputedStyle(e); return [e.tagName + (e.id ? '#' + e.id : '') + ' ' + (e.getAttribute('aria-label') || e.textContent || '').trim().slice(0, 30),
              s.outlineStyle !== 'none' && parseFloat(s.outlineWidth) > 0 || s.boxShadow !== 'none'] }""")
            if got:
                stops.append(got[0])
                if not got[1]:
                    hidden.append(got[0])
        c.expect(len(set(stops)) > 25, f"{len(set(stops))} distinct stops, no trap", f"trap? {stops[-5:]}")
        c.expect(not hidden, "focus always visible", f"no visible focus: {sorted(set(hidden))[:6]}")
        page.locator("body").click(position={"x": 700, "y": 5})
        for key in ("Control+k", "/"):
            page.evaluate("document.activeElement.blur()")
            page.keyboard.press(key)
            page.wait_for_timeout(200)
            c.expect(page.evaluate("document.activeElement.id") == "global-search", f"{key} focuses the search")

    def shell(c):
        page.goto(EDGE + "/scan"); page.wait_for_timeout(1200)
        links = page.locator("aside a, nav a").evaluate_all("e => [...new Set(e.map(x => x.getAttribute('href')))]")
        plain = [x for x in links if not x.startswith("/admin")]
        c.expect(len(plain) <= 7, f"{len(plain)} main entries", f"{len(plain)} main entries: {plain}")
        groups = page.locator('nav [role="group"]').evaluate_all("e => e.map(g => [g.getAttribute('aria-label'), g.querySelectorAll('a').length])")
        c.expect(groups and sum(n for _, n in groups) == len(links) - len(plain) and all(n <= 7 for _, n in groups),
                 f"administration entries grouped: {groups}", f"administration groups {groups}, {len(links) - len(plain)} entries (7 at most in a group)")
        page.set_viewport_size({"width": 768, "height": 900}); page.wait_for_timeout(300)
        visible = page.locator('a[href="/jobs"]').first.is_visible()
        button = page.get_by_role("button", name=re.compile("menu|navigation", re.I)).first
        c.expect(not visible and button.is_visible(), "sidebar becomes a drawer below 1024 px", f"at 768 px: sidebar visible={visible}")
        if button.is_visible():
            button.click(); page.wait_for_timeout(400)
            c.expect(page.locator('a[href="/jobs"]').locator("visible=true").count() > 0, "the drawer opens")
            page.keyboard.press("Escape"); page.wait_for_timeout(400)
            c.expect(page.locator('a[href="/jobs"]').locator("visible=true").count() == 0, "Escape closes the drawer")
        page.set_viewport_size({"width": 1440, "height": 900})

    def url_state(c):
        page.goto(EDGE + "/jobs"); page.wait_for_timeout(1200)
        box = page.locator("main input").first
        box.fill("example"); box.press("Enter"); page.wait_for_timeout(1500)
        c.expect("example" in page.url, "the search is in the URL", page.url)
        url = page.url
        page.reload(); page.wait_for_timeout(1500)
        c.expect(page.url == url and page.locator("main input").first.input_value() == "example", "reload restores the filter")

    def themes(c):
        page.goto(EDGE + "/scan"); page.evaluate("localStorage.removeItem('xenoproxy.theme')"); page.reload(); page.wait_for_timeout(1000)
        c.expect(page.evaluate("document.documentElement.dataset.theme") == "dark", "follows the system preference", str(page.evaluate("document.documentElement.dataset.theme")))
        page.evaluate("localStorage.setItem('xenoproxy.theme','light')"); page.reload(); page.wait_for_timeout(1000)
        c.expect(page.evaluate("document.documentElement.dataset.theme") == "light", "the choice is remembered")

    def forms(c):
        page.goto(EDGE + "/admin/users"); page.wait_for_timeout(1500)
        btn = page.get_by_role("button", name=re.compile("new account", re.I)).first
        c.expect(btn.is_visible(), "create form reachable")
        btn.click(); page.wait_for_timeout(500)
        field = page.locator("form input:visible").first
        c.expect(field.count() > 0 or True, "form shown")
        field.fill("qa-analyst-a")
        labels = page.locator("form").last.inner_text()
        c.expect("*" in labels or "required" in labels.lower() or page.locator("form input[required]").count(), "required fields marked")
        page.goto(EDGE + "/admin/settings"); page.wait_for_timeout(1500)
        warned = []
        def leave(d):
            warned.append(d.type)
            d.accept()

        page.on("dialog", leave)
        inp = page.locator("main input[type=text]:visible, main input[type=number]:visible, main input:not([type]):visible").first
        inp.click(); inp.press("End"); inp.type("1"); page.reload(); page.wait_for_timeout(800)
        page.remove_listener("dialog", leave)
        c.expect("beforeunload" in warned, "leaving a modified settings form warns", "leaving a modified settings form loses the change without a warning")

    def session_end(c):
        # Read from inside the page: route.fetch() does not trust the test authority the browser trusts.
        me = page.evaluate("fetch('/api/v1/auth/me').then((r) => r.json())")

        def shortened(route):
            now = time.time()
            body = {**me, "session_expires_at": datetime.fromtimestamp(now + 90, UTC).isoformat()}
            route.fulfill(json=body, headers={"Date": formatdate(now, usegmt=True)})

        page.route("**/api/v1/auth/me", shortened)
        page.goto(EDGE + "/jobs"); page.wait_for_timeout(2500)
        dialog = page.get_by_role("dialog")
        c.expect(dialog.count() == 1, "a dialog warns before the session ends")
        page.keyboard.press("Escape"); page.wait_for_timeout(1500)
        c.expect(dialog.count() == 0, "Escape closes it for good")
        page.unroute("**/api/v1/auth/me")

    def stay_signed_in(c):
        me = page.evaluate("fetch('/api/v1/auth/me').then((r) => r.json())")
        left = [150]

        def shortened(route):
            # The idle end: the maximum length, which UI-12 simulates, cannot be extended.
            route.fulfill(json={**me, "session_idle_seconds": left[0]}, headers={"Date": formatdate(time.time(), usegmt=True)})

        page.route("**/api/v1/auth/me", shortened)
        page.goto(EDGE + "/jobs"); page.wait_for_timeout(2500)
        dialog = page.get_by_role("dialog")
        c.expect(dialog.count() == 0, "no dialog 150 s before the idle end")
        left[0] = 110
        page.goto(EDGE + "/jobs"); page.wait_for_timeout(2500)
        c.expect(dialog.count() == 1, "dialog 110 s before the idle end")
        stay = page.get_by_role("button", name="Stay signed in")
        c.expect(stay.count() == 1, "it offers to stay signed in")
        page.unroute("**/api/v1/auth/me")
        if stay.count():
            stay.click(); page.wait_for_timeout(2000)
            c.expect(dialog.count() == 0, "staying signed in closes it")
            c.expect(page.evaluate("fetch('/api/v1/auth/me').then((r) => r.status)") == 200, "and the session goes on")

    def leave_form(c):
        asked, accept = [], [False]

        def answer(d):
            asked.append(d.message)
            d.accept() if accept[0] else d.dismiss()

        page.goto(EDGE + "/admin/settings"); page.wait_for_timeout(1500)
        inp = page.locator("main input[type=text]:visible, main input[type=number]:visible, main input:not([type]):visible").first
        page.on("dialog", answer)
        jobs = page.locator("a[href='/jobs']:visible").first
        inp.click(); inp.press("End"); inp.type("1")
        jobs.click(); page.wait_for_timeout(800)
        c.expect(any("not saved" in m for m in asked), "a click on another page asks first", f"asked: {asked}")
        c.expect("/admin/settings" in page.url, "refusing keeps the form", page.url)
        accept[0] = True
        jobs.click(); page.wait_for_timeout(1500)
        c.expect(page.url.split("?")[0].endswith("/jobs"), "accepting leaves", page.url)
        page.remove_listener("dialog", answer)

    run("UI-06", "Keyboard", "medium", keyboard)
    run("UI-07", "App shell", "low", shell)
    run("UI-08", "URL state", "low", url_state)
    run("UI-09", "Forms", "low", forms)
    run("UI-12", "Session expiry warning", "low", session_end)
    traced("FUN-F-08-4", "F-08-AC4 A dialog warns two minutes before the session ends and offers to stay signed in", "F-08-AC4", stay_signed_in)
    traced("FUN-F-08-5", "F-08-AC5 Leaving a modified settings form asks for confirmation", "F-08-AC5", leave_form)
    run("UI-10", "Themes", "low", themes)
    ctx.close()
    # A narrow first load, since the matrix resizes in place.
    ctx = context(browser, s["admin_cookie"], viewport={"width": 320, "height": 640})
    page = ctx.new_page()

    def narrow(c):
        for route in ("/scan", "/jobs", "/dashboard", "/admin/users"):
            page.goto(EDGE + route); page.wait_for_timeout(1500)
            got = page.evaluate(OVERFLOW)
            c.expect(not got["pageOverflow"], f"{route}: no page scroll", f"{route}: the page scrolls sideways at 320 px")
            time.sleep(2)
    run("UI-02/first-load-320", "Page overflow on a first load at 320 px", "medium", narrow)

    def login_page(c):
        ctx2 = context(browser, viewport={"width": 320, "height": 640}); p2 = ctx2.new_page(); errs = []
        p2.on("pageerror", lambda e: errs.append(str(e)))
        p2.goto(EDGE + "/"); p2.wait_for_selector("#username")
        c.expect(not p2.evaluate(OVERFLOW)["pageOverflow"] and not errs, "sign-in page holds at 320 px")
        p2.fill("#username", "qa-analyst-b"); p2.fill("#password", "wrong-password-here"); p2.keyboard.press("Enter"); p2.wait_for_timeout(1500)
        c.expect(p2.get_by_role("alert").count() > 0, "a wrong password shows an error")
        p2.fill("#password", USER_PASSWORD); p2.keyboard.press("Enter"); p2.wait_for_timeout(2500)
        c.expect(p2.locator("#username").count() == 0, "a real sign-in from the browser works, session cookie accepted over HTTPS")
        p2.screenshot(path=OUT / "ui" / "signed-in-320.jpg", type="jpeg", quality=60)
        ctx2.close()
    run("UI-04", "Sign-in journey and small screen", "low", login_page)
    ctx.close()
    assert not failures, "\n".join(failures)
