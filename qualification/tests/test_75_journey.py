"""User journeys of the interface: new scan, job list state (F-08)."""

import re

from playwright.sync_api import sync_playwright

from qa import CA, EDGE, OUT, Check, user
from test_70_ui import browser, context  # noqa: F401 - pytest fixture


def test_f08(browser):  # noqa: F811
    api = user("qa-analyst-a")
    ctx = context(browser, api.cookie, viewport={"width": 1440, "height": 900})
    page = ctx.new_page()
    kw = dict(category="functional", severity="high", feature="F-08")
    try:
        with Check("FUN-F-08-1", "New scan: live type detection, submission, job page", criterion="F-08-AC1", expected="The type appears while typing; the job page opens; the job exists in the API", **kw) as c:
            page.goto(EDGE + "/scan"); page.wait_for_timeout(1500)
            box = page.locator("main input[type=text], main input:not([type]), main textarea").first
            box.fill("journey-ui[.]example[.]com"); page.wait_for_timeout(1500)
            text = page.locator("main").inner_text()
            c.expect(re.search(r"\bdomain\b", text, re.I), "type detected live: domain", f"no type shown: {text[:300]!r}")
            page.locator("main button[type=submit], main button:has-text('Scan'), main button:has-text('Analyse'), main button:has-text('Analyze')").last.click()
            page.wait_for_url(re.compile(r"/jobs/[0-9a-f-]{36}"), timeout=15000)
            job = re.search(r"[0-9a-f-]{36}", page.url)[0]
            r = api.get(f"/jobs/{job}")
            c.expect(r.status_code == 200 and r.json()["observable_value"] == "journey-ui.example.com", "job page opened, job stored and refanged", f"{r.status_code} {r.text[:200]}")
            page.wait_for_timeout(1500)
            c.expect("journey-ui" in page.locator("main").inner_text(), "the page shows the observable")
            page.screenshot(path=str(OUT / "ui/journey-job.jpg"), type="jpeg", quality=60)
            c.artifacts.append({"path": "artifacts/ui/journey-job.jpg", "label": "Job page after a scan started in the browser"})
    except AssertionError:
        page.screenshot(path="/tmp/j.png")
        raise
    with Check("FUN-F-08-2", "Job list: filters and pages held in the URL", criterion="F-08-AC2", expected="A shared or reloaded address shows the same list", **kw) as c:
        page.goto(EDGE + "/jobs"); page.wait_for_timeout(1500)
        find = page.locator("main input[type=search], main input[placeholder*='earch'], main input[type=text]").first
        find.fill("journey-ui"); find.press("Enter"); page.wait_for_timeout(1500)
        c.expect("journey-ui" in page.url, f"search in the address: {page.url.split('/', 3)[3]}", f"address unchanged: {page.url}")
        first = page.locator("main").inner_text()
        page.reload(); page.wait_for_timeout(1500)
        c.expect("journey-ui.example.com" in first and "journey-ui.example.com" in page.locator("main").inner_text(), "same result after a reload")
        page.goto(EDGE + "/jobs?page=2"); page.wait_for_timeout(1500)
        two = page.locator("main tbody").first.inner_text()
        page.goto(EDGE + "/jobs"); page.wait_for_timeout(1500)
        c.expect(two and two != page.locator("main tbody").first.inner_text(), "page 2 opens from its address")
    ctx.close()
