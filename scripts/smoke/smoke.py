"""Smoke suite (T1.29): the analyst's main path through the real UI, headless.

Usage (from backend/, stack running at http://localhost:8080):
    TIA_SMOKE_USER=<user> TIA_SMOKE_PASSWORD=<password> \
        uv run --with playwright python ../scripts/smoke/smoke.py [base_url]

Credentials come from the environment only, never from this file. Uses the locally installed
Chrome (`channel="chrome"`), so no browser download.

Free by construction: nothing here starts a run, spends a credit or calls an LLM. The rule the
Rules tab checks is malformed, so it never reaches a count, and no Shodan count is triggered.
Everything the suite creates lives in one throw-away case, deleted at the end even when a check
fails.

Checks:
 1. sign in with a local account;
 2. create a case whose title is an XSS string, and check it renders as text;
 3. paste seeds (refanged), see the parser's preview, import them;
 4. the graph renders; full-window mode opens, the inspector edge reveals, Esc leaves;
 5. the executive summary opens in a plain-text preview and downloads, TLP-marked, invents
    nothing;
 6. the Agent and Playbook panels open with an estimate; budgets can be typed (no run started);
 7. the Rules tab shows its empty state, and a malformed Athar rule is refused by the check;
 8. Settings lists the sources and never shows a key; with an admin account, the API keys form
    (T1.36) refuses a wrong password, then sets a fake `validin` key (only when none is set; the
    stack has no Validin client, so nothing is called), never shows it back, and removes it;
 9. the case is deleted (typed confirmation);
10. a framework case (T1.37) opens on the Frameworks tab (T1.32), has no Indicators tab, shows its
    empty state and refuses a non-GitHub URL before anything is queued (no GitHub call, no LLM
    call); it is deleted; sign out.
"""

from __future__ import annotations

import os
import re
import sys
import time

from playwright.sync_api import Page, expect, sync_playwright

BASE = sys.argv[1] if len(sys.argv) > 1 else "http://localhost:8080"
USER = os.environ.get("TIA_SMOKE_USER", "")
PASSWORD = os.environ.get("TIA_SMOKE_PASSWORD", "")
XSS = "<img src=x onerror=window.__pwned=1>"
TITLE = f"Smoke {int(time.time())} {XSS}"
FRAMEWORK_TITLE = f"Smoke framework {int(time.time())}"
SEEDS = "hxxp://example[.]com/login\n93.184.215[.]14"
TIMEOUT_MS = 15_000
# Obviously fake (gitleaks); set on `validin` only when no key is there, removed at once.
FAKE_KEY = f"smoke-fake-validin-key-{int(time.time())}"


def step(name: str) -> None:
    print(f"- {name}", flush=True)


def sign_in(page: Page) -> None:
    step("sign in")
    page.goto(BASE)
    page.locator("#username").fill(USER)
    page.locator("#password").fill(PASSWORD)
    page.get_by_role("button", name="Sign in").click()
    expect(page.get_by_role("button", name="Sign out")).to_be_visible()


def create_case(page: Page, title: str = TITLE, kind: str = "Pivot / hunting") -> None:
    step(f"create a {kind} case" + (" titled with an XSS string" if title == TITLE else ""))
    page.get_by_role("button", name="New case", exact=True).click()  # a dialog since T2.30
    page.get_by_role("textbox", name="Title", exact=True).fill(title)
    create = page.get_by_role("button", name="Create case")
    expect(create).to_be_disabled()  # T1.37: no kind is preselected
    page.get_by_text(kind, exact=True).click()  # the kind card (its radio is visually hidden)
    expect(page.get_by_role("radio", name=kind)).to_be_checked()
    create.click()
    expect(page.get_by_role("heading", name=title)).to_be_visible()
    assert page.evaluate("window.__pwned") is None, "the case title was rendered as HTML"
    assert page.locator("img[src='x']").count() == 0


def import_seeds(page: Page) -> None:
    step("paste seeds, preview, import")
    # An empty pivot case opens on Indicators by itself once it has loaded (text typed before that
    # is lost when the intake remounts), and moves to the graph after its first import unless the
    # analyst chose the tab: wait for the switch, then choose Indicators, as an analyst would.
    indicators = page.get_by_role("tab", name="Indicators")
    expect(indicators).to_have_attribute("aria-selected", "true")
    indicators.click()
    expect(page.locator("#seed-text")).to_be_visible()
    page.locator("#seed-text").fill(SEEDS)
    button = page.get_by_role("button", name=re.compile(r"^Import \d+ seeds?$"))
    expect(button).to_be_enabled()
    button.click()
    expect(page.get_by_text(re.compile(r"^Imported \d+ seeds?"))).to_be_visible()
    expect(page.get_by_text("http://example.com/login", exact=True).first).to_be_visible()


def graph_and_full_window(page: Page) -> None:
    step("graph renders; full window, edge reveal, Esc")
    page.get_by_role("tab", name="Graph").click()
    expect(page.locator("canvas").first).to_be_visible()
    page.get_by_role("button", name="Full window").click()
    workspace = page.get_by_label("Graph, full window")
    expect(workspace).to_be_visible()
    inspector = page.get_by_role("complementary", name="Inspector")
    size = page.viewport_size or {"width": 1440, "height": 900}
    page.mouse.move(size["width"] - 2, size["height"] // 2)
    expect(inspector).to_have_class(re.compile(r"(^|\s)translate-x-0(\s|$)"))
    page.mouse.move(size["width"] // 2, size["height"] // 2)
    page.keyboard.press("Escape")
    expect(workspace).to_have_count(0)


def executive_summary(page: Page) -> None:
    step("executive summary report: previewed as text, downloaded, TLP-marked, nothing invented")
    page.get_by_label("Report template").select_option("infra_executive_summary")
    page.get_by_role("button", name="Report", exact=True).click()
    preview = page.get_by_role("dialog")
    # No run: the key judgment is the code-computed hunt outcome (T2.27), never invented.
    expect(preview).to_contain_text("Key judgment (computed signals, indicative): Not hunted yet.")
    assert preview.locator("img").count() == 0, "the report preview rendered HTML"
    with page.expect_download() as info:
        preview.get_by_role("button", name="Download").click()
    page.keyboard.press("Escape")
    expect(preview).to_have_count(0)
    path = info.value.path()
    with open(path, encoding="utf-8") as report:  # noqa: PTH123 - Playwright's temp file
        text = report.read()
    assert text.startswith("**TLP:"), "the report is not TLP-marked"
    assert "**Key judgment** (computed signals, indicative): Not hunted yet." in text
    # The `md` filter escapes the XSS title (`\<img ...`): no raw tag may survive.
    assert "<img" not in text.replace("\\<", ""), "the case title reached the report unescaped"


def run_panels(page: Page) -> None:
    step("agent and playbook panels show an estimate; nothing starts")
    page.get_by_role("button", name="Agent", exact=True).click()
    expect(page.get_by_text("Waves", exact=True).first).to_be_visible()
    # Budgets are typed, not only stepped: cleared and retyped, a comma as the decimal mark.
    waves = page.get_by_role("textbox", name="Waves", exact=True)
    waves.fill("")
    waves.press_sequentially("5")
    llm = page.get_by_role("textbox", name="LLM budget (USD)", exact=True)
    llm.fill("")
    llm.press_sequentially("0,5")
    llm.blur()
    expect(waves).to_have_value("5")
    expect(llm).to_have_value("0.5")
    expect(page.get_by_text(re.compile(r"^up to \d+ \(5 × \d+\)$"))).to_be_visible()
    page.get_by_role("button", name="Agent", exact=True).click()
    page.get_by_role("button", name="Playbook", exact=True).click()
    expect(page.get_by_role("textbox", name="Max API credits", exact=True)).to_be_visible()
    page.get_by_role("button", name="Playbook", exact=True).click()


def rules_tab(page: Page) -> None:
    step("Rules tab: empty state; a malformed rule is refused by the check (nothing counted)")
    page.get_by_role("tab", name="Rules").click()
    expect(page.get_by_text("No rule validated yet")).to_be_visible()
    page.get_by_role("button", name="Bring a rule").click()
    page.get_by_role("textbox", name="Athar rule (YAML)").fill("title: [not closed")
    page.get_by_role("button", name="Check", exact=True).click()
    expect(page.get_by_role("alert")).to_be_visible()
    page.get_by_role("tab", name="Graph").click()


def frameworks(page: Page) -> None:
    step("framework case: opens on Frameworks, no Indicators tab, a non-GitHub URL refused")
    expect(page.get_by_role("tab", name="Frameworks")).to_have_attribute("aria-selected", "true")
    expect(page.get_by_role("tab", name=re.compile("^Indicators"))).to_have_count(0)
    expect(page.get_by_text("No analysis yet in this case")).to_be_visible()
    page.locator("#ca-url").fill("https://gitlab.com/example/framework")
    page.get_by_role("button", name="Analyse the repository").click()
    expect(page.get_by_role("alert")).to_contain_text("only github.com repositories")
    expect(page.get_by_text("No analysis yet in this case")).to_be_visible()


def settings(page: Page) -> None:
    step("settings list sources and never a key")
    page.get_by_role("button", name="Settings").click()
    expect(page.get_by_role("heading", name="Settings")).to_be_visible()
    expect(page.get_by_text("Shodan").first).to_be_visible()
    body = page.content()
    for marker in ("Bearer ", "api_key", "x-apikey"):
        assert marker not in body, f"{marker!r} found in the settings page"
    keys_form(page)
    page.get_by_role("button", name="Settings").click()


def keys_form(page: Page) -> None:
    keys = page.get_by_role("region", name="API keys")
    if keys.get_by_text("Changing a key takes an admin account").count():
        step("api keys form: skipped (the smoke account is not an admin)")
        return
    row = keys.get_by_role("listitem").filter(has_text="validin")
    expect(row).to_be_visible()
    if row.get_by_role("button", name="Replace").count():
        step("api keys form: skipped (a validin key is already set; never replaced by the smoke)")
        return
    step("api keys form: wrong password refused, fake key set, never shown back, removed")
    row.get_by_role("button", name="Set").click()
    row.get_by_label("Key for validin").fill(FAKE_KEY)
    row.get_by_label("Your password").fill("not the password")
    row.get_by_role("button", name="Save key").click()
    expect(row.get_by_role("alert")).to_contain_text("Password or code incorrect")
    expect(row.get_by_label("Key for validin")).to_have_value("")  # cleared after submit
    row.get_by_label("Key for validin").fill(FAKE_KEY)
    row.get_by_label("Your password").fill(PASSWORD)
    row.get_by_role("button", name="Save key").click()
    expect(keys.get_by_role("status")).to_contain_text("Key validin saved")
    expect(row.get_by_role("button", name="Replace")).to_be_visible()
    assert FAKE_KEY not in page.content(), "the key shows up in the page"
    row.get_by_role("button", name="Remove").click()
    row.get_by_label("Your password").fill(PASSWORD)
    row.get_by_role("button", name="Remove key").click()
    expect(keys.get_by_role("status")).to_contain_text("Key validin removed")
    expect(row.get_by_role("button", name="Set")).to_be_visible()


def delete_case(page: Page, title: str = TITLE) -> None:
    step("delete the case")
    page.get_by_role("button", name="Delete case").first.click()
    page.get_by_label(f'Type "{title}" to confirm').fill(title)
    page.get_by_role("button", name="Delete case").last.click()
    expect(page.get_by_role("heading", name=title)).to_have_count(0)


def main() -> int:
    if not USER or not PASSWORD:
        print("Set TIA_SMOKE_USER and TIA_SMOKE_PASSWORD.", file=sys.stderr)
        return 2
    with sync_playwright() as p:
        browser = p.chromium.launch(channel="chrome", headless=True)
        page = browser.new_page(viewport={"width": 1440, "height": 900})
        page.set_default_timeout(TIMEOUT_MS)
        errors: list[str] = []
        page.on("pageerror", lambda exc: errors.append(str(exc)))
        created: str | None = None
        try:
            sign_in(page)
            create_case(page)
            created = TITLE
            expect(page.get_by_role("tab", name="Frameworks")).to_have_count(0)  # T1.37
            import_seeds(page)
            graph_and_full_window(page)
            executive_summary(page)
            run_panels(page)
            rules_tab(page)
            settings(page)
            delete_case(page)
            created = None
            create_case(page, FRAMEWORK_TITLE, "Framework analysis")
            created = FRAMEWORK_TITLE
            frameworks(page)
            delete_case(page, FRAMEWORK_TITLE)
            created = None
            step("sign out")
            page.get_by_role("button", name="Sign out").click()
            expect(page.locator("#username")).to_be_visible()
        finally:
            if created:  # leave nothing behind, even after a failed check
                try:
                    delete_case(page, created)
                except Exception as exc:  # noqa: BLE001 - report, the original error wins
                    print(f"cleanup failed: {exc}; delete the case {created!r} by hand")
            browser.close()
        if errors:
            print("page errors:", *errors, sep="\n  ", file=sys.stderr)
            return 1
    print("smoke: all checks passed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
