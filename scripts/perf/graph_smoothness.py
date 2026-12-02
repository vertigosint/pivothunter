"""Graph smoothness check (T1.25): zoom/pan frame rate on a large case, headless.

Usage (from backend/, stack running):
    uv run --with playwright python ../scripts/perf/graph_smoothness.py <token> <case_id>

Uses the locally installed Chrome (`channel="chrome"`), so no browser download. A visible desktop
window is not reliable for this: Chrome throttles occluded windows to ~1 fps.

Reference, 2026-10-30, 1,000 nodes / 1,245 edges: zoom 59 fps (1 frame > 50 ms), pan 60 fps.
"""

# ruff: noqa: E501  (embedded browser-side JavaScript)
import json
import sys

from playwright.sync_api import sync_playwright

TOKEN, CASE = sys.argv[1], sys.argv[2]
MEASURE = """async () => {
  const host = document.querySelector('[role="application"]');
  const canvas = host.querySelector('canvas:last-of-type');
  const r = canvas.getBoundingClientRect();
  const fire = (type, init) => canvas.dispatchEvent(new (type === 'wheel' ? WheelEvent : MouseEvent)(type, { bubbles: true, cancelable: true, clientX: r.left + r.width / 2, clientY: r.top + r.height / 2, ...init }));
  const run = async (label, step) => {
    let frames = 0, worst = 0, slow = 0, last = performance.now(), on = true;
    const tick = (t) => { const d = t - last; frames++; worst = Math.max(worst, d); if (d > 50) slow++; last = t; if (on) requestAnimationFrame(tick); };
    requestAnimationFrame(tick);
    const start = performance.now(); let i = 0;
    await new Promise(res => { const id = setInterval(() => { step(i++); if (performance.now() - start > 3000) { clearInterval(id); res(); } }, 16); });
    on = false;
    return { label, fps: Math.round(frames / ((performance.now() - start) / 1000)), worstMs: Math.round(worst), framesOver50ms: slow };
  };
  const zoom = await run('zoom', (i) => fire('wheel', { deltaY: Math.floor(i / 30) % 2 ? 60 : -60 }));
  fire('mousedown', { button: 0 });
  const pan = await run('pan', (i) => fire('mousemove', { buttons: 1, clientX: r.left + r.width / 2 + Math.sin(i / 10) * 200, clientY: r.top + r.height / 2 }));
  fire('mouseup', { button: 0 });
  return [zoom, pan];
}"""

with sync_playwright() as p:
    browser = p.chromium.launch(channel="chrome", headless=True)
    page = browser.new_page(viewport={"width": 1600, "height": 950})
    page.goto("http://localhost:8080/")
    page.fill("#token", TOKEN)
    page.keyboard.press("Enter")
    page.wait_for_selector("text=Cases")
    page.goto(f"http://localhost:8080/#/cases/{CASE}")
    page.wait_for_selector('[role="application"] canvas', timeout=30000)
    page.wait_for_timeout(9000)  # fcose layout of 1,000 nodes
    shown = page.inner_text("aside h3")
    results = page.evaluate(MEASURE)
    print(json.dumps({"entities": shown, "results": results}))
    browser.close()
