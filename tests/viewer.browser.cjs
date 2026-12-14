// Run only against previously recorded, synthetic HTML. The reader ships without scripts.
const assert = require("node:assert/strict");
const { resolve } = require("node:path");
const { mkdirSync } = require("node:fs");
const { pathToFileURL } = require("node:url");
const { chromium } = require("playwright-core");
const axe = require("axe-core");

async function check(browser, width) {
  const page = await browser.newPage({ offline: true, viewport: { width, height: 900 },
                                       reducedMotion: "reduce" });
  const errors = [];
  page.on("pageerror", err => errors.push(err.message));
  page.on("request", r => { if (!r.url().startsWith("file:")) errors.push(r.url()); });
  const visit = link => page.getByRole("link", { name: link, exact: true }).press("Enter");
  const target = id => page.waitForFunction(id => location.hash === "#" + id &&
                                           document.activeElement.id === id, id);
  const row = page.locator("tbody tr");
  const layout = async (state) => {
    const result = await page.evaluate(() => {
      const bounds = n => n.getBoundingClientRect();
      const rows = [...document.querySelectorAll("tbody tr")];
      return {
        excess: document.documentElement.scrollWidth - innerWidth,
        first: Math.round(bounds(rows[0]).top),
        pairs: rows.filter(tr => {
          const [before, after] = [...tr.cells].slice(1, 3).map(bounds);
          return before.left >= 0 && before.right <= after.left + 1 &&
                 after.right <= innerWidth && Math.abs(before.top - after.top) < 1;
        }).length
      };
    });
    assert.equal(result.excess, 0);
    assert.equal(result.pairs, 11);
    if (width === 390 && state === 'original') assert.ok(result.first <= 540, JSON.stringify(result));
    console.log(width, state, result);
    await page.screenshot({ path: resolve("views", width + "-" + state + ".png"), fullPage: true });
    await page.evaluate(axe.source);
    const failures = await page.evaluate(async () => (await window.axe.run(document, {
      runOnly: { type: "tag", values: ["wcag2a","wcag2aa","wcag21a","wcag21aa","wcag22aa"] }
    })).violations.map(v => [v.id, v.nodes.slice(0, 3).map(n => [n.target, n.failureSummary])]));
    assert.deepEqual(failures, []);
  };
  await page.goto(pathToFileURL(resolve(process.argv[2], "review/expansion/index.html")).href);
  await layout("original");
  assert.equal(await page.getByRole("rowheader").count(), 11);
  assert.equal(await page.getByRole("columnheader").count(), 4);
  await visit("Review first case");
  await target("case-3");
  for (const n of [3, 4, 8, 9]) {
    const current = row.nth(n - 1);
    assert.match(await current.innerText(), /unapproved expansion/i);
    await current.getByRole("link", { name: n === 9 ? "Back to summary" :
                                       "Next case to review" }).press("Enter");
    await target(n === 9 ? "report" : "case-" + ({ 3:4, 4:8, 8:9 })[n]);
  }
  async function checkReturn() {
    await target("report");
    const cue = await page.locator("#report").evaluate(el => {
      const style = getComputedStyle(el);
      const box = el.getBoundingClientRect();
      return style.outlineStyle === "solid" && parseFloat(style.outlineWidth) >= 3 &&
             box.top >= 6 && box.bottom <= innerHeight - 6;
    });
    assert.ok(cue, "The summary heading needs a visible focus outline");
    await page.keyboard.press("Tab");
    assert.equal(await page.locator(".action:focus").count(), 1);
  }
  await checkReturn();
  await page.locator("footer a").press("Enter");
  await checkReturn();
  await visit("Expected");
  await page.getByRole("heading", {name:/Matching expectations/}).waitFor();
  await layout("expected");
  assert.match(await page.locator("main").innerText(), /4 cases to review/);
  await visit("Approved");
  await page.getByRole("heading", {name:/Explicitly approved/}).waitFor();
  await layout("approved");
  assert.match(await page.locator("main").innerText(), /0 cases to review/);
  await visit("See first change");
  await target("case-3");
  await page.emulateMedia({ media:"print" });
  assert.equal(await row.count(), 11);
  assert.ok((await page.pdf({format:"A4"})).length > 10000);
  assert.deepEqual(errors, []);
  await page.close();
}

(async () => {
  mkdirSync("views", { recursive: true });
  const browser = await chromium.launch({channel:"chrome"});
  try {
    for (const width of [320, 390, 768, 1440]) await check(browser, width);
  } finally { await browser.close(); }
})().catch(err => { console.error(err); process.exitCode = 1; });
