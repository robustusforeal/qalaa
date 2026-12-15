// Full-page 1440x900 screenshots of the demo panel, English and Arabic.
// PANEL_URL (default http://127.0.0.1:3000) and OUT_DIR (default ./out) come from the env.
import { chromium } from "playwright";
import { mkdirSync } from "node:fs";

const base = process.env.PANEL_URL ?? "http://127.0.0.1:3000";
const out = process.env.OUT_DIR ?? "out";
const settle = 5000; // let the metric charts draw

mkdirSync(out, { recursive: true });

// The panel reads the language from the qalaa_lang cookie; no cookie means Arabic.
async function signedIn(browser, lang) {
  const ctx = await browser.newContext({ viewport: { width: 1440, height: 900 } });
  await ctx.addCookies([{ name: "qalaa_lang", value: lang, url: base }]);
  const page = await ctx.newPage();
  await page.goto(`${base}/login`);
  await Promise.all([
    page.waitForURL((u) => !u.pathname.startsWith("/login")),
    page.click('form[action="/demo/enter"] button'),
  ]);
  return { ctx, page };
}

async function shot(page, name, lang) {
  await page.waitForTimeout(settle);
  await page.screenshot({ path: `${out}/${name}.${lang}.png`, fullPage: true });
  console.log(`${name}.${lang}.png`);
}

const browser = await chromium.launch();
try {
  for (const lang of ["en", "ar"]) {
    const { ctx, page } = await signedIn(browser, lang);
    const go = (path) => page.goto(base + path, { waitUntil: "load" });

    // The first app in the list gives the app page and its log page.
    await go("/apps");
    const appHref = await page.locator('a[href^="/apps/"]').evaluateAll(
      (as) => as.map((a) => a.getAttribute("href")).find((h) => /^\/apps\/[^/]+$/.test(h) && !/\/(new|import|templates)$/.test(h)),
    );
    if (!appHref) throw new Error("no app link found on /apps");

    const pages = [
      ["01-home", "/home"],
      ["02-servers", "/"],
      ["03-app", appHref],
      ["04-logs", `${appHref}/logs`],
      ["05-backups", "/backups"],
      ["06-monitoring", "/monitoring"],
      ["07-activity", "/activity"],
      ["08-sessions", "/settings/sessions"],
    ];
    for (const [name, path] of pages) {
      await go(path);
      await shot(page, name, lang);
    }

    // Quick search: Ctrl+K focuses the box, then type to open the result list.
    await go("/home");
    await page.keyboard.press("Control+k");
    await page.keyboard.type("fra");
    await page.waitForSelector("#q-list:not([hidden]) a", { timeout: 10000 });
    await shot(page, "09-search", lang);

    await ctx.close();
  }
} finally {
  await browser.close();
}
