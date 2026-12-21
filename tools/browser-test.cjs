const assert = require("node:assert/strict");
const { chromium } = require("playwright");
const base = "https://tsrv.pw:" + process.env.TSRV_TEST_PORT;

(async () => {
  const browser = await chromium.launch({
    args: ["--no-proxy-server", "--host-resolver-rules=MAP tsrv.pw 127.0.0.1, MAP * ~NOTFOUND"],
  });
  try {
    for (const javaScriptEnabled of [true, false]) {
      const page = await browser.newPage({
        javaScriptEnabled,
        ignoreHTTPSErrors: true,
        viewport: { width: javaScriptEnabled ? 1280 : 375, height: 800 },
      });
      page.setDefaultTimeout(5000);
      const urls = [];
      page.on("request", r => urls.push(r.url()));
      const cookies = () => page.context().cookies(base);
      const go = async path => {
        const response = await page.goto(base + path);
        assert.equal(response.status(), 200);
        assert.equal(response.headers()["cache-control"], "private, no-store");
        assert.ok(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth), path);
      };
      const choose = async name => {
        const url = new URL(page.url());
        const button = page.getByRole("button", { name, exact: true });
        await Promise.all([page.waitForURL(base + url.pathname + "#statistics"), button.click()]);
      };
      await go("/");
      assert.deepEqual(await cookies(), []);
      await choose("Opt out of site statistics");
      const [cookie] = await cookies();
      assert.equal(cookie.name, "__Host-fjord1");
      assert.equal(cookie.value, "off");
      assert.ok(cookie.secure && cookie.httpOnly && cookie.sameSite === "Lax");
      assert.ok(Math.abs(cookie.expires - Date.now() / 1000 - 31536000) < 60);
      for (const path of ["/r/linkedin", "/blog/", "/compliance/", "/privacy/en"]) {
        await go(path);
        assert.equal(await page.locator("#statistics button").innerText(), "Turn on site statistics");
      }
      await go("/privacy/");
      await choose("Slå besøgsstatistik til");
      assert.equal(await page.locator("#statistics button").innerText(), "Fravælg besøgsstatistik");
      assert.deepEqual(await cookies(), []);
      await go("/blog/");
      assert.equal(await page.locator("#statistics button").innerText(), "Opt out of site statistics");
      assert.ok(urls.every(url => url.startsWith(base + "/") && !url.includes("/_fjord/")));
      await page.close();
    }
    console.log("Opt-out and reversal passed with JS enabled and disabled, on desktop and mobile.");
  } finally {
    await browser.close();
  }
})().catch(error => { console.error(error); process.exitCode = 1; });
