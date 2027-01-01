// Optional browser regressions for the isolated loopback HTTPS servers in nginx_cross_server.py.
import assert from 'node:assert/strict';
import { chromium, firefox } from 'playwright-core';
import { existsSync, readdirSync } from 'node:fs';
import { join } from 'node:path';

const [issuer, storage] = process.argv.slice(2);
for (const origin of [issuer, storage]) assert.equal(new URL(origin).hostname, '127.0.0.1');
const home = join(process.env.LOCALAPPDATA, 'ms-playwright');
function executable(engine, path) {
  return readdirSync(home).filter(name => name.startsWith(engine + '-')).sort().reverse()
    .map(name => join(home, name, ...path)).find(existsSync);
}

async function check(engine, executablePath) {
  const browser = await engine.launch({ headless: true, executablePath });
  try {
    for (const [origin, path, endpoint] of [
      [issuer, '/mod/2', '/__botfilter/browser-check'],
      [issuer, '/captcha-test', '/__botfilter/challenge'],
      [storage, '/mod/2', null],
    ]) {
      if (engine === firefox && !endpoint) continue;
      const context = await browser.newContext({ ignoreHTTPSErrors: true, locale: 'ru-RU' });
      const page = await context.newPage();
      const requests = [];
      page.on('request', request => requests.push(new URL(request.url()).pathname));
      const refusal = engine === firefox && page.waitForResponse(
        response => response.url() === origin + endpoint, { timeout: 8000 });
      const response = await page.goto(origin + path);
      assert.equal(response.status(), 403);
      if (refusal) {
        const rejected = await refusal;
        assert.equal(rejected.status(), 403);
        const request = rejected.request();
        const signals = endpoint.endsWith('/browser-check')
          ? request.postDataJSON().signals
          : JSON.parse(request.headers()['x-botfilter-signals']);
        assert.deepEqual(signals, await page.evaluate(() => ({
          webdriver: navigator.webdriver === true,
          languages: navigator.languages?.length || 0,
          screen_width: screen.width,
          screen_height: screen.height,
        })));
        assert.equal((await rejected.json()).error, 'denied');
        await page.getByText('Доступ ограничен', { exact: true }).waitFor({ timeout: 3000 });
      } else {
        assert.equal(requests.filter(path => path.startsWith('/__botfilter/')).length, 0);
      }
      assert.equal(await page.locator('img, button').count(), 0);
      assert.equal(requests.some(path => path.endsWith('.js') || path.endsWith('/favicon.ico')), false);
      assert.ok((await response.body()).length <= 12 * 1024);
      assert.equal(requests.includes('/__botfilter/shown'), false);
      assert.equal(requests.includes('/__botfilter/verify'), false);
      assert.equal((await context.cookies()).length, 0);
      console.log(engine.name(), browser.version(), path, '403, no challenge or session');
      await context.close();
    }
  } finally { await browser.close(); }
}

await check(chromium, process.env.BOTFILTER_BROWSER_EXE || executable('chromium', ['chrome-win64', 'chrome.exe']));
await check(firefox, process.env.BOTFILTER_FIREFOX_EXE || executable('firefox', ['firefox', 'firefox.exe']));
