// Browser-only rendering and reporting tests. No network, real tickets or answers.
import assert from 'node:assert/strict';
import { readFileSync, readdirSync } from 'node:fs';
import { join } from 'node:path';
import { chromium, firefox } from 'playwright-core';

const html = readFileSync(new URL('../templates/challenge.html', import.meta.url), 'utf8')
  .replaceAll('{{BOTFILTER_PREFIX}}', '/__botfilter')
  .replace('{{BOTFILTER_BINDINGS}}', 'prompt frame image status submit reset marker')
  .replace('{{BOTFILTER_FLOW}}', 'page-token')
  .replace(/\{\{BOTFILTER_(\w+)\}\}/g, (_, key) => key === 'SCRIPT'
    ? readFileSync(new URL('../assets/challenge.js', import.meta.url), 'utf8') : key.toLowerCase());
const image = 'data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mNk+A8AAQUBAScY42YAAAAASUVORK5CYII=';
const cases = {
  ok: ['viewed'], hidden: ['hidden', 'viewed'], leave: ['pagehide'],
  decode: ['image_error'], malformed: ['load_error'], refused: ['viewed', 'report_denied'],
  network: ['viewed', 'report_error'], noResponse: ['load_error'],
};

function executable(engine) {
  const override = process.env['BOTFILTER_' + engine.name().toUpperCase() + '_EXE'];
  if (override || process.platform !== 'win32') return override;
  const home = join(process.env.LOCALAPPDATA, 'ms-playwright');
  const folder = readdirSync(home).filter(name => name.startsWith(engine.name() + '-')).sort().pop();
  return join(home, folder, ...(engine === chromium ? ['chrome-win64', 'chrome.exe'] : ['firefox', 'firefox.exe']));
}

for (const engine of [chromium, firefox]) {
  const browser = await engine.launch({ executablePath: executable(engine) });
  try {
    for (const width of [390, 1366]) {
      for (const [mode, expected] of Object.entries(cases)) {
        const page = await browser.newPage({ viewport: { width, height: 800 } });
        const errors = [], reports = [];
        page.on('pageerror', err => errors.push(err.message));
        if (mode === 'hidden') await page.addInitScript(() => {
          Object.defineProperty(document, 'visibilityState', { value: 'hidden', configurable: true });
        });
        await page.route('**/*', route => {
          const req = route.request(), path = new URL(req.url()).pathname;
          if (path === '/') return route.fulfill({ status: 403, contentType: 'text/html', body: html });
          if (path === '/__botfilter/challenge') {
            if (mode === 'leave') return route.fulfill({ status: 503, json: { retry_attempts: 1, retry_ms: 5000 } });
            if (mode === 'noResponse') return route.abort();
            if (mode === 'malformed') return route.fulfill({ body: 'invalid' });
            return route.fulfill({ json: { image_data_url: image, prompt_data_url: mode === 'decode' ? 'data:,' : image,
              click_count: 4, ticket: 'task-token' } });
          }
          if (path !== '/__botfilter/display') return route.abort();
          assert.equal(req.method(), 'POST');
          const body = req.postDataJSON();
          assert.equal(body.token, ['viewed', 'hidden', 'image_error'].includes(body.event) ? 'task-token' : 'page-token');
          reports.push(body.event);
          if (body.event === 'viewed' && mode === 'network') return route.abort();
          return route.fulfill({ status: body.event === 'viewed' && mode === 'refused' ? 403 : 204 });
        });
        await page.goto('https://ui.test/');
        if (mode === 'leave') await page.evaluate(() => dispatchEvent(new Event('pagehide')));
        if (mode === 'hidden') {
          await page.waitForSelector('main img:visible', { timeout: 3000 });
          await page.evaluate(() => {
            delete document.visibilityState;
            document.dispatchEvent(new Event('visibilitychange'));
          });
        }
        for (let i=0; i<80 && reports.length < expected.length; ++i) await page.waitForTimeout(25);
        await page.evaluate(() => {
          document.dispatchEvent(new Event('visibilitychange'));
          dispatchEvent(new Event('pagehide'));
        });
        await page.waitForTimeout(50);
        assert.deepEqual(reports, expected, mode + ' ' + JSON.stringify(reports));
        assert.deepEqual(errors, []);
        assert.equal(await page.locator('main img:visible').count(), expected.includes('viewed') ? 2 : 0);
        await page.close();
      }
      console.log(engine.name(), width, Object.keys(cases).length, 'display scenarios passed');
    }
  } finally { await browser.close(); }
}
