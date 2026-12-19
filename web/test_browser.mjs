// Optional Windows Chromium test against two local WSL NGINX instances.
import { chromium } from 'playwright-core';
import { spawnSync } from 'node:child_process';
import { existsSync, readdirSync } from 'node:fs';
import { join } from 'node:path';

const [issuer, storage, helper, secret, configuredBrowser, hostAddress] = process.argv.slice(2);
const browserHome = join(process.env.LOCALAPPDATA, 'ms-playwright');
const available = readdirSync(browserHome).filter(name => /^chromium-\d+$/.test(name)).sort().reverse();
const executablePath = configuredBrowser || available.map(name => join(browserHome, name, 'chrome-win64', 'chrome.exe')).find(existsSync);
if (!executablePath) throw new Error('No local Chromium executable found');
const browser = await chromium.launch({ executablePath, headless: true,
  args: [`--host-resolver-rules=MAP *.bf.test ${hostAddress}`, '--no-proxy-server', '--disable-blink-features=AutomationControlled'] });
try {
  const context = await browser.newContext({ ignoreHTTPSErrors: true,
    userAgent: 'Firefox/140.0', extraHTTPHeaders: { 'Sec-CH-UA': '"Chromium";v="140"' } });
  const page = await context.newPage();
  let challengeRequests = 0;
  await page.route('**/__botfilter/challenge?*', async route => {
    challengeRequests++;
    if (challengeRequests === 1) await route.fulfill({ status: 503, contentType: 'application/json', body: JSON.stringify({ retry_attempts: 2, retry_ms: 100 }) });
    else await route.continue();
  });
  const directPage = await context.newPage();
  const automatic = directPage.waitForResponse(response => response.url() === issuer + '/__botfilter/browser-check' && response.status() === 200);
  await directPage.goto(storage + '/mod/2?download=1', { waitUntil: 'domcontentloaded' });
  await automatic;
  await directPage.waitForURL(storage + '/mod/2?download=1');
  if ((await directPage.locator('body').innerText()).trim() !== 'ok') throw new Error('Automatic browser check did not continue to storage');
  await directPage.close();
  await context.clearCookies();
  // The explicit CAPTCHA path is also exercised by a test request with a body.
  const payload = page.waitForResponse(response => response.url().startsWith(issuer + '/__botfilter/challenge?') && response.status() === 200);
  payload.catch(() => {}); // Preserve the original navigation error if startup fails.
  await page.goto(storage + '/apis', { waitUntil: 'domcontentloaded' });
  const validation = await page.evaluate(async () => {
    const response = await fetch('/mod/1?download=1', { method: 'POST', body: 'test upload' });
    return { status: response.status, body: await response.json() };
  });
  if (validation.status !== 428) throw new Error('Expected validation URL for write request');
  await page.goto(validation.body.challenge_url, { waitUntil: 'domcontentloaded' });
  if (await page.evaluate(() => navigator.webdriver)) throw new Error('Expected normal-browser verification signals');
  const challenge = await (await payload).json();
  if (challengeRequests < 2) throw new Error('CAPTCHA pool retry was not exercised');
  if (challenge.return_to !== storage + '/mod/1?download=1') throw new Error('Unexpected return URL');
  const answer = spawnSync('wsl.exe', ['-d', 'Ubuntu', '--', helper, secret], { input: challenge.ticket, encoding: 'utf8' });
  if (answer.status !== 0) throw new Error('Test helper failed: ' + answer.stderr);
  const points = JSON.parse(answer.stdout);
  const image = page.getByRole('img', { name: 'Картинка с символами для выбора' });
  await image.waitFor({ state: 'visible' });
  await page.waitForFunction(node => node.naturalWidth > 0, await image.elementHandle());
  const box = await image.boundingBox();
  const size = await image.evaluate(el => ({ width: el.naturalWidth, height: el.naturalHeight }));
  await page.mouse.click(box.x + (points[0].x + 1) * box.width / size.width, box.y + (points[0].y + 1) * box.height / size.height);
  await page.getByRole('button', { name: 'Очистить выбор' }).click();
  if ((await page.getByRole('status').innerText()) !== 'Выбор очищен.') throw new Error('Reset did not clear the selection');
  if (await image.evaluate(node => node.parentElement.querySelectorAll('span').length)) throw new Error('Selection markers were not removed');
  for (const point of points) await page.mouse.click(box.x + (point.x + 1) * box.width / size.width, box.y + (point.y + 1) * box.height / size.height);
  const submit = page.getByRole('button', { name: 'Проверить' });
  await page.waitForFunction(node => !node.disabled, await submit.elementHandle(), { timeout: 30000 });
  await Promise.all([page.waitForURL(storage + '/mod/1?download=1'), submit.click()]);
  if ((await page.locator('body').innerText()).trim() !== 'ok') throw new Error('Storage content was not displayed');
  const cookies = await context.cookies();
  if (!cookies.some(cookie => cookie.name === 'botfilter' && cookie.secure && cookie.httpOnly)) throw new Error('Expected session cookie was not set');
  console.log('Chromium completed the cross-server validation and loaded the file');
  await context.close();
  const normal = await browser.newContext({ ignoreHTTPSErrors: true });
  const normalPage = await normal.newPage();
  await normalPage.goto(issuer + '/mod/1');
  if ((await normalPage.locator('body').innerText()).trim() !== 'ok') throw new Error('Normal browser was challenged');
  if (!(await normal.cookies()).some(cookie => cookie.name === 'botfilter' && cookie.domain.endsWith('bf.test'))) throw new Error('Shared cookie was not issued to a normal browser');
  await normalPage.goto(storage + '/mod/1?download=1');
  if ((await normalPage.locator('body').innerText()).trim() !== 'ok') throw new Error('Normal browser could not load storage content');
  console.log('A normal browser received a shared session without a challenge');
  await normal.close();
} finally { await browser.close(); }
