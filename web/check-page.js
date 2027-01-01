import { browserSignals } from './browser-signals.js';

const script = document.currentScript;
const endpoint = script.dataset.background ? new URL('.', script.src) : new URL(script.dataset.base, location.origin);

async function backgroundCheck(id) {
  const response = await fetch(new URL('background', endpoint), {
    method: 'POST', credentials: 'same-origin', cache: 'no-store', keepalive: true,
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ id, signals: browserSignals() }),
  });
  // Another tab may already have completed this flow. A missing cookie or
  // a network failure must not reload the site or touch the application's DOM.
  if (response.status === 403 || (response.ok && (await response.json()).challenge)) {
    window.location.reload();
  }
}

async function check(main) {
  const text = main.dataset;
  const attempt = 'botfilter:browser-check:' + location.pathname + location.search;
  try {
    const previous = Number(sessionStorage.getItem(attempt));
    if (previous && Date.now() - previous < 15000) {
      sessionStorage.removeItem(attempt);
      main.querySelector('i').remove();
      main.querySelector('p').textContent = text.cookies;
      return;
    }
  } catch (error) {
    if (!(error instanceof DOMException)) throw error;
  }
  const signals = browserSignals();
  const response = await fetch(new URL('browser-check', endpoint), {
    method: 'POST', credentials: 'same-origin', cache: 'no-store',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ ticket: script.dataset.ticket, signals }),
  });
  if (response.status === 403) {
    document.title = text.denied;
    main.textContent = text.denied;
    return;
  }
  if (!response.ok) throw new Error();
  try { sessionStorage.setItem(attempt, String(Date.now())); } catch {}
  window.location.reload();
}

if (script.dataset.background) {
  backgroundCheck(script.dataset.background).catch(() => {
    // The server retains the original deadline. A later navigation can retry.
  });
} else {
  const main = document.querySelector('main');
  document.title = main.querySelector('h1').textContent = main.dataset.check;
  check(main).catch(() => {
    main.querySelector('i').remove();
    main.querySelector('p').textContent = main.dataset.error;
  });
}
