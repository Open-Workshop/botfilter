import { browserSignals } from './browser-signals.js';

const script = document.currentScript;
const endpoint = new URL('.', script.src);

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

async function check() {
  const attempt = 'botfilter:browser-check:' + location.pathname + location.search;
  try {
    const previous = Number(sessionStorage.getItem(attempt));
    if (previous && Date.now() - previous < 15000) {
      sessionStorage.removeItem(attempt);
      throw new Error('Проверка не сохранилась. Проверьте, разрешены ли cookie, и обновите страницу.');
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
    document.title = 'Доступ ограничен';
    const status = document.querySelector('[role=status]');
    status.textContent = 'Доступ ограничен.';
    document.querySelector('main').replaceChildren(status);
    return;
  }
  if (!response.ok) throw new Error('Проверка временно недоступна. Обновите страницу.');
  try { sessionStorage.setItem(attempt, String(Date.now())); } catch {}
  window.location.reload();
}

if (script.dataset.background) {
  backgroundCheck(script.dataset.background).catch(() => {
    // The server retains the original deadline. A later navigation can retry.
  });
} else check().catch(error => {
  document.querySelector('progress').hidden = true;
  document.querySelector('[role=status]').textContent = error.message || 'Не удалось проверить браузер.';
});
