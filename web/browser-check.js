const script = document.currentScript;
const endpoint = new URL('.', script.src);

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
  const signals = {
    webdriver: navigator.webdriver === true,
    languages: navigator.languages?.length || 0,
    screen_width: screen.width || 0,
    screen_height: screen.height || 0,
  };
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

check().catch(error => {
  document.querySelector('progress').hidden = true;
  document.querySelector('[role=status]').textContent = error.message || 'Не удалось проверить браузер.';
});
