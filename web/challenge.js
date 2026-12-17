import { solve } from './altcha.js';

const script = document.currentScript;
const endpoint = new URL('.', script.src);
const flow = script.dataset.flow || '';
const [promptId, frameId, imageId, statusId, buttonId, resetId, markerClass] = (script.dataset.bindings || '').split(' ');
const status = document.getElementById(statusId);
const image = document.getElementById(imageId);
const frame = document.getElementById(frameId);
const prompt = document.getElementById(promptId);
const button = document.getElementById(buttonId);
const reset = document.getElementById(resetId);
const choices = [];
const markers = [];
let ticket;
let solution;
let returnTo;

function show(message) { status.textContent = message; }
function update() { button.disabled = !ticket || !solution || choices.length === 0; }

if (flow) {
  // This confirms that the page script ran; it cannot prove that a person saw it.
  fetch(new URL('shown', endpoint), { headers: { 'X-Botfilter-Flow': flow }, credentials: 'same-origin', cache: 'no-store', keepalive: true }).catch(() => {});
}

async function getChallenge(url) {
  let retries;
  for (;;) {
    const response = await fetch(url, { headers: flow ? { 'X-Botfilter-Flow': flow } : {}, credentials: 'same-origin', cache: 'no-store' });
    if (response.status !== 503) return response;
    const policy = await response.json();
    if (!Number.isInteger(policy.retry_attempts) || policy.retry_attempts < 0 || policy.retry_attempts > 10 ||
        !Number.isInteger(policy.retry_ms) || policy.retry_ms < 100 || policy.retry_ms > 5000) throw new Error('Проверка временно недоступна.');
    if (retries === undefined) retries = policy.retry_attempts;
    if (retries-- <= 0) throw new Error('Проверка временно недоступна. Попробуйте позже.');
    show('Готовим задание…');
    await new Promise(resolve => setTimeout(resolve, policy.retry_ms));
  }
}

image.addEventListener('click', event => {
  const box = image.getBoundingClientRect();
  if (!box.width || !box.height || choices.length >= 16) return;
  choices.push({
    x: Math.floor((event.clientX - box.left) * image.naturalWidth / box.width),
    y: Math.floor((event.clientY - box.top) * image.naturalHeight / box.height),
  });
  const marker = document.createElement('span');
  marker.className = markerClass;
  marker.textContent = String(choices.length);
  marker.style.left = `${100 * (event.clientX - box.left) / box.width}%`;
  marker.style.top = `${100 * (event.clientY - box.top) / box.height}%`;
  frame.appendChild(marker);
  markers.push(marker);
  show(`Выбрано символов: ${choices.length}. Нажмите «Проверить», когда закончите.`);
  update();
});

reset.addEventListener('click', () => { choices.length = 0; markers.splice(0).forEach(marker => marker.remove()); show('Выбор очищен.'); update(); });

button.addEventListener('click', async () => {
  button.disabled = true;
  show('Проверяем ответ…');
  try {
    const response = await fetch(new URL('verify', endpoint), {
      method: 'POST', credentials: 'same-origin', cache: 'no-store',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ ticket, points: choices, solution,
        browser_signals: { webdriver: navigator.webdriver === true,
          languages: navigator.languages?.length || 0 } }),
    });
    if (!response.ok) throw new Error('Проверка не прошла. Обновите страницу и попробуйте ещё раз.');
    if (returnTo) window.location.replace(returnTo);
    else window.location.reload();
  } catch (error) { show(error.message || 'Не удалось выполнить проверку.'); update(); }
});

async function prepare() {
  try {
    const challengeUrl = new URL('challenge', endpoint);
    if (window.location.pathname === new URL('page', endpoint).pathname) {
      const returnToken = new URLSearchParams(window.location.search).get('return_token');
      if (returnToken) challengeUrl.searchParams.set('return_token', returnToken);
    }
    const response = await getChallenge(challengeUrl);
    if (!response.ok) throw new Error('Не удалось получить задание. Обновите страницу.');
    const challenge = await response.json();
    ticket = challenge.ticket;
    if (challenge.return_to) {
      const destination = new URL(challenge.return_to);
      if (destination.protocol !== 'https:') throw new Error('Недопустимый адрес возврата.');
      returnTo = destination.href;
    }
    image.src = challenge.image_data_url;
    prompt.src = challenge.prompt_data_url;
    show('Нажмите на символы в том порядке, в котором они показаны сверху.');
    solution = await solve(challenge.altcha);
    if (!solution) throw new Error('Не удалось завершить проверку. Обновите страницу.');
    update();
  } catch (error) { show(error.message || 'Не удалось получить задание.'); }
}
prepare();
