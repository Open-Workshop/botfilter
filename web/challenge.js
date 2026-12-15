import { solve } from './altcha.js';

const endpoint = new URL('.', document.currentScript.src);
const status = document.getElementById('status');
const image = document.getElementById('captcha-image');
const frame = document.getElementById('captcha-frame');
const prompt = document.getElementById('captcha-prompt');
const button = document.getElementById('submit');
const reset = document.getElementById('reset');
const choices = [];
let ticket;
let solution;

function show(message) { status.textContent = message; }
function update() { button.disabled = !ticket || !solution || choices.length === 0; }

image.addEventListener('click', event => {
  const box = image.getBoundingClientRect();
  if (!box.width || !box.height || choices.length >= 16) return;
  choices.push({
    x: Math.floor((event.clientX - box.left) * image.naturalWidth / box.width),
    y: Math.floor((event.clientY - box.top) * image.naturalHeight / box.height),
  });
  const marker = document.createElement('span');
  marker.className = 'marker';
  marker.textContent = String(choices.length);
  marker.style.left = `${100 * (event.clientX - box.left) / box.width}%`;
  marker.style.top = `${100 * (event.clientY - box.top) / box.height}%`;
  frame.appendChild(marker);
  show(`Выбрано символов: ${choices.length}. Нажмите «Проверить», когда закончите.`);
  update();
});

reset.addEventListener('click', () => { choices.length = 0; frame.querySelectorAll('.marker').forEach(marker => marker.remove()); show('Выбор очищен.'); update(); });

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
    window.location.reload();
  } catch (error) { show(error.message || 'Не удалось выполнить проверку.'); update(); }
});

async function prepare() {
  try {
    const response = await fetch(new URL('challenge', endpoint), { credentials: 'same-origin', cache: 'no-store' });
    if (!response.ok) throw new Error('Не удалось получить задание. Обновите страницу.');
    const challenge = await response.json();
    ticket = challenge.ticket;
    image.src = challenge.image_data_url;
    prompt.src = challenge.prompt_data_url;
    show('Нажмите на символы в том порядке, в котором они показаны сверху.');
    solution = await solve(challenge.altcha);
    if (!solution) throw new Error('Не удалось завершить проверку. Обновите страницу.');
    update();
  } catch (error) { show(error.message || 'Не удалось получить задание.'); }
}
prepare();
