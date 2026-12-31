import { browserSignals } from './browser-signals.js';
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
const main = document.querySelector('main');
const text = main.dataset;
const choices = [];
const markers = [];
let ticket;
let solution;
let returnTo;

function show(message) { status.textContent = message; }
function update() {
  reset.disabled = !choices.length;
  button.disabled = !ticket || !solution || reset.disabled;
}

function denied() {
  ticket = undefined;
  document.title = text.denied;
  main.replaceChildren(status);
  show(text.denied);
}

async function reportVisibleTask() {
  await Promise.all([image.decode(), prompt.decode()]);
  document.querySelectorAll('main > section[hidden]').forEach(section => { section.hidden = false; });
  function report() {
    if (document.visibilityState !== 'visible') return;
    document.removeEventListener('visibilitychange', report);
    fetch(new URL('shown', endpoint), { headers: { 'X-Botfilter-Ticket': ticket }, credentials: 'same-origin', cache: 'no-store', keepalive: true }).catch(() => {});
  }
  document.addEventListener('visibilitychange', report);
  report();
}

async function getChallenge(url) {
  let retries;
  for (;;) {
    const response = await fetch(url, { headers: {
      'X-Botfilter-Flow': flow,
      'X-Botfilter-Signals': JSON.stringify(browserSignals()),
    }, credentials: 'same-origin', cache: 'no-store' });
    if (response.status !== 503) return response;
    const policy = await response.json();
    if (!Number.isInteger(policy.retry_attempts) || policy.retry_attempts < 0 || policy.retry_attempts > 10 ||
        !Number.isInteger(policy.retry_ms) || policy.retry_ms < 100 || policy.retry_ms > 5000) throw new Error();
    if (retries === undefined) retries = policy.retry_attempts;
    if (retries-- <= 0) return null;
    show(text.busy);
    await new Promise(resolve => setTimeout(resolve, policy.retry_ms));
  }
}

image.addEventListener('click', event => {
  const box = image.getBoundingClientRect();
  if (!ticket || !box.width || !box.height || choices.length >= 16) return;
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
  show('');
  update();
});

reset.addEventListener('click', () => { choices.length = 0; markers.splice(0).forEach(marker => marker.remove()); show(''); update(); });

button.addEventListener('click', async () => {
  button.disabled = reset.disabled = true;
  show(text.busy);
  const submitted = ticket;
  ticket = undefined;
  try {
    const response = await fetch(new URL('verify', endpoint), {
      method: 'POST', credentials: 'same-origin', cache: 'no-store',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ ticket: submitted, points: choices, solution,
        browser_signals: browserSignals() }),
    });
    if (response.status === 403) {
      if ((await response.json()).error === 'denied') return denied();
      ticket = submitted;
      update();
      show(text.again);
      return;
    }
    if (!response.ok) throw new Error();
    if (returnTo) window.location.replace(returnTo);
    else window.location.reload();
  } catch {
    ticket = submitted;
    show(text.error);
    update();
  }
});

async function prepare() {
  try {
    const challengeUrl = new URL('challenge', endpoint);
    if (window.location.pathname === new URL('page', endpoint).pathname) {
      const returnToken = new URLSearchParams(window.location.search).get('return_token');
      if (returnToken) challengeUrl.searchParams.set('return_token', returnToken);
    }
    const response = await getChallenge(challengeUrl);
    if (!response) return show(text.retry);
    if (response.status === 403) return denied();
    if (!response.ok) throw new Error();
    const challenge = await response.json();
    ticket = challenge.ticket;
    if (challenge.return_to) {
      const destination = new URL(challenge.return_to);
      if (destination.protocol !== 'https:') throw new Error();
      returnTo = destination.href;
    }
    image.src = challenge.image_data_url;
    prompt.src = challenge.prompt_data_url;
    await reportVisibleTask();
    show('');
    solution = await solve(challenge.altcha);
    if (!solution) throw new Error();
    update();
  } catch { ticket = undefined; show(text.error); }
}
prepare();
