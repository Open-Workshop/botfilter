import { browserSignals } from './browser-signals.js';
import { solve } from './altcha.js';

const script = document.currentScript;
const endpoint = new URL(script.dataset.base, location.origin);
const [promptId, frameId, imageId, statusId, buttonId, resetId, markerClass] = (script.dataset.bindings || '').split(' ');
const status = document.getElementById(statusId);
const image = document.getElementById(imageId);
const frame = document.getElementById(frameId);
const prompt = document.getElementById(promptId);
const button = document.getElementById(buttonId);
const reset = document.getElementById(resetId);
const main = document.querySelector('main');
const sections = main.querySelectorAll('section');
const text = main.dataset;
const choices = [];
const markers = [];
let ticket;
let solution;
let returnTo;
let clickCount;

function show(message) { status.textContent = message; }
function update() {
  reset.disabled = !choices.length;
  button.disabled = !ticket || !solution || choices.length !== clickCount;
}

function denied() {
  ticket = undefined;
  document.title = text.denied;
  main.replaceChildren(status);
  show(text.denied);
}

// A failed report must never block the puzzle or grant a session.
async function report(event, token) {
  const response = await fetch(new URL('display', endpoint), {
    method: 'POST', credentials: 'same-origin', cache: 'no-store', keepalive: true,
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ event, token }),
  });
  if (response.status !== 204) throw response.status;
}

function trackDisplay(flow) {
  let waiting = true;
  let task;
  function stop() {
    waiting = false;
    window.removeEventListener('pagehide', leave);
    document.removeEventListener('visibilitychange', visible);
  }
  function leave(event) {
    // A cached page can become visible again after navigating back.
    if (!event.persisted) stop();
    report('pagehide', flow).catch(() => {});
  }
  function visible() {
    if (document.visibilityState !== 'visible') return;
    stop();
    report('viewed', task).catch(code => {
      report(code === 403 ? 'report_denied' : 'report_error', flow).catch(() => {});
    });
  }
  window.addEventListener('pagehide', leave);
  return {
    failed() {
      if (!waiting) return;
      stop();
      if (task) report('image_error', task).catch(() => {});
      else report('load_error', flow).catch(() => {});
    },
    async ready() {
      task = ticket;
      await Promise.all([image.decode(), prompt.decode()]);
      sections.forEach(section => { section.hidden = false; });
      if (!waiting) return;
      if (document.visibilityState === 'visible') visible();
      else {
        document.addEventListener('visibilitychange', visible);
        report('hidden', task).catch(() => {});
      }
    },
  };
}

async function getChallenge(url, flow) {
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
  if (!ticket || !box.width || !box.height || choices.length >= clickCount) return;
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

function clearChoices() {
  choices.length = 0;
  markers.splice(0).forEach(marker => marker.remove());
  show('');
  update();
}
reset.addEventListener('click', clearChoices);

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
      const { error, retry_flow } = await response.json();
      if (error === 'denied') return denied();
      clearChoices();
      solution = undefined;
      sections.forEach(section => { section.hidden = true; });
      if (!retry_flow) return show(text.retry);
      show(text.busy);
      return prepare(retry_flow, true);
    }
    if (!response.ok) throw new Error();
    if (returnTo) window.location.replace(returnTo);
    else window.location.reload();
  } catch {
    show(text.error);
  }
});

async function prepare(flow, retry = false) {
  const display = trackDisplay(flow);
  try {
    const challengeUrl = new URL('challenge', endpoint);
    if (window.location.pathname === new URL('page', endpoint).pathname) {
      const returnToken = new URLSearchParams(window.location.search).get('return_token');
      if (returnToken) challengeUrl.searchParams.set('return_token', returnToken);
    }
    const response = await getChallenge(challengeUrl, flow);
    if (!response) { display.failed(); return show(text.retry); }
    if (response.status === 403) { display.failed(); return denied(); }
    if (!response.ok) throw new Error();
    const challenge = await response.json();
    if (!challenge.ticket || !challenge.image_data_url || !challenge.prompt_data_url) throw new Error();
    clickCount = challenge.click_count;
    if (challenge.return_to) {
      const destination = new URL(challenge.return_to);
      if (destination.protocol !== 'https:') throw new Error();
      returnTo = destination.href;
    }
    image.src = challenge.image_data_url;
    prompt.src = challenge.prompt_data_url;
    ticket = challenge.ticket;
    await display.ready();
    show(retry ? text.again : '');
    solution = await solve(challenge.altcha);
    if (!solution) throw new Error();
    update();
  } catch {
    if (sections[0].hidden) display.failed();
    ticket = undefined;
    show(text.error);
  }
}
prepare(script.dataset.flow);
