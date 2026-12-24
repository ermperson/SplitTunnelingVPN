// SplitTunnelingVPN — фоновая часть расширения v1.0.8.
//
// Следит за временем жизни временного исключения сайта из списка. Когда
// таймер истекает, просит программу вернуть сайт в список (снять временное
// исключение) и перезагружает вкладки этого сайта, чтобы браузер сразу
// заработал по обычному маршруту — без перезапуска браузера.

const PORTS = [48620, 48621, 48622, 48623, 48624];
const PING_TIMEOUT_MS = 900;
const API_TIMEOUT_MS = 20000;
const CLIENT = 'split-tunneling-vpn-extension/1.0.8';
const CLIENT_HEADER = 'X-STVPN-Client';
const TOKEN_HEADER = 'X-STVPN-Token';
const PAIR_HEADER = 'X-STVPN-Pair';
const PAIR = 'stvpn-chrome-extension-1.0.8';
const API_CACHE_KEY = 'stvpnApi';
const WATCHES_KEY = 'stvpnTempWatches';
const ALARM_PREFIX = 'stvpn-temp-expire:';

let queue = Promise.resolve();

function enqueue(task) {
  queue = queue.then(task).catch((error) => {
    try { console.warn('STVPN background:', error); } catch { /* ignore */ }
  });
  return queue;
}

async function sessionGet(key) {
  try {
    const data = await chrome.storage.session.get(key);
    return data || {};
  } catch {
    return {};
  }
}

async function sessionSet(values) {
  try { await chrome.storage.session.set(values); } catch { /* ignore */ }
}

async function sessionRemove(key) {
  try { await chrome.storage.session.remove(key); } catch { /* ignore */ }
}

function normalizeHost(raw) {
  if (!raw || typeof raw !== 'string') return '';
  let s = raw.trim().toLowerCase().replace(/\.$/, '');
  if (s.startsWith('www.')) s = s.slice(4);
  return s;
}

async function loadWatches() {
  const data = await sessionGet(WATCHES_KEY);
  const raw = data && data[WATCHES_KEY];
  return raw && typeof raw === 'object' ? raw : {};
}

async function saveWatches(watches) {
  await sessionSet({ [WATCHES_KEY]: watches || {} });
}

async function getCachedApi() {
  const data = await sessionGet(API_CACHE_KEY);
  const api = data && data[API_CACHE_KEY];
  return api && api.port && api.token ? api : null;
}

async function setCachedApi(api) {
  if (api && api.port && api.token) {
    await sessionSet({ [API_CACHE_KEY]: { port: api.port, token: api.token } });
  } else {
    await sessionRemove(API_CACHE_KEY);
  }
}

async function request(url, options, timeoutMs) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    const response = await fetch(url, { ...options, cache: 'no-store', signal: controller.signal });
    const text = await response.text();
    return { status: response.status, text: text.trim() };
  } catch {
    return null;
  } finally {
    clearTimeout(timer);
  }
}

async function findApi() {
  for (const port of PORTS) {
    const result = await request(
      `http://127.0.0.1:${port}/ping`,
      { method: 'GET', headers: { [CLIENT_HEADER]: CLIENT, [PAIR_HEADER]: PAIR } },
      PING_TIMEOUT_MS
    );
    if (result && result.status === 200 && /^[0-9a-f]{48}$/.test(result.text)) {
      return { port, token: result.text };
    }
    if (result && result.status === 429) return { rateLimited: true };
  }
  return null;
}

async function getApi(force) {
  if (!force) {
    const cached = await getCachedApi();
    if (cached) return cached;
  }
  const found = await findApi();
  if (found && found.port) {
    await setCachedApi(found);
    return found;
  }
  return null;
}

async function callApi(path, body, timeoutMs) {
  for (let attempt = 0; attempt < 2; attempt++) {
    const api = await getApi(attempt > 0);
    if (!api || !api.port) return null;
    const result = await request(
      `http://127.0.0.1:${api.port}${path}`,
      {
        method: 'POST',
        headers: {
          [CLIENT_HEADER]: CLIENT,
          [TOKEN_HEADER]: api.token,
          [PAIR_HEADER]: PAIR,
          'Content-Type': 'text/plain; charset=utf-8'
        },
        body: body || ''
      },
      timeoutMs || API_TIMEOUT_MS
    );
    if (!result) {
      await setCachedApi(null);
      continue;
    }
    if (result.status === 403 && result.text === 'bad-token') {
      await setCachedApi(null);
      continue;
    }
    return result;
  }
  return null;
}

async function watchExclusion(host, expiresAt) {
  if (!host || !Number.isFinite(expiresAt)) return;
  const watches = await loadWatches();
  watches[host] = expiresAt;
  await saveWatches(watches);
  const alarmName = ALARM_PREFIX + host;
  try {
    await chrome.alarms.clear(alarmName);
    await chrome.alarms.create(alarmName, { when: Math.max(Date.now() + 1000, expiresAt + 500) });
  } catch { /* ignore */ }
}

async function cancelWatch(host) {
  if (!host) return;
  const watches = await loadWatches();
  if (Object.prototype.hasOwnProperty.call(watches, host)) {
    delete watches[host];
    await saveWatches(watches);
  }
  try { await chrome.alarms.clear(ALARM_PREFIX + host); } catch { /* ignore */ }
}

async function handleAlarm(alarm) {
  const name = alarm && alarm.name ? alarm.name : '';
  if (!name.startsWith(ALARM_PREFIX)) return;
  const host = name.slice(ALARM_PREFIX.length);
  const watches = await loadWatches();
  if (!Object.prototype.hasOwnProperty.call(watches, host)) return;
  const expiresAt = Number(watches[host]);
  if (Date.now() < expiresAt - 500) {
    // Будильник сработал чуть раньше — переносим на момент истечения.
    try { await chrome.alarms.create(name, { when: expiresAt + 500 }); } catch { /* ignore */ }
    return;
  }

  delete watches[host];
  await saveWatches(watches);

  // Снимаем временное исключение в программе (если оно ещё активно).
  await callApi('/site-exclude', '0|' + host, API_TIMEOUT_MS);

  // Перезагружаем вкладки этого сайта, чтобы они сразу вернулись на обычный
  // маршрут. Если вкладка ушла на другой сайт — её не трогаем.
  try {
    const tabs = await chrome.tabs.query({});
    for (const tab of tabs) {
      if (!tab || !Number.isInteger(tab.id)) continue;
      let url;
      try { url = new URL(tab.url || tab.pendingUrl || ''); } catch { continue; }
      if (url.protocol !== 'http:' && url.protocol !== 'https:') continue;
      if (normalizeHost(url.hostname) !== host) continue;
      try { await chrome.tabs.reload(tab.id, { bypassCache: true }); } catch { /* вкладка уже закрыта */ }
    }
  } catch { /* ignore */ }
}

chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
  if (message && message.type === 'stvpn-watch-temp-exclude' &&
      typeof message.host === 'string' && Number.isFinite(message.expiresAt)) {
    const host = normalizeHost(message.host);
    if (host) enqueue(() => watchExclusion(host, message.expiresAt));
    try { sendResponse({ ok: true }); } catch { /* popup closed */ }
    return;
  }
  if (message && message.type === 'stvpn-cancel-temp-exclude' && typeof message.host === 'string') {
    const host = normalizeHost(message.host);
    if (host) enqueue(() => cancelWatch(host));
    try { sendResponse({ ok: true }); } catch { /* popup closed */ }
  }
});

chrome.alarms.onAlarm.addListener((alarm) => {
  enqueue(() => handleAlarm(alarm));
});
