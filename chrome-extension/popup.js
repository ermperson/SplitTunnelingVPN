const PORTS = [48620, 48621, 48622, 48623, 48624];
const PING_TIMEOUT_MS = 900;
const ADD_TIMEOUT_MS = 5000;
const SITE_TIMEOUT_MS = 20000;
const STATUS_POLL_MS = 2000;
const CLIENT = 'split-tunneling-vpn-extension/1.0.8';
const CLIENT_HEADER = 'X-STVPN-Client';
const TOKEN_HEADER = 'X-STVPN-Token';
const PAIR_HEADER = 'X-STVPN-Pair';
const PAIR = 'stvpn-chrome-extension-1.0.8';

const domainEl = document.getElementById('domain');
const addBtn = document.getElementById('add');
const statusEl = document.getElementById('status');
const siteInfoEl = document.getElementById('siteInfo');
const siteInfoTextEl = document.getElementById('siteInfoText');
const tempExcludeRowEl = document.getElementById('tempExcludeRow');
const tempExcludeEl = document.getElementById('tempExclude');
const tempExcludeHintEl = document.getElementById('tempExcludeHint');
const forceRefreshEl = document.getElementById('forceRefresh');
const forceHintEl = document.getElementById('forceHint');
const openDnsEl = document.getElementById('openDns');

let currentTab = null;
let host = null;
let siteStatus = null;
let toggling = false;
let addBusy = false;
let forceBusy = false;
let statusTimer = null;

function setStatus(text, kind) {
  statusEl.textContent = text || '';
  statusEl.className = 'status' + (kind ? ' ' + kind : '');
}

function queryTabs(query) {
  return new Promise((resolve) => {
    try {
      chrome.tabs.query(query, (tabs) => resolve(tabs || []));
    } catch {
      resolve([]);
    }
  });
}

async function findCurrentTab() {
  const queries = [
    { active: true, lastFocusedWindow: true },
    { active: true, currentWindow: true },
    { active: true, windowType: 'normal' },
    { active: true }
  ];
  const seen = new Set();

  for (const query of queries) {
    const tabs = await queryTabs(query);
    for (const tab of tabs) {
      if (!tab || seen.has(tab.id)) continue;
      seen.add(tab.id);
      const raw = tab.pendingUrl || tab.url;
      if (raw && /^https?:\/\//i.test(raw)) return tab;
    }
  }

  // последний шанс: любая активная вкладка с обычным URL
  const all = await queryTabs({});
  return all.find((tab) => {
    const raw = tab && (tab.pendingUrl || tab.url);
    return tab && tab.active && raw && /^https?:\/\//i.test(raw);
  }) || null;
}

function domainFromTab(tab) {
  if (!tab) return null;
  const raw = tab.pendingUrl || tab.url;
  if (!raw) return null;
  try {
    const url = new URL(raw);
    if (url.protocol !== 'http:' && url.protocol !== 'https:') return null;
    const value = url.hostname.toLowerCase().replace(/^www\./, '');
    if (!value || value.indexOf('.') < 0) return null;
    return value;
  } catch {
    return null;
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

// /ping возвращает токен на запуск программы. Он нужен только этому
// расширению: без него запросы к статусу и списку отклоняются сервером.
async function findApi() {
  let rateLimited = false;
  let mismatch = false;
  for (const port of PORTS) {
    const result = await request(
      `http://127.0.0.1:${port}/ping`,
      { method: 'GET', headers: { [CLIENT_HEADER]: CLIENT, [PAIR_HEADER]: PAIR } },
      PING_TIMEOUT_MS
    );
    if (result && result.status === 200 && /^[0-9a-f]{48}$/.test(result.text)) {
      return { port, token: result.text };
    }
    if (result && result.status === 403 && result.text === 'bad-client') mismatch = true;
    if (result && result.status === 429) rateLimited = true;
  }
  if (mismatch) return { mismatch: true };
  return rateLimited ? { rateLimited: true } : null;
}

async function apiPost(path, body, timeoutMs) {
  for (let attempt = 0; attempt < 2; attempt++) {
    const api = await findApi();
    if (!api || !api.port) {
      return {
        ok: false,
        noApi: true,
        mismatch: !!(api && api.mismatch),
        rateLimited: !!(api && api.rateLimited),
        status: 0,
        text: ''
      };
    }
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
      timeoutMs || SITE_TIMEOUT_MS
    );
    if (!result) continue;
    if (result.status === 403 && result.text === 'bad-token') continue;
    return {
      ok: result.status >= 200 && result.status < 300,
      noApi: false,
      mismatch: false,
      rateLimited: result.status === 429,
      status: result.status,
      text: result.text
    };
  }
  return { ok: false, noApi: true, mismatch: false, rateLimited: false, status: 0, text: '' };
}

function parseSiteStatus(text) {
  const parts = String(text || '').split('|');
  if (parts.length < 5) return null;
  const remaining = parseInt(parts[3], 10);
  return {
    found: parts[0] === '1',
    active: parts[1] === '1',
    excluded: parts[2] === '1',
    remaining: Number.isFinite(remaining) && remaining > 0 ? remaining : 0,
    host: parts.slice(4).join('|')
  };
}

function formatRemaining(seconds) {
  const total = Math.max(0, Math.floor(seconds || 0));
  const minutes = Math.floor(total / 60);
  const rest = total % 60;
  return minutes + ':' + (rest < 10 ? '0' : '') + rest;
}

function notifyBackground(message) {
  try {
    if (!chrome.runtime || !chrome.runtime.sendMessage) return;
    chrome.runtime.sendMessage(message, () => { void chrome.runtime.lastError; });
  } catch {
    // background недоступен — программа всё равно сама снимет исключение по таймеру
  }
}

function stopStatusPolling() {
  if (statusTimer) {
    clearInterval(statusTimer);
    statusTimer = null;
  }
}

function startStatusPolling() {
  if (statusTimer) return;
  statusTimer = setInterval(async () => {
    if (!host) return;
    const r = await apiPost('/site-status', host, 3500);
    if (r.ok) {
      const st = parseSiteStatus(r.text);
      if (st) {
        siteStatus = st;
        updateSiteUi();
        applyAddButtonState();
        if (!st.excluded) stopStatusPolling();
        return;
      }
    }
    // При кратковременном сбое связи просто уменьшаем локальный остаток.
    if (siteStatus && siteStatus.excluded) {
      siteStatus.remaining = Math.max(0, siteStatus.remaining - STATUS_POLL_MS / 1000);
      updateSiteUi();
      if (siteStatus.remaining <= 0) stopStatusPolling();
    }
  }, STATUS_POLL_MS);
}

function updateSiteUi() {
  if (!siteStatus || !siteStatus.found) {
    siteInfoEl.hidden = true;
    tempExcludeRowEl.hidden = true;
    tempExcludeEl.checked = false;
    tempExcludeHintEl.textContent = '';
    return;
  }
  siteInfoEl.hidden = false;
  siteInfoTextEl.textContent = 'Сайт есть в списках: ' + (siteStatus.host || host) +
    (siteStatus.active ? '' : ' (сейчас выключен)');

  if (!siteStatus.active) {
    tempExcludeRowEl.hidden = true;
    tempExcludeEl.checked = false;
    tempExcludeEl.disabled = true;
    tempExcludeHintEl.textContent = 'Сайт уже выключен в списках — он идёт через VPN без временной галки.';
    return;
  }

  tempExcludeRowEl.hidden = false;
  tempExcludeEl.disabled = toggling || addBusy || forceBusy;
  tempExcludeEl.checked = siteStatus.excluded;
  if (siteStatus.excluded) {
    tempExcludeHintEl.textContent = 'Сайт временно идёт через VPN. Вернётся в исключения через ' +
      formatRemaining(siteStatus.remaining) + '.';
  } else {
    tempExcludeHintEl.textContent = 'Галка временно уберёт сайт из списка — трафик пойдёт через VPN.';
  }
}

function applyAddButtonState() {
  if (forceRefreshEl) forceRefreshEl.disabled = !host || addBusy || toggling || forceBusy;
  if (addBusy || toggling) {
    if (addBtn) addBtn.disabled = true;
    return;
  }
  if (siteStatus && siteStatus.found) {
    addBtn.disabled = true;
    addBtn.textContent = 'Уже в списках';
    return;
  }
  addBtn.disabled = !host;
  addBtn.textContent = 'Добавить сайт';
}

async function refreshSiteStatus(initial) {
  if (!host) return null;
  const r = await apiPost('/site-status', host, 3500);
  if (!r.ok) {
    if (initial) {
      siteStatus = null;
      updateSiteUi();
      applyAddButtonState();
    }
    return r;
  }
  const st = parseSiteStatus(r.text);
  if (st) {
    siteStatus = st;
    updateSiteUi();
    applyAddButtonState();
    if (st.excluded) startStatusPolling();
    else stopStatusPolling();
  }
  return r;
}

function addFailed(message) {
  addBusy = false;
  applyAddButtonState();
  if (addBtn.textContent === 'Уже в списках') {
    addBtn.disabled = false;
    addBtn.textContent = 'Попробовать ещё раз';
  } else if (!addBtn.disabled) {
    addBtn.textContent = 'Попробовать ещё раз';
  } else {
    addBtn.disabled = false;
    addBtn.textContent = 'Попробовать ещё раз';
  }
  setStatus(message, 'error');
}

async function onAddClicked() {
  if (!host || addBusy || toggling || forceBusy) return;
  addBusy = true;
  addBtn.disabled = true;
  forceRefreshEl.disabled = true;
  tempExcludeEl.disabled = true;
  addBtn.textContent = 'Добавляю…';
  setStatus('');

  const r = await apiPost('/add', host, ADD_TIMEOUT_MS);
  addBusy = false;
  if (r.noApi) {
    if (r.mismatch) {
      addFailed('Версия расширения не совпадает с запущенной программой. Полностью закройте старый SplitTunnelingVPN в трее, запустите версию 1.044+ и повторите.');
    } else if (r.rateLimited) {
      addFailed('Слишком много запросов. Подождите минуту и повторите.');
    } else {
      addFailed('SplitTunnelingVPN не запущен. Запустите программу и попробуйте снова.');
    }
    return;
  }

  const result = r.text;
  if (result === 'ok') {
    setStatus('Добавлено в папку Chrome: ' + host, 'ok');
    // Новый адрес в папке Chrome включён; сразу показываем блок временного исключения.
    siteStatus = { found: true, active: true, excluded: false, remaining: 0, host: host };
    updateSiteUi();
    applyAddButtonState();
    await refreshSiteStatus(false);
    return;
  }
  if (result === 'exists') {
    setStatus('Этот адрес уже есть в списке.', 'ok');
    applyAddButtonState();
    await refreshSiteStatus(false);
    return;
  }
  if (result === 'bad') {
    addFailed('Не удалось распознать адрес. Нужен только домен.');
  } else if (result === 'rate-limited' || r.rateLimited) {
    addFailed('Слишком много запросов. Подождите минуту и повторите.');
  } else if (result === 'bad-token') {
    addFailed('Программа перезапустилась. Закройте и снова откройте окно расширения.');
  } else if (result === 'load-failed') {
    addFailed('standard.txt не был прочитан при запуске программы. Закройте программу, освободите файл и запустите снова.');
  } else if (result === 'bad-origin') {
    addFailed('Запрос отклонён: не удалось подтвердить, что он от расширения.');
  } else {
    addFailed('Не получилось добавить. Проверьте, что программа запущена.');
  }
}

async function onTempExcludeChanged() {
  if (!host || toggling || addBusy || forceBusy) return;
  const want = tempExcludeEl.checked;
  toggling = true;
  tempExcludeEl.disabled = true;
  forceRefreshEl.disabled = true;
  tempExcludeHintEl.textContent = want
    ? 'Временно исключаю сайт из списка…'
    : 'Возвращаю сайт в список…';
  addBtn.disabled = true;

  const r = await apiPost('/site-exclude', (want ? '1' : '0') + '|' + host, SITE_TIMEOUT_MS);
  toggling = false;

  if (!r.ok) {
    if (siteStatus) tempExcludeEl.checked = siteStatus.excluded;
    tempExcludeEl.disabled = false;
    updateSiteUi();
    applyAddButtonState();
    if (r.mismatch) {
      setStatus('Версия расширения не совпадает с запущенной программой. Перезапустите SplitTunnelingVPN и обновите расширение.', 'error');
    } else if (r.rateLimited) {
      setStatus('Слишком много запросов. Подождите минуту и повторите.', 'error');
    } else {
      setStatus('Не удалось изменить статус сайта. Проверьте, что SplitTunnelingVPN запущен.', 'error');
    }
    return;
  }

  const st = parseSiteStatus(r.text);
  if (!st) {
    if (siteStatus) tempExcludeEl.checked = siteStatus.excluded;
    tempExcludeEl.disabled = false;
    updateSiteUi();
    applyAddButtonState();
    setStatus('Программа вернула неожиданный ответ. Повторите попытку.', 'error');
    return;
  }

  siteStatus = st;
  updateSiteUi();
  applyAddButtonState();
  setStatus('');
  if (st.excluded) {
    startStatusPolling();
    const expiresAt = Date.now() + Math.max(1, st.remaining) * 1000;
    notifyBackground({ type: 'stvpn-watch-temp-exclude', host: st.host || host, expiresAt: expiresAt });
  } else {
    stopStatusPolling();
    notifyBackground({ type: 'stvpn-cancel-temp-exclude', host: st.host || host });
  }

  // Маршрут уже изменён программой; перезагружаем вкладку, чтобы она
  // сразу пошла по новому направлению без перезапуска браузера.
  if (currentTab && Number.isInteger(currentTab.id)) {
    try { await chrome.tabs.reload(currentTab.id, { bypassCache: true }); } catch { /* вкладка уже закрыта */ }
  }
}

async function onForceRefresh() {
  if (!host || forceBusy || toggling || addBusy) return;
  forceBusy = true;
  forceRefreshEl.disabled = true;
  addBtn.disabled = true;
  tempExcludeEl.disabled = true;
  setStatus('Сбрасываю соединения Chrome с сайтом и обновляю вкладку…');

  const r = await apiPost('/site-reset', host, SITE_TIMEOUT_MS);
  forceBusy = false;
  if (!r.ok) {
    applyAddButtonState();
    updateSiteUi();
    if (r.mismatch) {
      setStatus('Версия расширения не совпадает с запущенной программой. Перезапустите SplitTunnelingVPN и обновите расширение.', 'error');
    } else if (r.rateLimited) {
      setStatus('Слишком много запросов. Подождите минуту и повторите.', 'error');
    } else {
      setStatus('Не удалось сбросить соединения. Проверьте, что SplitTunnelingVPN запущен.', 'error');
    }
    return;
  }

  applyAddButtonState();
  updateSiteUi();
  setStatus('Соединения сброшены, вкладка перезагружается…', 'ok');
  refreshSiteStatus(false);
  if (currentTab && Number.isInteger(currentTab.id)) {
    try { await chrome.tabs.reload(currentTab.id, { bypassCache: true }); } catch { /* вкладка уже закрыта */ }
  }
}

function onOpenDns() {
  try { chrome.tabs.create({ url: 'chrome://net-internals/#dns' }); } catch { /* ignore */ }
  setStatus('В открытой вкладке нажмите «Clear host cache». Для сокетов откройте Sockets → «Flush socket pools».', 'ok');
}

async function init() {
  const tab = await findCurrentTab();
  currentTab = tab;
  host = domainFromTab(tab);

  if (!host) {
    domainEl.textContent = 'Сайт не выбран';
    addBtn.disabled = true;
    tempExcludeEl.disabled = true;
    forceRefreshEl.hidden = true;
    forceHintEl.hidden = true;
    setStatus('Откройте обычный сайт (http/https) и нажмите на расширение снова.', 'error');
    return;
  }

  domainEl.textContent = host;
  domainEl.title = host;
  forceRefreshEl.hidden = false;
  forceHintEl.hidden = false;
  applyAddButtonState();

  addBtn.addEventListener('click', onAddClicked);
  tempExcludeEl.addEventListener('change', onTempExcludeChanged);
  forceRefreshEl.addEventListener('click', onForceRefresh);
  if (openDnsEl) openDnsEl.addEventListener('click', onOpenDns);

  await refreshSiteStatus(true);
}

document.addEventListener('DOMContentLoaded', init);
