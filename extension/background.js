// PhishGuard - background service worker.
// Talks to the Flask server, falls back to offline rules, manages the
// whitelist, the toolbar icon colour and the per-tab results.

importScripts("rules.js");

const DEFAULT_SERVER = "http://127.0.0.1:5000";
const TIMEOUT_MS = 6000;
const CACHE_MS = 10 * 60 * 1000;
const cache = new Map();   // url -> { result, time }

const ICONS = {};
for (const state of ["safe", "suspicious", "phishing", "unknown", "trusted"]) {
  const file = state === "trusted" ? "safe" : state;
  ICONS[state] = { 16: `icons/${file}-16.png`, 32: `icons/${file}-32.png`, 48: `icons/${file}-48.png`, 128: `icons/${file}-128.png` };
}
const BADGES = {
  safe: ["", "#2e7d32"], trusted: ["", "#2e7d32"], suspicious: ["?", "#b26a00"],
  phishing: ["!", "#b3261e"], unknown: ["", "#777"]
};

async function getServer() {
  const { server } = await chrome.storage.sync.get("server");
  return server || DEFAULT_SERVER;
}

async function getWhitelist() {
  const { whitelist } = await chrome.storage.sync.get("whitelist");
  return whitelist || [];
}

function cleanUrl(url) {
  const u = new URL(url);
  u.hash = "";   // the #fragment is never sent (privacy, and it does not change the page)
  return u.toString();
}

async function postServer(path, body, timeout = TIMEOUT_MS) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeout);
  try {
    const res = await fetch(`${await getServer()}${path}`, {
      method: "POST", headers: { "Content-Type": "application/json" },
      body: JSON.stringify(body), signal: controller.signal
    });
    if (!res.ok) throw new Error(`server returned ${res.status}`);
    return await res.json();
  } finally {
    clearTimeout(timer);
  }
}

// Today's counters for the popup ("checked today", "threats today")
async function countStat(label) {
  const today = new Date().toDateString();
  let { stats } = await chrome.storage.local.get("stats");
  if (!stats || stats.date !== today) stats = { date: today, checked: 0, threats: 0 };
  stats.checked += 1;
  if (label === "phishing" || label === "suspicious") stats.threats += 1;
  await chrome.storage.local.set({ stats });
}

async function askServer(url, page) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), TIMEOUT_MS);
  try {
    const res = await fetch(`${await getServer()}/api/check`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(page ? { url, page_features: page } : { url, source: "link" }),
      signal: controller.signal
    });
    if (!res.ok) throw new Error(`server returned ${res.status}`);
    const data = await res.json();
    data.source = data.model ? `ML model (${data.model}) + security rules` : "Server security rules";
    return data;
  } finally {
    clearTimeout(timer);
  }
}

async function checkUrl(url, page) {
  url = cleanUrl(url);
  const domain = PG.registeredDomain(new URL(url).hostname);

  if ((await getWhitelist()).includes(domain)) {
    return { url, domain, label: "trusted", reasons: ["You marked this site as trusted"], source: "Your whitelist" };
  }

  const key = url + "|" + (page ? page.has_password_field : "-");
  const hit = cache.get(key);
  if (hit && Date.now() - hit.time < CACHE_MS) return hit.result;

  let result;
  try {
    result = await askServer(url, page);
  } catch (err) {
    // Server down or too slow: never leave the user without protection
    result = PG.offlineCheck(url, page);
    result.url = url;
    result.domain = domain;
    result.source = "Offline rules (server not reachable)";
    result.offline = true;
  }
  result.checked_at = Date.now();
  if (!result.offline) cache.set(key, { result, time: Date.now() });
  return result;
}

async function showOnToolbar(tabId, label) {
  const state = ICONS[label] ? label : "unknown";
  try {
    await chrome.action.setIcon({ tabId, path: ICONS[state] });
    await chrome.action.setBadgeText({ tabId, text: BADGES[state][0] });
    await chrome.action.setBadgeBackgroundColor({ tabId, color: BADGES[state][1] });
    await chrome.action.setTitle({ tabId, title: `PhishGuard: ${state}` });
  } catch (e) { /* tab was closed */ }
}

async function saveTabResult(tabId, result) {
  await chrome.storage.session.set({ ["tab_" + tabId]: result });
}

chrome.runtime.onMessage.addListener((msg, sender, sendResponse) => {
  (async () => {
    const tabId = sender.tab ? sender.tab.id : null;

    if (msg.type === "CHECK_PAGE" && tabId !== null) {
      await showOnToolbar(tabId, "unknown");
      const result = await checkUrl(msg.url, msg.page);
      await countStat(result.label);
      await showOnToolbar(tabId, result.label);
      await saveTabResult(tabId, result);
      sendResponse(result);
    }

    else if (msg.type === "CHECK_LINK") {           // from the popup's "check a link" box
      sendResponse(await checkUrl(msg.url, null));
    }

    else if (msg.type === "CHECK_LINKS") {          // link scanner (content.js)
      try {
        sendResponse(await postServer("/api/check_links", { urls: msg.urls }, 20000));
      } catch (e) {
        // server down: offline rules, URL only
        const flagged = msg.urls.map((url) => Object.assign({ url }, PG.offlineCheck(url, null)))
          .filter((r) => r.label === "phishing" || r.label === "suspicious")
          .map((r) => ({ url: r.url, domain: PG.registeredDomain(new URL(r.url).hostname), label: r.label, reasons: r.reasons.slice(0, 3) }));
        sendResponse({ checked: msg.urls.length, flagged, offline: true });
      }
    }

    else if (msg.type === "REPORT") {               // "this result is wrong" from the popup
      try {
        await postServer("/api/feedback", { domain: msg.domain, label: msg.label, verdict: msg.verdict });
        sendResponse({ ok: true });
      } catch (e) {
        sendResponse({ ok: false, error: "Server not reachable" });
      }
    }

    else if (msg.type === "TRUST_SITE") {
      const list = await getWhitelist();
      if (msg.domain && !list.includes(msg.domain)) list.push(msg.domain);
      await chrome.storage.sync.set({ whitelist: list });
      cache.clear();
      if (tabId !== null) {
        await showOnToolbar(tabId, "trusted");
        await saveTabResult(tabId, { domain: msg.domain, label: "trusted", reasons: ["You marked this site as trusted"], source: "Your whitelist" });
      }
      sendResponse({ ok: true });
    }

    else if (msg.type === "UNTRUST_SITE") {
      const list = (await getWhitelist()).filter((d) => d !== msg.domain);
      await chrome.storage.sync.set({ whitelist: list });
      cache.clear();
      sendResponse({ ok: true });
    }

    else if (msg.type === "LEAVE_SITE" && tabId !== null) {
      try { await chrome.tabs.goBack(tabId); }
      catch (e) { await chrome.tabs.update(tabId, { url: "chrome://newtab" }); }
      sendResponse({ ok: true });
    }

    else if (msg.type === "SERVER_STATUS") {
      try {
        const res = await fetch(`${await getServer()}/api/health`, { signal: AbortSignal.timeout(2000) });
        sendResponse({ online: res.ok, info: await res.json() });
      } catch (e) {
        sendResponse({ online: false });
      }
    }
  })();
  return true;   // we answer asynchronously
});

// Single-page apps change the URL without reloading: ask the page to re-check.
chrome.tabs.onUpdated.addListener((tabId, info) => {
  if (info.url && /^https?:/.test(info.url)) {
    chrome.tabs.sendMessage(tabId, { type: "RESCAN" }).catch(() => {});
  }
});

chrome.tabs.onRemoved.addListener((tabId) => chrome.storage.session.remove("tab_" + tabId));
