// PhishGuard - popup (toolbar window).

const LABEL_TEXT = {
  safe: "Safe", trusted: "Trusted by you", suspicious: "Suspicious",
  phishing: "Phishing!", unknown: "Not checked"
};

function el(tag, text, cls) {
  const e = document.createElement(tag);
  if (text) e.textContent = text;
  if (cls) e.className = cls;
  return e;
}

function send(msg) {
  return new Promise((resolve) => chrome.runtime.sendMessage(msg, resolve));
}

async function showServerStatus() {
  const s = await send({ type: "SERVER_STATUS" });
  const badge = document.getElementById("server");
  badge.textContent = s && s.online ? "server online" : "server offline";
  badge.className = "server " + (s && s.online ? "on" : "off");
  if (s && s.online && s.info) badge.title = "Model: " + s.info.model;
}

async function showTabResult() {
  const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
  if (!tab) return;
  const key = "tab_" + tab.id;
  const stored = await chrome.storage.session.get(key);
  const r = stored[key];
  const box = document.getElementById("status");
  if (!r) {
    box.className = "card unknown";
    document.getElementById("label").textContent = /^https?:/.test(tab.url || "") ? "Not checked yet - reload the page" : "PhishGuard does not check this kind of page";
    return;
  }
  box.className = "card " + r.label;
  document.getElementById("label").textContent = LABEL_TEXT[r.label] || r.label;
  document.getElementById("domain").textContent = r.domain || "";
  document.getElementById("prob").textContent = r.phishing_probability != null
    ? `Phishing probability: ${Math.round(r.phishing_probability * 100)}%` : "";
  const list = document.getElementById("reasons");
  list.innerHTML = "";
  (r.reasons || []).forEach((reason) => list.appendChild(el("li", reason)));
  if (!r.reasons || !r.reasons.length) list.appendChild(el("li", "No warning signs found"));
  document.getElementById("source").textContent = "Checked by: " + (r.source || "PhishGuard");

  const trustBtn = document.getElementById("trustBtn");
  const untrustBtn = document.getElementById("untrustBtn");
  if (r.domain && r.label === "trusted") untrustBtn.classList.remove("hidden");
  else if (r.domain) trustBtn.classList.remove("hidden");
  trustBtn.onclick = async () => {
    await send({ type: "TRUST_SITE", domain: r.domain });
    chrome.tabs.sendMessage(tab.id, { type: "HIDE_BANNER" }).catch(() => {});
    await chrome.storage.session.set({ [key]: { domain: r.domain, label: "trusted", reasons: ["You marked this site as trusted"], source: "Your whitelist" } });
    location.reload();
  };
  untrustBtn.onclick = async () => {
    await send({ type: "UNTRUST_SITE", domain: r.domain });
    await chrome.storage.session.remove(key);
    chrome.tabs.reload(tab.id);
    window.close();
  };
}

async function showWhitelist() {
  const { whitelist = [] } = await chrome.storage.sync.get("whitelist");
  const ul = document.getElementById("whitelist");
  ul.innerHTML = "";
  if (!whitelist.length) ul.appendChild(el("li", "No trusted sites yet"));
  whitelist.forEach((domain) => {
    const li = el("li");
    li.appendChild(el("span", domain));
    const btn = el("button", "remove", "small");
    btn.onclick = async () => { await send({ type: "UNTRUST_SITE", domain }); showWhitelist(); };
    li.appendChild(btn);
    ul.appendChild(li);
  });
}

document.getElementById("linkForm").addEventListener("submit", async (e) => {
  e.preventDefault();
  let url = document.getElementById("linkInput").value.trim();
  const out = document.getElementById("linkResult");
  out.innerHTML = "";
  if (!url) return;
  if (!/^https?:\/\//i.test(url)) url = "http://" + url;
  try { new URL(url); } catch (err) { out.textContent = "That is not a valid link."; return; }
  out.textContent = "Checking...";
  const r = await send({ type: "CHECK_LINK", url });
  out.innerHTML = "";
  out.appendChild(el("span", LABEL_TEXT[r.label] || r.label, "pill " + r.label));
  if (r.phishing_probability != null) out.appendChild(el("span", `  ${Math.round(r.phishing_probability * 100)}% phishing (URL only)`));
  const ul = el("ul");
  (r.reasons || []).forEach((x) => ul.appendChild(el("li", x)));
  out.appendChild(ul);
});

showServerStatus();
showTabResult();
showWhitelist();
