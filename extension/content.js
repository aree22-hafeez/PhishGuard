// PhishGuard - content script.
// Runs inside every web page: reads page features, asks the background
// worker for a verdict and shows a warning banner if needed.
// The page is only READ here; the server never visits the site itself.

(function () {
  if (window.top !== window) return;   // only the main page, not iframes
  // Our own server's pages (dashboard, API) are not checked; its /demo/ test pages are.
  if ((location.host === "127.0.0.1:5000" || location.host === "localhost:5000") &&
      !location.pathname.startsWith("/demo/")) return;
  let lastResult = null;
  let guardAllowed = false;   // user chose "I understand the risk" on this page
  let recheckedForPassword = false;
  let lastCheckedUrl = null;

  function sameSite(link, here) {
    try {
      const u = new URL(link, location.href);
      if (u.protocol !== "http:" && u.protocol !== "https:") return null;
      return PG.registeredDomain(u.hostname) === here;
    } catch (e) {
      return null;
    }
  }

  function isHidden(el) {
    const style = getComputedStyle(el);
    const w = parseInt(el.getAttribute("width") || "1", 10);
    const h = parseInt(el.getAttribute("height") || "1", 10);
    return style.display === "none" || style.visibility === "hidden" || style.opacity === "0" ||
      el.offsetWidth <= 1 || el.offsetHeight <= 1 || w === 0 || h === 0;
  }

  // Text that tells which brand the page claims to be: title, main heading, logo alt text
  function brandText() {
    const parts = [document.title];
    const h1 = document.querySelector("h1, h2");
    if (h1) parts.push(h1.innerText);
    document.querySelectorAll("img[alt]").forEach((img, i) => { if (i < 5) parts.push(img.getAttribute("alt")); });
    return parts.join(" | ").replace(/\s+/g, " ").slice(0, 400);
  }

  function faviconHost() {
    const link = document.querySelector("link[rel~='icon']");
    if (!link) return "";
    try { return new URL(link.getAttribute("href"), location.href).hostname; } catch (e) { return ""; }
  }

  // Must match PAGE_FEATURES in core/features.py
  function collectPageFeatures() {
    const here = PG.registeredDomain(location.hostname);
    let self = 0, external = 0, empty = 0;
    document.querySelectorAll("a").forEach((a) => {
      const href = (a.getAttribute("href") || "").trim();
      if (!href || href.startsWith("#") || href.toLowerCase().startsWith("javascript:")) { empty++; return; }
      const own = sameSite(href, here);
      if (own === true) self++;
      else if (own === false) external++;
    });

    let externalForm = false;
    document.querySelectorAll("form").forEach((f) => {
      const action = (f.getAttribute("action") || "").trim();
      if (!action) return;
      if (action.toLowerCase().startsWith("mailto:")) { externalForm = true; return; }
      if (sameSite(action, here) === false) externalForm = true;
    });

    const iframes = Array.from(document.querySelectorAll("iframe"));
    const text = ((document.body && document.body.innerText) || "").slice(0, 200000).toLowerCase();
    const html = document.documentElement.innerHTML.slice(0, 500000).toLowerCase();
    const socialRe = /(facebook\.com|twitter\.com|x\.com|instagram\.com|linkedin\.com|youtube\.com|tiktok\.com|pinterest\.com)/;

    return {
      has_password_field: document.querySelector("input[type=password]") ? 1 : 0,
      has_external_form_submit: externalForm ? 1 : 0,
      has_hidden_fields: document.querySelector("input[type=hidden]") ? 1 : 0,
      has_submit_button: document.querySelector("button[type=submit], input[type=submit], form button:not([type])") ? 1 : 0,
      num_iframes: iframes.length,
      num_hidden_iframes: iframes.filter(isHidden).length,
      num_external_refs: external,
      num_self_refs: self,
      num_empty_refs: empty,
      has_title: document.title.trim() ? 1 : 0,
      has_favicon: document.querySelector("link[rel~='icon']") ? 1 : 0,
      has_description: document.querySelector("meta[name='description' i][content]") ? 1 : 0,
      has_copyright: (text.includes("©") || text.includes("copyright")) ? 1 : 0,
      has_social_links: Array.from(document.querySelectorAll("a[href]")).some((a) => socialRe.test(a.href)) ? 1 : 0,
      num_images: document.images.length,
      num_css: document.querySelectorAll("link[rel~='stylesheet'], style").length,
      num_js: document.scripts.length,
      mentions_bank: html.includes("bank") ? 1 : 0,
      mentions_pay: html.includes("pay") ? 1 : 0,
      mentions_crypto: html.includes("crypto") ? 1 : 0,
      // used by the brand-impersonation rule (not by the model)
      page_brand_text: brandText(),
      favicon_host: faviconHost()
    };
  }

  function removeBanner() {
    const old = document.getElementById("phishguard-banner-host");
    if (old) old.remove();
  }

  function escapeHtml(s) {
    return String(s).replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
  }

  function showBanner(result) {
    removeBanner();
    if (result.label !== "phishing" && result.label !== "suspicious") return;

    const danger = result.label === "phishing";
    const host = document.createElement("div");
    host.id = "phishguard-banner-host";
    host.style.cssText = "all: initial; position: fixed; top: 0; left: 0; right: 0; z-index: 2147483647;";
    // Shadow DOM: the page's CSS cannot hide or restyle our warning
    const root = host.attachShadow({ mode: "closed" });
    const reasons = (result.reasons || []).slice(0, 5).map((r) => `<li>${escapeHtml(r)}</li>`).join("");
    root.innerHTML = `
      <style>
        .bar { font: 14px/1.4 system-ui, -apple-system, "Segoe UI", sans-serif; color: #fff;
               background: ${danger ? "#b3261e" : "#b26a00"}; padding: 12px 18px;
               box-shadow: 0 2px 10px rgba(0,0,0,.35); display: flex; gap: 16px; align-items: flex-start; }
        .icon { font-size: 26px; line-height: 1; }
        .body { flex: 1; }
        h2 { margin: 0 0 4px; font-size: 16px; }
        ul { margin: 4px 0 0; padding-left: 18px; }
        .btns { display: flex; flex-direction: column; gap: 6px; }
        button { font: inherit; font-size: 13px; border: 0; border-radius: 6px; padding: 6px 12px; cursor: pointer; }
        .leave { background: #fff; color: #222; font-weight: 600; }
        .other { background: rgba(255,255,255,.18); color: #fff; }
        .src { opacity: .8; font-size: 12px; margin-top: 4px; }
      </style>
      <div class="bar" role="alert">
        <div class="icon">&#9888;</div>
        <div class="body">
          <h2>${danger ? "PhishGuard: This looks like a PHISHING site" : "PhishGuard: This site looks suspicious"}</h2>
          <div>${danger ? "Do not enter passwords, card numbers or personal details here." : "Be careful before entering any personal information."}</div>
          <ul>${reasons}</ul>
          <div class="src">Checked by: ${escapeHtml(result.source || "PhishGuard")}</div>
        </div>
        <div class="btns">
          <button class="leave">Leave this site</button>
          <button class="other trust">Trust this site</button>
          <button class="other close">Dismiss</button>
        </div>
      </div>`;
    root.querySelector(".leave").onclick = () => chrome.runtime.sendMessage({ type: "LEAVE_SITE" });
    root.querySelector(".trust").onclick = () => {
      chrome.runtime.sendMessage({ type: "TRUST_SITE", domain: result.domain }, () => { guardAllowed = true; removeBanner(); });
    };
    root.querySelector(".close").onclick = removeBanner;
    document.documentElement.appendChild(host);
  }

  // ---------------- Password Guard ----------------
  // On a page flagged phishing/suspicious, typing into a password field and
  // submitting a form that contains a password are blocked until the user
  // explicitly accepts the risk.  The banner only warns; this stops the theft.

  function guardActive() {
    return !guardAllowed && lastResult && (lastResult.label === "phishing" || lastResult.label === "suspicious");
  }

  function isPasswordField(el) {
    return el && el.tagName === "INPUT" && (el.getAttribute("type") || "").toLowerCase() === "password";
  }

  function removeGuard() {
    const old = document.getElementById("phishguard-guard-host");
    if (old) old.remove();
  }

  function showGuard(reason) {
    if (document.getElementById("phishguard-guard-host")) return;
    const danger = lastResult.label === "phishing";
    const host = document.createElement("div");
    host.id = "phishguard-guard-host";
    host.style.cssText = "all: initial; position: fixed; inset: 0; z-index: 2147483647;";
    const root = host.attachShadow({ mode: "closed" });
    const what = reason === "submit" ? "PhishGuard stopped this form from sending your password."
                                      : "PhishGuard blocked typing your password on this page.";
    root.innerHTML = `
      <style>
        .back { position: fixed; inset: 0; background: rgba(0,0,0,.55); display: flex; align-items: center; justify-content: center;
                font: 15px/1.45 system-ui, -apple-system, "Segoe UI", sans-serif; }
        .box { background: #fff; color: #222; width: min(440px, 90vw); border-radius: 14px; padding: 22px 24px;
               box-shadow: 0 10px 40px rgba(0,0,0,.4); border-top: 8px solid ${danger ? "#b3261e" : "#e69100"}; }
        h2 { margin: 0 0 8px; font-size: 19px; color: ${danger ? "#b3261e" : "#b26a00"}; }
        p { margin: 6px 0; }
        .btns { display: flex; gap: 10px; margin-top: 16px; flex-wrap: wrap; }
        button { font: inherit; border: 0; border-radius: 8px; padding: 9px 14px; cursor: pointer; }
        .leave { background: ${danger ? "#b3261e" : "#b26a00"}; color: #fff; font-weight: 600; }
        .risk { background: #eee; color: #333; }
      </style>
      <div class="back" role="alertdialog" aria-modal="true">
        <div class="box">
          <h2>&#128274; Password Guard</h2>
          <p><b>${what}</b></p>
          <p>This site was flagged as <b>${danger ? "PHISHING" : "SUSPICIOUS"}</b>. If it is fake, anything you type here goes straight to an attacker.</p>
          <div class="btns">
            <button class="leave">Leave this site</button>
            <button class="risk">I understand the risk, let me continue</button>
          </div>
        </div>
      </div>`;
    root.querySelector(".leave").onclick = () => chrome.runtime.sendMessage({ type: "LEAVE_SITE" });
    root.querySelector(".risk").onclick = () => { guardAllowed = true; removeGuard(); };
    document.documentElement.appendChild(host);
    root.querySelector(".leave").focus();
  }

  function blockPasswordInput(e) {
    if (guardActive() && isPasswordField(e.target)) {
      e.preventDefault();
      e.stopImmediatePropagation();
      showGuard("typing");
    }
  }

  // Capture phase on window: runs before the page's own handlers.
  window.addEventListener("keydown", blockPasswordInput, true);
  window.addEventListener("beforeinput", blockPasswordInput, true);
  window.addEventListener("paste", blockPasswordInput, true);
  window.addEventListener("drop", blockPasswordInput, true);
  window.addEventListener("submit", (e) => {
    const form = e.target;
    if (guardActive() && form && form.querySelector && form.querySelector("input[type=password]")) {
      e.preventDefault();
      e.stopImmediatePropagation();
      showGuard("submit");
    }
  }, true);

  function runCheck() {
    if (!chrome.runtime || !chrome.runtime.id) return;   // extension was reloaded
    lastCheckedUrl = location.href;
    const page = collectPageFeatures();
    chrome.runtime.sendMessage({ type: "CHECK_PAGE", url: location.href, page }, (result) => {
      if (chrome.runtime.lastError || !result) return;
      lastResult = result;
      showBanner(result);
    });
  }

  // A login form is often added a moment after the page loads (single-page apps).
  // If a password field appears later, check the page again once.
  const observer = new MutationObserver(() => {
    if (recheckedForPassword || !lastResult || lastResult.label !== "safe") return;
    if (document.querySelector("input[type=password]")) {
      recheckedForPassword = true;
      runCheck();
    }
  });

  // ---------------- Link scanner ----------------
  // Checks every link on the page that goes to another website (by URL only,
  // nothing is opened) and outlines the dangerous ones in red / orange.
  function scanLinks(sendResponse) {
    const here = PG.registeredDomain(location.hostname);
    const byUrl = new Map();
    document.querySelectorAll("a[href]").forEach((a) => {
      let u;
      try { u = new URL(a.getAttribute("href"), location.href); } catch (e) { return; }
      if (u.protocol !== "http:" && u.protocol !== "https:") return;
      if (PG.registeredDomain(u.hostname) === here) return;     // same website: skip
      u.hash = "";
      const key = u.toString();
      if (!byUrl.has(key)) byUrl.set(key, []);
      byUrl.get(key).push(a);
    });
    const urls = Array.from(byUrl.keys()).slice(0, 200);
    if (!urls.length) { sendResponse({ checked: 0, flagged: [] }); return; }
    chrome.runtime.sendMessage({ type: "CHECK_LINKS", urls }, (res) => {
      if (chrome.runtime.lastError || !res) { sendResponse({ error: "Could not check links" }); return; }
      res.flagged.forEach((f) => {
        (byUrl.get(f.url) || []).forEach((a) => {
          const color = f.label === "phishing" ? "#c62828" : "#e08a00";
          a.style.outline = `3px dashed ${color}`;
          a.style.outlineOffset = "2px";
          a.title = `PhishGuard: ${f.label.toUpperCase()} link - ${f.reasons.join("; ")}`;
        });
      });
      sendResponse(res);
    });
  }

  chrome.runtime.onMessage.addListener((msg, sender, sendResponse) => {
    if (msg.type === "SCAN_LINKS") { scanLinks(sendResponse); return true; }
    if (msg.type === "RESCAN" && location.href !== lastCheckedUrl) {
      recheckedForPassword = false;
      guardAllowed = false;
      setTimeout(runCheck, 1500);   // give the new view a moment to render
    }
    if (msg.type === "HIDE_BANNER") { guardAllowed = true; removeBanner(); removeGuard(); }
  });

  runCheck();
  observer.observe(document.documentElement, { childList: true, subtree: true });
})();
