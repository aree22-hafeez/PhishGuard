// PhishGuard - shared helpers used by content.js, background.js and popup.js.
// Also contains the OFFLINE rule-based check used when the server is down.

(function (global) {
  const MULTI_PART_SUFFIXES = [
    "co.uk", "org.uk", "ac.uk", "gov.uk", "ltd.uk", "plc.uk",
    "com.pk", "edu.pk", "gov.pk", "org.pk", "net.pk", "web.pk",
    "com.au", "net.au", "org.au", "edu.au", "gov.au",
    "co.in", "net.in", "org.in", "ac.in", "gov.in",
    "co.jp", "ne.jp", "or.jp", "ac.jp",
    "com.br", "com.cn", "com.hk", "com.tw", "com.sg", "com.my",
    "co.za", "co.nz", "co.kr", "com.tr", "com.sa", "com.mx", "com.ar",
    "com.ng", "com.eg", "com.bd", "co.id", "com.vn", "com.ph"
  ];

  const GENERIC_SECOND_LEVEL = ["com", "co", "org", "net", "edu", "gov", "ac", "or", "ne", "go", "gob", "mil", "nic"];

  const FREE_HOSTING = [
    "github.io", "gitlab.io", "blogspot.com", "wordpress.com", "weebly.com",
    "wixsite.com", "000webhostapp.com", "firebaseapp.com", "web.app",
    "netlify.app", "vercel.app", "pages.dev", "herokuapp.com", "glitch.me",
    "repl.co", "square.site", "godaddysites.com", "webflow.io",
    "sites.google.com", "azurewebsites.net", "appspot.com", "ngrok.io",
    "ngrok-free.app", "duckdns.org", "r2.dev", "workers.dev"
  ];

  const SUSPICIOUS_WORDS = [
    "login", "log-in", "signin", "sign-in", "verify", "verification",
    "account", "update", "secure", "security", "banking", "confirm",
    "password", "passwd", "credential", "wallet", "unlock", "suspend",
    "webscr", "billing", "invoice", "recover", "authenticate", "validate"
  ];

  const SUSPICIOUS_TLDS = [
    "tk", "ml", "ga", "cf", "gq", "xyz", "top", "work", "click", "link",
    "zip", "mov", "rest", "country", "kim", "loan", "men", "date", "racing",
    "review", "stream", "download", "cam", "buzz", "monster", "icu", "cyou",
    "sbs", "cfd", "lol", "quest", "support", "live"
  ];

  const BRANDS = {
    google: ["google.com", "google.com.pk", "youtube.com", "gmail.com", "googleusercontent.com", "gstatic.com", "googleapis.com"],
    gmail: ["gmail.com", "google.com"],
    youtube: ["youtube.com", "youtu.be"],
    facebook: ["facebook.com", "fb.com", "fbcdn.net", "messenger.com", "facebook.net"],
    instagram: ["instagram.com", "cdninstagram.com"],
    whatsapp: ["whatsapp.com", "whatsapp.net"],
    microsoft: ["microsoft.com", "live.com", "office.com", "microsoftonline.com", "outlook.com", "bing.com", "msn.com", "sharepoint.com", "msauth.net", "msftauth.net", "live.net", "microsoftonline-p.com"],
    outlook: ["outlook.com", "live.com", "office.com", "microsoft.com"],
    office365: ["office.com", "microsoft.com", "microsoftonline.com"],
    onedrive: ["live.com", "microsoft.com", "onedrive.com"],
    apple: ["apple.com", "icloud.com", "cdn-apple.com", "apple-cloudkit.com"],
    icloud: ["icloud.com", "apple.com"],
    amazon: ["amazon.com", "amazon.co.uk", "amazon.in", "amazon.de", "amazonaws.com", "aws.amazon.com", "media-amazon.com", "ssl-images-amazon.com"],
    netflix: ["netflix.com", "nflxext.com", "nflximg.net"],
    paypal: ["paypal.com", "paypal.me", "paypalobjects.com"],
    linkedin: ["linkedin.com", "licdn.com"],
    twitter: ["twitter.com", "x.com", "t.co", "twimg.com"],
    yahoo: ["yahoo.com", "yimg.com"],
    dropbox: ["dropbox.com", "dropboxstatic.com"],
    adobe: ["adobe.com"],
    docusign: ["docusign.com", "docusign.net"],
    binance: ["binance.com"],
    coinbase: ["coinbase.com"],
    metamask: ["metamask.io"],
    steam: ["steampowered.com", "steamcommunity.com"],
    dhl: ["dhl.com"],
    fedex: ["fedex.com"],
    chase: ["chase.com"],
    wellsfargo: ["wellsfargo.com"],
    bankofamerica: ["bankofamerica.com"],
    hbl: ["hbl.com"],
    meezanbank: ["meezanbank.com"],
    easypaisa: ["easypaisa.com.pk"],
    jazzcash: ["jazzcash.com.pk"],
    daraz: ["daraz.pk", "daraz.com"]
  };

  // How each brand is written on a page (impersonation check) - same as core/rules.py
  const BRAND_PHRASES = {
    google: ["Google"],
    gmail: ["Gmail"],
    youtube: ["YouTube"],
    facebook: ["Facebook"],
    instagram: ["Instagram"],
    whatsapp: ["WhatsApp"],
    microsoft: ["Microsoft"],
    outlook: ["Outlook"],
    office365: ["Office 365", "Microsoft 365"],
    onedrive: ["OneDrive"],
    apple: ["Apple ID", "Apple Account"],
    icloud: ["iCloud"],
    amazon: ["Amazon"],
    netflix: ["Netflix"],
    paypal: ["PayPal"],
    linkedin: ["LinkedIn"],
    twitter: ["Twitter"],
    yahoo: ["Yahoo"],
    dropbox: ["Dropbox"],
    adobe: ["Adobe"],
    docusign: ["DocuSign"],
    binance: ["Binance"],
    coinbase: ["Coinbase"],
    metamask: ["MetaMask"],
    steam: ["Steam"],
    dhl: ["DHL"],
    fedex: ["FedEx"],
    chase: ["Chase Bank", "Chase Online"],
    wellsfargo: ["Wells Fargo"],
    bankofamerica: ["Bank of America"],
    hbl: ["HBL", "Habib Bank"],
    meezanbank: ["Meezan Bank"],
    easypaisa: ["Easypaisa"],
    jazzcash: ["JazzCash"],
    daraz: ["Daraz"]
  };

  const HOMOGLYPHS = [["rn", "m"], ["vv", "w"], ["0", "o"], ["1", "l"], ["3", "e"], ["5", "s"], ["@", "a"], ["$", "s"]];

  function isIp(host) {
    host = host.replace(/^\[|\]$/g, "");
    if (/^\d{1,3}(\.\d{1,3}){3}$/.test(host)) return true;
    if (host.includes(":")) return true;               // IPv6
    return /^(0x[0-9a-f]+|\d{8,10})$/i.test(host);    // hex / decimal encoded IP
  }

  function endsWithSuffix(host, suffix) {
    return host === suffix || host.endsWith("." + suffix);
  }

  function registeredDomain(host) {
    host = (host || "").toLowerCase().replace(/\.$/, "");
    if (!host || isIp(host)) return host;
    const labels = host.split(".");
    if (labels.length <= 2) return host;
    for (const suffix of FREE_HOSTING.concat(MULTI_PART_SUFFIXES)) {
      if (host === suffix) return host;
      if (host.endsWith("." + suffix)) {
        const n = suffix.split(".").length + 1;
        return labels.slice(-n).join(".");
      }
    }
    // Generic country second-level domains: google.com.gt, bbc.co.ke, uni.edu.ng ...
    if (labels[labels.length - 1].length === 2 && GENERIC_SECOND_LEVEL.includes(labels[labels.length - 2])) {
      return labels.slice(-3).join(".");
    }
    return labels.slice(-2).join(".");
  }

  function subdomainLabels(host) {
    const reg = registeredDomain(host);
    if (!reg || reg === host) return [];
    let labels = host.slice(0, -reg.length - 1).split(".").filter(Boolean);
    if (labels.length && ["www", "www1", "www2", "m"].includes(labels[0])) labels = labels.slice(1);
    return labels;
  }

  function isFreeHosting(host) {
    return FREE_HOSTING.some((s) => endsWithSuffix(host, s));
  }

  function levenshtein(a, b) {
    if (a === b) return 0;
    let prev = Array.from({ length: b.length + 1 }, (_, i) => i);
    for (let i = 1; i <= a.length; i++) {
      const cur = [i];
      for (let j = 1; j <= b.length; j++) {
        cur.push(Math.min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + (a[i - 1] === b[j - 1] ? 0 : 1)));
      }
      prev = cur;
    }
    return prev[b.length];
  }

  function unglyph(text) {
    for (const [fake, real] of HOMOGLYPHS) text = text.split(fake).join(real);
    return text;
  }

  function isOfficial(reg, brand) {
    return BRANDS[brand].some((d) => reg === d || reg.endsWith("." + d));
  }

  // Same logic as core/rules.py -> check_lookalike().  Returns {kind, brand, strength} or null.
  function checkLookalike(host, path) {
    host = host.toLowerCase();
    const reg = isIp(host) ? host : registeredDomain(host);
    for (const brand in BRANDS) if (isOfficial(reg, brand)) return null;

    const name = reg.split(".")[0];
    const tld = reg.split(".").pop();
    const plain = unglyph(name);
    const tokens = plain.split(/[-_\d]+/).filter(Boolean);
    const riskyHost = SUSPICIOUS_WORDS.some((w) => host.includes(w)) || SUSPICIOUS_TLDS.includes(tld) || isFreeHosting(host);

    for (const brand in BRANDS) {
      if (name === brand) {
        return SUSPICIOUS_TLDS.includes(tld) ? { kind: "brand_in_domain", brand, strength: "strong" } : null;
      }
      if (brand.length < 4) continue;
      if (plain === brand || (tokens.includes(brand) && name !== plain)) return { kind: "typosquat", brand, strength: "strong" };
      if (brand.length >= 6 && plain[0] === brand[0] && levenshtein(plain, brand) === 1) return { kind: "typosquat", brand, strength: "strong" };
      if (tokens.includes(brand) && tokens.length > 1) return { kind: "brand_in_domain", brand, strength: riskyHost ? "strong" : "weak" };
    }

    const sub = isIp(host) ? "" : subdomainLabels(host).join(".");
    const subTokens = unglyph(sub).split(/[-_.\d]+/).filter(Boolean);
    const p = (path || "").toLowerCase();
    const pathTokens = p.split(/[^a-z]+/).filter(Boolean);
    const urlRisky = SUSPICIOUS_WORDS.some((w) => (host + p).includes(w));
    for (const brand in BRANDS) {
      if (brand.length < 4) continue;
      if (subTokens.includes(brand)) return { kind: "brand_in_subdomain", brand, strength: "strong" };
      if (pathTokens.includes(brand)) return { kind: "brand_in_path", brand, strength: urlRisky || isIp(host) ? "strong" : "weak" };
    }
    return null;
  }

  function escapeRe(t) { return t.replace(/[.*+?^${}()|[\]\\]/g, "\\$&"); }

  // Same logic as core/rules.py -> check_impersonation(). Returns [[strength, message], ...]
  function checkImpersonation(regDomain, page) {
    const found = [];
    if (!page) return found;
    const asksSecret = page.has_password_field >= 1;
    const text = (page.page_brand_text || "").toLowerCase();
    for (const brand in BRAND_PHRASES) {
      if (isOfficial(regDomain, brand)) continue;
      const phrases = BRAND_PHRASES[brand];
      if (phrases.some((ph) => new RegExp("\\b" + escapeRe(ph.toLowerCase()) + "\\b").test(text))) {
        const name = phrases[0];
        if (asksSecret) found.push(["strong", `Page presents itself as ${name} and asks for a password, but it is not on ${name}'s website`]);
        else found.push(["weak", `Page mentions ${name} in its title or logo but is not on ${name}'s website`]);
        break;
      }
    }
    const fav = (page.favicon_host || "").toLowerCase();
    if (fav) {
      const favReg = registeredDomain(fav);
      for (const brand in BRANDS) {
        if (isOfficial(favReg, brand) && !isOfficial(regDomain, brand)) {
          found.push(["strong", `Page loads its icon directly from ${BRAND_PHRASES[brand][0]}'s website (${favReg}), a common trick in copied phishing pages`]);
          break;
        }
      }
    }
    return found;
  }

  // Offline rule-based check: used when the PhishGuard server is unreachable.
  function offlineCheck(url, page) {
    let u;
    try { u = new URL(url); } catch (e) { return { label: "unknown", reasons: ["Invalid URL"] }; }
    const host = u.hostname.toLowerCase();
    const tld = host.includes(".") ? host.split(".").pop() : "";
    const strong = [];
    const weak = [];

    const look = checkLookalike(host, u.pathname);
    if (look) {
      const list = look.strength === "strong" ? strong : weak;
      if (look.kind === "typosquat") list.push(`Domain looks like a misspelling of '${look.brand}' but is not its official website`);
      else list.push(`Uses the brand name '${look.brand}' but is not hosted on ${look.brand}'s official domain`);
    }
    if (isIp(host)) {
      if (/^(127\.|10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.)/.test(host)) weak.push("Uses a local network IP address instead of a domain name");
      else strong.push("Uses a raw IP address instead of a domain name");
    }
    if (host.includes("xn--")) strong.push("Domain uses punycode (xn--), which can hide look-alike letters");
    if (url.split("://")[1] && url.split("://")[1].includes("@")) weak.push("URL contains '@', which can hide the real destination");

    if (subdomainLabels(host).length >= 3) weak.push("Unusually many subdomains");
    if (SUSPICIOUS_TLDS.includes(tld)) weak.push("Uses a top-level domain that is often abused for phishing");
    if (isFreeHosting(host)) weak.push("Hosted on a free hosting service, common for throwaway phishing pages");
    if (url.length > 100) weak.push(`Very long URL (${url.length} characters)`);
    const lower = url.toLowerCase();
    const words = SUSPICIOUS_WORDS.reduce((n, w) => n + lower.split(w).length - 1, 0);
    if (words >= 2) weak.push("URL contains several words like 'login', 'verify' or 'secure'");

    if (page) {
      for (const [strength, msg] of checkImpersonation(isIp(host) ? host : registeredDomain(host), page)) {
        (strength === "strong" ? strong : weak).push(msg);
      }
      if (page.has_password_field && page.has_external_form_submit) strong.push("Password form sends your data to a different website");
      if (page.has_password_field && u.protocol !== "https:") strong.push("Asks for a password over an insecure (HTTP) connection");
      if (page.num_hidden_iframes > 0) weak.push("Page contains hidden iframes");
      const total = page.num_external_refs + page.num_self_refs + page.num_empty_refs;
      if (total >= 5 && page.num_external_refs / total > 0.8) weak.push("Most links on the page point to other websites");
      if (total >= 5 && page.num_empty_refs / total > 0.5) weak.push("Most links on the page are empty or dead ('#')");
    }

    let label = "safe";
    if (strong.length >= 2) label = "phishing";
    else if (strong.length === 1 || weak.length >= 2) label = "suspicious";
    return { label, reasons: strong.concat(weak) };
  }

  global.PG = { registeredDomain, subdomainLabels, isIp, isFreeHosting, checkLookalike, checkImpersonation, offlineCheck };
})(typeof self !== "undefined" ? self : window);
