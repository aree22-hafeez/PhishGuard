"""
PhishGuard - feature extraction.

The SAME functions are used for training (ml/train.py) and for live
detection (server/app.py), so the model always sees features computed
in exactly the same way.

  * URL features  -> computed here in Python from the URL string.
  * Page features -> computed by the Chrome extension (content.js) from the
                     open page, and taken from the matching PhiUSIIL columns
                     during training.
"""

import ipaddress
import math
import re
from urllib.parse import urlsplit

# Two-part public suffixes and free hosting providers.  For these, the
# "registered domain" is one label longer (e.g. evil.github.io, bbc.co.uk).
MULTI_PART_SUFFIXES = {
    "co.uk", "org.uk", "ac.uk", "gov.uk", "ltd.uk", "plc.uk",
    "com.pk", "edu.pk", "gov.pk", "org.pk", "net.pk", "web.pk",
    "com.au", "net.au", "org.au", "edu.au", "gov.au",
    "co.in", "net.in", "org.in", "ac.in", "gov.in",
    "co.jp", "ne.jp", "or.jp", "ac.jp",
    "com.br", "com.cn", "com.hk", "com.tw", "com.sg", "com.my",
    "co.za", "co.nz", "co.kr", "com.tr", "com.sa", "com.mx", "com.ar",
    "com.ng", "com.eg", "com.bd", "co.id", "com.vn", "com.ph",
}

GENERIC_SECOND_LEVEL = {"com", "co", "org", "net", "edu", "gov", "ac", "or", "ne", "go", "gob", "mil", "nic"}

FREE_HOSTING_SUFFIXES = {
    "github.io", "gitlab.io", "blogspot.com", "wordpress.com", "weebly.com",
    "wixsite.com", "000webhostapp.com", "firebaseapp.com", "web.app",
    "netlify.app", "vercel.app", "pages.dev", "herokuapp.com", "glitch.me",
    "repl.co", "square.site", "godaddysites.com", "webflow.io",
    "sites.google.com", "azurewebsites.net", "appspot.com", "ngrok.io",
    "ngrok-free.app", "duckdns.org", "r2.dev", "workers.dev",
}

SUSPICIOUS_WORDS = [
    "login", "log-in", "signin", "sign-in", "verify", "verification",
    "account", "update", "secure", "security", "banking", "confirm",
    "password", "passwd", "credential", "wallet", "unlock", "suspend",
    "webscr", "billing", "invoice", "recover", "authenticate", "validate",
]

# Free / cheap TLDs that are heavily abused for phishing.
SUSPICIOUS_TLDS = {
    "tk", "ml", "ga", "cf", "gq", "xyz", "top", "work", "click", "link",
    "zip", "mov", "rest", "country", "kim", "loan", "men", "date", "racing",
    "review", "stream", "download", "cam", "buzz", "monster", "icu", "cyou",
    "sbs", "cfd", "lol", "quest", "support", "live",
}

# Features the MODEL uses from the URL: only the scheme and the REGISTERED
# domain (e.g. "google.com" for "accounts.google.com").
# Reason (found while building the project): in PhiUSIIL every legitimate URL
# is a bare home page on "www." ("https://www.site.com"), while phishing URLs
# have paths and other subdomains.  A model that sees the path or the
# subdomains learns that shortcut and flags normal pages such as
# accounts.google.com or github.com/login.  Those signals are handled by the
# rule checks instead (see core/rules.py).
URL_FEATURES = [
    "domain_length",
    "num_hyphens_domain",
    "num_digits_domain",
    "digit_ratio_domain",
    "domain_entropy",
    "suspicious_words_domain",
    "tld_length",
    "suspicious_tld",
    "is_free_hosting",
    "has_ip",
    "has_port",
    "has_punycode",
    "is_https",
]

# Subdomain measurements: used by the rules and the bias experiment only.
HOST_FEATURES = ["host_length", "num_subdomains", "num_dots_host", "num_hyphens_host", "num_digits_host",
                 "host_entropy"]

# Path measurements: used by the rules and the bias experiment only.
PATH_FEATURES = ["url_length", "path_length", "query_length", "num_query_params", "path_depth",
                 "special_char_count", "digit_ratio_url", "has_at", "has_double_slash", "suspicious_word_count"]

EXTRA_URL_FEATURES = HOST_FEATURES + PATH_FEATURES

# Page features: name used in the API -> matching PhiUSIIL column.
PAGE_FEATURE_COLUMNS = {
    "has_password_field": "HasPasswordField",
    "has_external_form_submit": "HasExternalFormSubmit",
    "has_hidden_fields": "HasHiddenFields",
    "has_submit_button": "HasSubmitButton",
    "num_iframes": "NoOfiFrame",
    "num_external_refs": "NoOfExternalRef",
    "num_self_refs": "NoOfSelfRef",
    "num_empty_refs": "NoOfEmptyRef",
    "has_title": "HasTitle",
    "has_favicon": "HasFavicon",
    "has_description": "HasDescription",
    "has_copyright": "HasCopyrightInfo",
    "has_social_links": "HasSocialNet",
    "num_images": "NoOfImage",
    "num_css": "NoOfCSS",
    "num_js": "NoOfJS",
    "mentions_bank": "Bank",
    "mentions_pay": "Pay",
    "mentions_crypto": "Crypto",
}
PAGE_FEATURES = list(PAGE_FEATURE_COLUMNS.keys())

# Derived from the page counts above.
DERIVED_PAGE_FEATURES = ["external_ref_ratio", "self_ref_ratio"]

ALL_FEATURES = URL_FEATURES + PAGE_FEATURES + DERIVED_PAGE_FEATURES

# Upper limits used to clamp values sent by the browser, so a malicious
# page cannot push absurd numbers into the model.
PAGE_FEATURE_LIMITS = {
    "num_iframes": 500, "num_external_refs": 20000, "num_self_refs": 20000,
    "num_empty_refs": 20000, "num_images": 20000, "num_css": 2000,
    "num_js": 2000,
}


def normalize_url(url):
    """Lower-case scheme and host, drop the #fragment and a lone trailing '/'."""
    url = url.strip()
    if "://" not in url:
        url = "http://" + url
    parts = urlsplit(url)
    path = parts.path
    if path == "/":
        path = ""
    host = (parts.hostname or "").lower()
    netloc = host
    if parts.port:
        netloc += ":" + str(parts.port)
    if parts.username or "@" in parts.netloc:
        netloc = parts.netloc.lower()
    rebuilt = parts.scheme.lower() + "://" + netloc + path
    if parts.query:
        rebuilt += "?" + parts.query
    return rebuilt


def get_hostname(url):
    try:
        return (urlsplit(url if "://" in url else "http://" + url).hostname or "").lower()
    except ValueError:
        return ""


def is_ip_address(host):
    host = host.strip("[]")
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        pass
    # Hex / decimal encoded IPs such as 0x7f000001 or 3232235777
    return bool(re.fullmatch(r"(0x[0-9a-f]+|\d{8,10})", host))


def get_registered_domain(host):
    """'login.secure.paypal.co.uk' -> 'paypal.co.uk'; 'x.github.io' -> 'x.github.io'."""
    host = host.lower().strip(".")
    if not host or is_ip_address(host):
        return host
    labels = host.split(".")
    if len(labels) <= 2:
        return host
    for suffix in FREE_HOSTING_SUFFIXES | MULTI_PART_SUFFIXES:
        if host == suffix:
            return host
        if host.endswith("." + suffix):
            n = suffix.count(".") + 2
            return ".".join(labels[-n:])
    # Generic country second-level domains: google.com.gt, bbc.co.ke, uni.edu.ng ...
    if len(labels[-1]) == 2 and labels[-2] in GENERIC_SECOND_LEVEL:
        return ".".join(labels[-3:])
    return ".".join(labels[-2:])


def get_subdomain_labels(host):
    """Labels in front of the registered domain, ignoring a leading 'www'."""
    reg = get_registered_domain(host)
    if not reg or reg == host:
        return []
    sub = host[: -len(reg) - 1]
    labels = [x for x in sub.split(".") if x]
    if labels and labels[0] in ("www", "www1", "www2", "m"):
        labels = labels[1:]
    return labels


def is_free_hosting(host):
    return any(host == s or host.endswith("." + s) for s in FREE_HOSTING_SUFFIXES)


def shannon_entropy(text):
    if not text:
        return 0.0
    counts = {}
    for ch in text:
        counts[ch] = counts.get(ch, 0) + 1
    total = len(text)
    return -sum((c / total) * math.log2(c / total) for c in counts.values())


def url_features(url):
    """Return a dict with every feature in URL_FEATURES and EXTRA_URL_FEATURES."""
    url = normalize_url(url)
    try:
        parts = urlsplit(url)
        host = (parts.hostname or "").lower()
        port = parts.port
    except ValueError:
        parts = urlsplit("http://invalid")
        host, port = "", None

    # Compare without "www." so a site is not judged on whether it uses www.
    host_core = host[4:] if host.startswith("www.") else host
    url_core = url.replace("://www.", "://", 1)
    lower = url_core.lower()
    path = parts.path or ""
    query = parts.query or ""
    tld = host.rsplit(".", 1)[-1] if "." in host and not is_ip_address(host) else ""
    reg = get_registered_domain(host)
    after_scheme = url_core.split("://", 1)[-1]

    return {
        "url_length": len(url_core),
        "host_length": len(host_core),
        "path_length": len(path),
        "query_length": len(query),
        "num_subdomains": len(get_subdomain_labels(host)),
        "num_dots_host": host_core.count("."),
        "num_hyphens_host": host_core.count("-"),
        "num_digits_host": sum(ch.isdigit() for ch in host_core),
        "domain_length": len(reg),
        "num_hyphens_domain": reg.count("-"),
        "num_digits_domain": sum(ch.isdigit() for ch in reg),
        "digit_ratio_domain": round(sum(ch.isdigit() for ch in reg) / max(len(reg), 1), 4),
        "domain_entropy": round(shannon_entropy(reg), 4),
        "suspicious_words_domain": sum(reg.count(w) for w in SUSPICIOUS_WORDS),
        "tld_length": len(tld),
        "digit_ratio_url": round(sum(ch.isdigit() for ch in url_core) / max(len(url_core), 1), 4),
        "special_char_count": sum(after_scheme.count(c) for c in "=?&%~_+!*,;$@"),
        "num_query_params": len([p for p in query.split("&") if p]) if query else 0,
        "path_depth": len([p for p in path.split("/") if p]),
        "has_ip": int(is_ip_address(host)),
        "has_at": int("@" in after_scheme),
        "has_port": int(port is not None and port not in (80, 443)),
        "has_double_slash": int("//" in after_scheme),
        "has_punycode": int("xn--" in host),
        "is_https": int(parts.scheme == "https"),
        "suspicious_word_count": sum(lower.count(w) for w in SUSPICIOUS_WORDS),
        "suspicious_tld": int(tld in SUSPICIOUS_TLDS),
        "is_free_hosting": int(is_free_hosting(host)),
        "host_entropy": round(shannon_entropy(host_core), 4),
    }


def clean_page_features(raw):
    """Validate page features sent by the extension. Returns None if missing."""
    if not isinstance(raw, dict):
        return None
    clean = {}
    for name in PAGE_FEATURES:
        value = raw.get(name, 0)
        try:
            value = float(value)
        except (TypeError, ValueError):
            value = 0.0
        if math.isnan(value) or value < 0:
            value = 0.0
        if name.startswith("has_") or name.startswith("mentions_"):
            value = 1.0 if value >= 1 else 0.0
        else:
            value = min(value, PAGE_FEATURE_LIMITS.get(name, 20000))
        clean[name] = value
    # Used only by the rule checks, not by the model.
    try:
        clean["num_hidden_iframes"] = min(max(float(raw.get("num_hidden_iframes", 0)), 0.0), 500.0)
    except (TypeError, ValueError):
        clean["num_hidden_iframes"] = 0.0
    # Brand text shown on the page (title, main heading, logo alt text) and the
    # host the favicon is loaded from - used by the impersonation check.
    text = raw.get("page_brand_text", "")
    clean["page_brand_text"] = text[:400].lower() if isinstance(text, str) else ""
    fav = raw.get("favicon_host", "")
    fav = fav.lower().strip() if isinstance(fav, str) else ""
    clean["favicon_host"] = fav if re.fullmatch(r"[a-z0-9.-]{1,253}", fav) else ""
    return clean


def add_derived_features(row):
    ext = row["num_external_refs"]
    own = row["num_self_refs"]
    empty = row["num_empty_refs"]
    total = ext + own + empty
    row["external_ref_ratio"] = round(ext / total, 4) if total else 0.0
    row["self_ref_ratio"] = round(own / total, 4) if total else 0.0
    return row


def build_feature_row(url, page):
    """Full feature dict (URL + page) in the order of ALL_FEATURES."""
    row = url_features(url)
    row.update(page)
    add_derived_features(row)
    return row
