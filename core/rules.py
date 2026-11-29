"""
PhishGuard - rule-based security checks.

These checks run next to the ML model:
  * look-alike / typosquatted domains of popular brands
  * WHOIS domain age (cached, with a time limit)
  * a few strong signals that are almost never seen on real sites
"""

import re
import threading
import time
from concurrent.futures import ThreadPoolExecutor, TimeoutError as FutureTimeout
from datetime import datetime, timezone

from core.features import (
    SUSPICIOUS_TLDS, SUSPICIOUS_WORDS, get_registered_domain, get_subdomain_labels, is_free_hosting,
    is_ip_address,
)

# brand keyword -> official registered domains of that brand
BRANDS = {
    "google": ["google.com", "google.com.pk", "youtube.com", "gmail.com", "googleusercontent.com", "gstatic.com", "googleapis.com"],
    "gmail": ["gmail.com", "google.com"],
    "youtube": ["youtube.com", "youtu.be"],
    "facebook": ["facebook.com", "fb.com", "fbcdn.net", "messenger.com", "facebook.net"],
    "instagram": ["instagram.com", "cdninstagram.com"],
    "whatsapp": ["whatsapp.com", "whatsapp.net"],
    "microsoft": ["microsoft.com", "live.com", "office.com", "microsoftonline.com", "outlook.com", "bing.com", "msn.com", "sharepoint.com", "msauth.net", "msftauth.net", "live.net", "microsoftonline-p.com"],
    "outlook": ["outlook.com", "live.com", "office.com", "microsoft.com"],
    "office365": ["office.com", "microsoft.com", "microsoftonline.com"],
    "onedrive": ["live.com", "microsoft.com", "onedrive.com"],
    "apple": ["apple.com", "icloud.com", "cdn-apple.com", "apple-cloudkit.com"],
    "icloud": ["icloud.com", "apple.com"],
    "amazon": ["amazon.com", "amazon.co.uk", "amazon.in", "amazon.de", "amazonaws.com", "aws.amazon.com", "media-amazon.com", "ssl-images-amazon.com"],
    "netflix": ["netflix.com", "nflxext.com", "nflximg.net"],
    "paypal": ["paypal.com", "paypal.me", "paypalobjects.com"],
    "linkedin": ["linkedin.com", "licdn.com"],
    "twitter": ["twitter.com", "x.com", "t.co", "twimg.com"],
    "yahoo": ["yahoo.com", "yimg.com"],
    "dropbox": ["dropbox.com", "dropboxstatic.com"],
    "adobe": ["adobe.com"],
    "docusign": ["docusign.com", "docusign.net"],
    "binance": ["binance.com"],
    "coinbase": ["coinbase.com"],
    "metamask": ["metamask.io"],
    "steam": ["steampowered.com", "steamcommunity.com"],
    "dhl": ["dhl.com"],
    "fedex": ["fedex.com"],
    "chase": ["chase.com"],
    "wellsfargo": ["wellsfargo.com"],
    "bankofamerica": ["bankofamerica.com"],
    "hbl": ["hbl.com"],
    "meezanbank": ["meezanbank.com"],
    "easypaisa": ["easypaisa.com.pk"],
    "jazzcash": ["jazzcash.com.pk"],
    "daraz": ["daraz.pk", "daraz.com"],
}

# How each brand is written on a page (for the impersonation check)
BRAND_PHRASES = {
    "google": ["Google"], "gmail": ["Gmail"], "youtube": ["YouTube"], "facebook": ["Facebook"],
    "instagram": ["Instagram"], "whatsapp": ["WhatsApp"], "microsoft": ["Microsoft"],
    "outlook": ["Outlook"], "office365": ["Office 365", "Microsoft 365"], "onedrive": ["OneDrive"],
    "apple": ["Apple ID", "Apple Account"], "icloud": ["iCloud"], "amazon": ["Amazon"],
    "netflix": ["Netflix"], "paypal": ["PayPal"], "linkedin": ["LinkedIn"], "twitter": ["Twitter"],
    "yahoo": ["Yahoo"], "dropbox": ["Dropbox"], "adobe": ["Adobe"], "docusign": ["DocuSign"],
    "binance": ["Binance"], "coinbase": ["Coinbase"], "metamask": ["MetaMask"], "steam": ["Steam"],
    "dhl": ["DHL"], "fedex": ["FedEx"], "chase": ["Chase Bank", "Chase Online"],
    "wellsfargo": ["Wells Fargo"], "bankofamerica": ["Bank of America"], "hbl": ["HBL", "Habib Bank"],
    "meezanbank": ["Meezan Bank"], "easypaisa": ["Easypaisa"], "jazzcash": ["JazzCash"], "daraz": ["Daraz"],
}

# Lookalike characters used in typosquatting ("paypa1", "rnicrosoft", ...)
HOMOGLYPHS = [("rn", "m"), ("vv", "w"), ("0", "o"), ("1", "l"), ("3", "e"), ("5", "s"), ("@", "a"), ("$", "s")]

# Domain-age thresholds (days)
VERY_NEW_DOMAIN_DAYS = 30
NEW_DOMAIN_DAYS = 180


def levenshtein(a, b):
    if a == b:
        return 0
    if len(a) < len(b):
        a, b = b, a
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        cur = [i]
        for j, cb in enumerate(b, 1):
            cur.append(min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + (ca != cb)))
        prev = cur
    return prev[-1]


def unglyph(text):
    for fake, real in HOMOGLYPHS:
        text = text.replace(fake, real)
    return text


def is_official_domain(reg_domain, brand):
    return any(reg_domain == d or reg_domain.endswith("." + d) for d in BRANDS[brand])


def check_lookalike(host, path=""):
    """
    Returns (kind, brand, strength) or (None, None, None).
      typosquat        - misspelling of a brand (paypa1.com, rnicrosoft.com)  -> strong
      brand_in_domain  - brand + other words (paypal-secure.com)             -> strong if
                         combined with login-type words / bad TLD / free host, else weak
      brand_in_subdomain - paypal.com.verify-account.xyz                    -> strong
      brand_in_path    - evil.com/paypal/...                                -> strong if the
                         URL also has login-type words, else weak
    """
    host = host.lower()
    reg = host if is_ip_address(host) else get_registered_domain(host)
    for brand in BRANDS:
        if is_official_domain(reg, brand):
            return None, None, None

    name, _, suffix = reg.partition(".")
    tld = reg.rsplit(".", 1)[-1]
    plain = unglyph(name)
    tokens = [t for t in re.split(r"[-_\d]+", plain) if t]
    risky_host = (any(w in host for w in SUSPICIOUS_WORDS) or tld in SUSPICIOUS_TLDS or is_free_hosting(host))

    for brand in BRANDS:
        # Same name under a normal country/other TLD (google.de, amazon.co.uk) is the brand itself
        if name == brand:
            if tld in SUSPICIOUS_TLDS:
                return "brand_in_domain", brand, "strong"
            return None, None, None
        if len(brand) < 4:
            continue
        # look-alike letters: paypa1, rnicrosoft, g00gle
        if plain == brand or (brand in tokens and name != plain):
            return "typosquat", brand, "strong"
        # one-letter typo of a longer brand: gooogle, amaz0n, linkedln
        if len(brand) >= 6 and plain[0] == brand[0] and levenshtein(plain, brand) == 1:
            return "typosquat", brand, "strong"
        if brand in tokens and len(tokens) > 1:
            return "brand_in_domain", brand, "strong" if risky_host else "weak"

    sub = ".".join(get_subdomain_labels(host)) if not is_ip_address(host) else ""
    sub_tokens = [t for t in re.split(r"[-_.\d]+", unglyph(sub)) if t]
    path_tokens = [t for t in re.split(r"[^a-z]+", path.lower()) if t]
    url_risky = any(w in (host + path).lower() for w in SUSPICIOUS_WORDS)
    for brand in BRANDS:
        if len(brand) < 4:
            continue
        if brand in sub_tokens:
            return "brand_in_subdomain", brand, "strong"
        if brand in path_tokens:
            return "brand_in_path", brand, "strong" if url_risky or is_ip_address(host) else "weak"
    return None, None, None


def rdap_creation_date(data):
    """Registration date from an RDAP (JSON over HTTPS) answer, or None."""
    for event in data.get("events", []) if isinstance(data, dict) else []:
        if event.get("eventAction") == "registration" and event.get("eventDate"):
            text = event["eventDate"].replace("Z", "+00:00")
            try:
                created = datetime.fromisoformat(text)
            except ValueError:
                return None
            return created if created.tzinfo else created.replace(tzinfo=timezone.utc)
    return None


class WhoisChecker:
    """Domain-age lookup: RDAP over HTTPS first (works where port 43 is blocked),
    then classic WHOIS.  In-memory cache and a hard time limit."""

    def __init__(self, ttl_seconds=24 * 3600, timeout_seconds=4.0):
        self.ttl = ttl_seconds
        self.timeout = timeout_seconds
        self.cache = {}
        self.lock = threading.Lock()
        self.pool = ThreadPoolExecutor(max_workers=4)
        try:
            import whois  # python-whois
            self.whois = whois
        except ImportError:
            self.whois = None

    def _lookup(self, domain):
        created = None
        try:
            import requests
            resp = requests.get(f"https://rdap.org/domain/{domain}", timeout=self.timeout - 0.5,
                                headers={"Accept": "application/rdap+json"})
            if resp.ok:
                created = rdap_creation_date(resp.json())
        except Exception:
            created = None
        if created is not None:
            return (datetime.now(timezone.utc) - created).days
        if self.whois is None:
            return None
        data = self.whois.whois(domain)
        created = data.creation_date
        if isinstance(created, list):
            created = [c for c in created if isinstance(c, datetime)]
            created = min(created) if created else None
        if not isinstance(created, datetime):
            return None
        if created.tzinfo is None:
            created = created.replace(tzinfo=timezone.utc)
        return (datetime.now(timezone.utc) - created).days

    def domain_age_days(self, domain):
        """Age in days, or None if unknown. Never blocks longer than the timeout."""
        if not domain or is_ip_address(domain):
            return None
        now = time.time()
        with self.lock:
            hit = self.cache.get(domain)
            if hit and now - hit[1] < self.ttl:
                return hit[0]
        try:
            age = self.pool.submit(self._lookup, domain).result(timeout=self.timeout)
        except FutureTimeout:
            return None  # do not cache timeouts, try again next time
        except Exception:
            age = None
        with self.lock:
            self.cache[domain] = (age, now)
        return age


LOCAL_IP = re.compile(r"^(127\.|10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.)")


def is_local_ip(host):
    """Loopback / home-network addresses (same check as extension/rules.js)."""
    return bool(LOCAL_IP.match(host))


def check_impersonation(reg_domain, page):
    """
    The page presents itself as a brand (title / heading / logo text, or the
    brand's own icon file) but is not on that brand's domain.
    Returns (strength, message) items.
    """
    found = []
    if not page:
        return found
    asks_secret = page.get("has_password_field", 0) >= 1
    text = page.get("page_brand_text", "")
    for brand, phrases in BRAND_PHRASES.items():
        if is_official_domain(reg_domain, brand):
            continue
        if any(re.search(r"\b" + re.escape(ph.lower()) + r"\b", text) for ph in phrases):
            name = phrases[0]
            if asks_secret:
                found.append(("strong", f"Page presents itself as {name} and asks for a password, "
                                        f"but it is not on {name}'s website"))
            else:
                found.append(("weak", f"Page mentions {name} in its title or logo but is not on {name}'s website"))
            break
    fav = page.get("favicon_host", "")
    if fav:
        fav_reg = get_registered_domain(fav)
        for brand in BRANDS:
            if is_official_domain(fav_reg, brand) and not is_official_domain(reg_domain, brand):
                found.append(("strong", f"Page loads its icon directly from {BRAND_PHRASES[brand][0]}'s website ({fav_reg}), "
                                        "a common trick in copied phishing pages"))
                break
    return found


def rule_checks(url_feats, page, host, path, domain_age):
    """
    Returns a list of (strength, message). strength is "strong" or "weak".
    """
    found = []

    kind, brand, strength = check_lookalike(host, path)
    if kind == "typosquat":
        found.append((strength, f"Domain looks like a misspelling of '{brand}' but is not its official website"))
    elif kind:
        found.append((strength, f"Uses the brand name '{brand}' but is not hosted on {brand}'s official domain"))

    if url_feats["has_ip"]:
        if is_local_ip(host):
            found.append(("weak", "Uses a local network IP address instead of a domain name"))
        else:
            found.append(("strong", "Uses a raw IP address instead of a domain name"))
    if url_feats["has_punycode"]:
        found.append(("strong", "Domain uses punycode (xn--), which can hide look-alike letters"))
    if url_feats["has_at"]:
        found.append(("weak", "URL contains '@', which can hide the real destination"))

    if domain_age is not None:
        if domain_age < VERY_NEW_DOMAIN_DAYS:
            found.append(("strong", f"Domain was registered only {domain_age} day(s) ago"))
        elif domain_age < NEW_DOMAIN_DAYS:
            found.append(("weak", f"Domain is fairly new ({domain_age} days old)"))

    if url_feats["num_subdomains"] >= 3:
        found.append(("weak", f"Unusually many subdomains ({url_feats['num_subdomains']})"))
    if url_feats["suspicious_tld"]:
        found.append(("weak", "Uses a top-level domain that is often abused for phishing"))
    if url_feats["is_free_hosting"]:
        found.append(("weak", "Hosted on a free hosting service, common for throwaway phishing pages"))
    if url_feats["url_length"] > 100:
        found.append(("weak", f"Very long URL ({url_feats['url_length']} characters)"))
    if url_feats["suspicious_word_count"] >= 2:
        found.append(("weak", "URL contains several words like 'login', 'verify' or 'secure'"))

    if page:
        found.extend(check_impersonation(get_registered_domain(host) if not is_ip_address(host) else host, page))
        if page["has_password_field"] and page["has_external_form_submit"]:
            found.append(("strong", "Password form sends your data to a different website"))
        if page["has_password_field"] and not url_feats["is_https"]:
            found.append(("strong", "Asks for a password over an insecure (HTTP) connection"))
        if page.get("num_hidden_iframes", 0) > 0:
            found.append(("weak", "Page contains hidden iframes"))
        total = page["num_external_refs"] + page["num_self_refs"] + page["num_empty_refs"]
        if total >= 5 and page["num_external_refs"] / total > 0.8:
            found.append(("weak", "Most links on the page point to other websites"))
        if total >= 5 and page["num_empty_refs"] / total > 0.5:
            found.append(("weak", "Most links on the page are empty or dead ('#')"))
    return found
