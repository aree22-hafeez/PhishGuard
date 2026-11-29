"""
PhishGuard - detector: combines the ML model with the rule-based checks
and produces the final label (safe / suspicious / phishing) with reasons.
"""

import json
import os
import time
from urllib.parse import urlsplit

import joblib
import pandas as pd

from core.features import (
    ALL_FEATURES, URL_FEATURES, build_feature_row, clean_page_features,
    get_hostname, get_registered_domain, normalize_url, url_features,
)
from core.rules import WhoisChecker, rule_checks

MODEL_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "models")

# Decision thresholds on the model's phishing probability
PHISHING_PROB = 0.85
SUSPICIOUS_PROB = 0.50
OLD_DOMAIN_DAYS = 365   # most phishing domains are days or weeks old

# Short human names for every model feature (used by the explanation chart)
FEATURE_LABELS = {
    "domain_length": "Domain name length", "num_hyphens_domain": "Hyphens in domain",
    "num_digits_domain": "Digits in domain", "digit_ratio_domain": "Share of digits in domain",
    "domain_entropy": "Randomness of domain name", "suspicious_words_domain": "Login-type words in domain",
    "tld_length": "Length of domain ending", "suspicious_tld": "Abused domain ending (.xyz, .top ...)",
    "is_free_hosting": "Free hosting service", "has_ip": "IP address instead of name",
    "has_port": "Unusual port", "has_punycode": "Punycode domain", "is_https": "HTTPS connection",
    "has_password_field": "Password field", "has_external_form_submit": "Form sends data to another site",
    "has_hidden_fields": "Hidden form fields", "has_submit_button": "Submit button", "num_iframes": "Iframes",
    "num_external_refs": "Links to other websites", "num_self_refs": "Links to the same website",
    "num_empty_refs": "Empty links (#)", "has_title": "Page title", "has_favicon": "Site icon (favicon)",
    "has_description": "Description meta tag", "has_copyright": "Copyright notice",
    "has_social_links": "Social media links", "num_images": "Images", "num_css": "Style sheets",
    "num_js": "Scripts", "mentions_bank": "Mentions 'bank'", "mentions_pay": "Mentions 'pay'",
    "mentions_crypto": "Mentions 'crypto'", "external_ref_ratio": "Share of external links",
    "self_ref_ratio": "Share of same-site links",
}

# Plain-English explanation for a feature that looks "phishing-like"
FEATURE_TEXT = {
    "domain_length": ("high", "The domain name is unusually long"),
    "num_hyphens_domain": ("high", "The domain name contains several hyphens"),
    "num_digits_domain": ("high", "The domain name contains digits"),
    "digit_ratio_domain": ("high", "A large share of the domain name is digits"),
    "domain_entropy": ("high", "The domain name has an unusual mix of characters"),
    "suspicious_words_domain": ("high", "The domain name contains words like 'login' or 'secure'"),
    "is_https": ("low", "The connection is not HTTPS"),
    "has_title": ("low", "The page has no title"),
    "has_favicon": ("low", "The page has no favicon (site icon)"),
    "has_description": ("low", "The page has no description meta tag"),
    "has_copyright": ("low", "The page shows no copyright information"),
    "has_social_links": ("low", "The page has no links to social media"),
    "num_self_refs": ("low", "Very few links point back to the site itself"),
    "self_ref_ratio": ("low", "Few of the page's links stay on the same site"),
    "num_images": ("low", "The page has very few images"),
    "num_css": ("low", "The page loads very few style sheets"),
    "num_js": ("low", "The page loads very few scripts"),
    "num_external_refs": ("low", "The page has almost no links at all"),
    "external_ref_ratio": ("high", "Most links point to other websites"),
    "num_empty_refs": ("high", "Many links on the page are empty ('#')"),
    "has_external_form_submit": ("high", "A form sends data to another website"),
}


def _load(name):
    path = os.path.join(MODEL_DIR, name)
    return joblib.load(path) if os.path.exists(path) else None


def _load_list(name):
    path = os.path.join(MODEL_DIR, name)
    if not os.path.exists(path):
        return set()
    with open(path, encoding="utf-8") as f:
        return {line.strip() for line in f if line.strip()}


class Detector:
    def __init__(self, use_whois=True, use_popular_list=True, feed=None):
        self.full = _load("phishguard_model.joblib")      # URL + page features
        self.url_only = _load("phishguard_url_model.joblib")  # URL features only
        meta_path = os.path.join(MODEL_DIR, "model_info.json")
        self.info = {}
        if os.path.exists(meta_path):
            with open(meta_path, encoding="utf-8") as f:
                self.info = json.load(f)
        self.whois = WhoisChecker() if use_whois else None
        self.popular = _load_list("popular_domains.txt") if use_popular_list else set()
        # hosts of popular sites that were abused for phishing (docs.google.com, bit.ly ...)
        self.untrusted_hosts = _load_list("untrusted_hosts.txt")
        self.feed = feed   # live threat feed (server/threat_feed.py), optional

    @property
    def model_name(self):
        return self.full["name"] if self.full else "none (rules only)"

    def _predict(self, bundle, row):
        X = pd.DataFrame([{f: row[f] for f in bundle["features"]}])
        return float(bundle["model"].predict_proba(X)[0][1])

    def _explain(self, bundle, row, limit=3):
        """Pick the most important features whose value looks like a phishing page."""
        stats = bundle.get("stats", {})
        reasons = []
        for feat in bundle.get("ranked_features", []):
            if feat not in FEATURE_TEXT or feat not in stats or feat not in row:
                continue
            direction, text = FEATURE_TEXT[feat]
            legit, phish = stats[feat]["legit_mean"], stats[feat]["phish_mean"]
            value = row[feat]
            # only explain with a feature if the value is at least as extreme as
            # the average phishing page, so the explanation is not overstated
            if text in reasons:
                continue
            if direction == "high" and phish > legit and value >= phish and value > 0:
                reasons.append(text)
            elif direction == "low" and phish < legit and value <= phish:
                reasons.append(text)
            if len(reasons) >= limit:
                break
        return reasons

    def contributions(self, bundle, row, top=6):
        """Explainable AI: how much each feature pushes this page towards
        'phishing'. Each feature is replaced, one at a time, by its typical
        value on legitimate pages; the change in the model's score is that
        feature's contribution (positive = makes the page look more like phishing)."""
        stats = bundle.get("stats", {})
        feats = bundle["features"]
        base = {f: row[f] for f in feats}
        rows = [base]
        for f in feats:
            typical = stats.get(f, {}).get("legit_mean", base[f])
            if f.startswith(("has_", "is_", "mentions_", "suspicious_tld")):
                typical = round(typical)
            rows.append(dict(base, **{f: typical}))
        probs = bundle["model"].predict_proba(pd.DataFrame(rows))[:, 1]
        out = []
        for i, f in enumerate(feats, start=1):
            impact = float(probs[0] - probs[i])
            if abs(impact) >= 0.005:
                out.append({"feature": f, "label": FEATURE_LABELS.get(f, f), "value": round(float(base[f]), 3),
                            "impact": round(impact, 4)})
        out.sort(key=lambda x: -abs(x["impact"]))
        return out[:top]

    def check(self, url, raw_page=None, use_whois=True, explain=True):
        start = time.perf_counter()
        url = normalize_url(url)
        host = get_hostname(url)
        path = urlsplit(url).path
        reg_domain = get_registered_domain(host)

        page = clean_page_features(raw_page)
        feats = url_features(url)

        # 1) Machine learning model
        prob, used = None, None
        if page is not None and self.full:
            row = build_feature_row(url, page)
            prob, used = self._predict(self.full, row), self.full
        elif self.url_only:
            row = dict(feats)
            prob, used = self._predict(self.url_only, row), self.url_only

        # 2) Popular-site list (Tranco top 10k, minus hosts abused for phishing)
        bare_host = host[4:] if host.startswith("www.") else host
        popular = reg_domain in self.popular and not any(
            bare_host == h or bare_host.endswith("." + h) for h in self.untrusted_hosts)

        # Live threat feed (known, already reported phishing)
        feed_hit = self.feed.lookup(url, self.popular) if self.feed else None

        # 3) Rule-based checks (domain age + look-alike + strong signals).
        #    Domain age is not needed for popular sites, so it is skipped (faster).
        age = None
        if self.whois and use_whois and not popular:
            age = self.whois.domain_age_days(reg_domain)
        rules = rule_checks(feats, page, host, path, age)
        strong = [m for s, m in rules if s == "strong"]
        weak = [m for s, m in rules if s == "weak"]
        if feed_hit == "url":
            strong.insert(0, "Listed as an active phishing site by OpenPhish (live threat feed)")
        elif feed_hit == "host":
            strong.insert(0, "Other pages of this website are listed as phishing by OpenPhish (live threat feed)")

        # 4) Final decision
        #    An old, established domain with no strong rule hit is never called
        #    "phishing" by the model alone - it is shown as "suspicious" instead.
        #    This limits false alarms on real sites whose pages look unusual.
        #    Weak signals alone (long URL, login words ...) are normal on old, real
        #    sites such as accounts.google.com, so they only warn on newer domains.
        #    On a very popular site (Tranco top list) the model alone never raises
        #    a warning; only strong rule hits do, and at most as "suspicious".
        p = prob if prob is not None else 0.0
        old_domain = age is not None and age >= OLD_DOMAIN_DAYS
        if feed_hit == "url":
            label = "phishing"   # known phishing: no model needed
        elif popular:
            label = "suspicious" if strong else "safe"
        elif (p >= PHISHING_PROB and not old_domain) or (p >= SUSPICIOUS_PROB and strong) or len(strong) >= 2:
            label = "phishing"
        elif p >= SUSPICIOUS_PROB or strong or (len(weak) >= 2 and not old_domain):
            label = "suspicious"
        else:
            label = "safe"

        reasons = strong + weak if (label != "safe" or not popular) else []
        if popular:
            reasons.append("Well-known popular website (Tranco top list)")
        elif label == "safe" and old_domain:
            reasons.append(f"Established domain, registered about {age // 365} year(s) ago")
        if used and p >= SUSPICIOUS_PROB and not popular:
            reasons.append(f"Machine learning model: {round(p * 100)}% likely to be phishing")
            reasons += self._explain(used, row)

        return {
            "url": url,
            "domain": reg_domain,
            "label": label,
            "phishing_probability": None if prob is None else round(prob, 4),
            "reasons": reasons,
            "model": used["name"] if used else None,
            "used_page_features": bool(page is not None and used is self.full and self.full),
            "domain_age_days": age,
            "popular_site": popular,
            "threat_feed": feed_hit,
            "explanation": self.contributions(used, row) if (used and explain) else [],
            "time_ms": round((time.perf_counter() - start) * 1000, 2),
        }
