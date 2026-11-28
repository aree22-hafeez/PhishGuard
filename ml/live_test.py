"""
PhishGuard - live end-to-end test on real legitimate websites (run on your laptop).

    python ml/live_test.py --top 100

Downloads real LEGITIMATE pages, computes the same page features as the
extension's content.js, and runs the full detector (ML model + rules + WHOIS),
exactly as in real browsing.  Two sets of pages:
  * home pages of Tranco sites ranked 10,001+ (not in the popular-site list)
  * the real inner pages in data/legit_deep_urls.txt (login pages, articles ...)
Every warning is a false alarm.  Only legitimate sites are fetched; this
script must NOT be pointed at phishing sites.
"""

import argparse
import json
import os
import sys
import time
from urllib.parse import urljoin, urlsplit

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

import pandas as pd
import requests
from bs4 import BeautifulSoup

from core.features import get_registered_domain
from server.detector import Detector

SOCIAL = ("facebook.com", "twitter.com", "x.com", "instagram.com", "linkedin.com", "youtube.com", "tiktok.com", "pinterest.com")


def same_site(link, base, here):
    try:
        u = urlsplit(urljoin(base, link))
    except ValueError:
        return None
    if u.scheme not in ("http", "https"):
        return None
    return get_registered_domain(u.hostname or "") == here


def page_features(html, url):
    """Python copy of collectPageFeatures() in extension/content.js."""
    soup = BeautifulSoup(html, "html.parser")
    here = get_registered_domain(urlsplit(url).hostname or "")
    own = ext = empty = 0
    for a in soup.find_all("a"):
        href = (a.get("href") or "").strip()
        if not href or href.startswith("#") or href.lower().startswith("javascript:"):
            empty += 1
            continue
        s = same_site(href, url, here)
        if s is True:
            own += 1
        elif s is False:
            ext += 1
    external_form = False
    for f in soup.find_all("form"):
        action = (f.get("action") or "").strip()
        if action.lower().startswith("mailto:") or (action and same_site(action, url, here) is False):
            external_form = True
    text = soup.get_text(" ").lower()
    low = html.lower()
    return {
        "has_password_field": int(bool(soup.select_one("input[type=password]"))),
        "has_external_form_submit": int(external_form),
        "has_hidden_fields": int(bool(soup.select_one("input[type=hidden]"))),
        "has_submit_button": int(bool(soup.select_one("button[type=submit], input[type=submit], form button:not([type])"))),
        "num_iframes": len(soup.find_all("iframe")),
        "num_hidden_iframes": 0,
        "num_external_refs": ext, "num_self_refs": own, "num_empty_refs": empty,
        "has_title": int(bool(soup.title and soup.title.get_text(strip=True))),
        "has_favicon": int(bool(soup.find("link", rel=lambda r: r and "icon" in [x.lower() for x in r]))),
        "has_description": int(bool(soup.find("meta", attrs={"name": lambda n: n and n.lower() == "description"}))),
        "has_copyright": int("©" in text or "copyright" in text),
        "has_social_links": int(any(any(s in (a.get("href") or "") for s in SOCIAL) for a in soup.find_all("a"))),
        "num_images": len(soup.find_all("img")),
        "num_css": len(soup.find_all("link", rel=lambda r: r and "stylesheet" in r)) + len(soup.find_all("style")),
        "num_js": len(soup.find_all("script")),
        "mentions_bank": int("bank" in low), "mentions_pay": int("pay" in low), "mentions_crypto": int("crypto" in low),
    }


def check_pages(det, pages, headers):
    rows = []
    for group, url in pages:
        try:
            resp = requests.get(url, headers=headers, timeout=10)
            final_url = resp.url
            feats = page_features(resp.text, final_url)
        except Exception as e:
            print(f"  could not fetch {url[:60]} ({type(e).__name__})")
            continue
        t = time.perf_counter()
        r = det.check(final_url, feats)
        rows.append({"group": group, "url": final_url, "label": r["label"],
                     "prob": r["phishing_probability"], "domain_age_days": r["domain_age_days"],
                     "ms": (time.perf_counter() - t) * 1000, "reasons": " | ".join(r["reasons"])})
        print(f"  {r['label']:10s} p={r['phishing_probability']}  {final_url[:70]}")
    return pd.DataFrame(rows)


def summarise(df):
    return {
        "pages_tested": int(len(df)),
        "labels": {k: int(v) for k, v in df["label"].value_counts().items()},
        "false_alarm_rate_phishing": float((df["label"] == "phishing").mean()),
        "false_alarm_rate_any_warning": float((df["label"] != "safe").mean()),
        "model_alone_flagged": float((df["prob"] >= 0.5).mean()),
        "avg_check_ms_including_whois": float(df["ms"].mean()),
    }


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--tranco", default=os.path.join(ROOT, "data", "top-1m.csv"))
    ap.add_argument("--top", type=int, default=100, help="how many Tranco home pages (ranks 10,001+)")
    args = ap.parse_args()

    det = Detector(use_whois=True)
    headers = {"User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
                             "(KHTML, like Gecko) Chrome/131.0 Safari/537.36"}
    sites = pd.read_csv(args.tranco, header=None, names=["rank", "domain"], skiprows=10000, nrows=args.top)
    inner = [l.strip() for l in open(os.path.join(ROOT, "data", "legit_deep_urls.txt"), encoding="utf-8")
             if l.strip() and not l.startswith("#")]
    pages = [("tranco_home_pages", f"https://{d}/") for d in sites["domain"]] + [("real_inner_pages", u) for u in inner]

    print(f"Fetching {len(pages)} legitimate pages (this needs internet and takes a while) ...")
    out = check_pages(det, pages, headers)
    summary = {g: summarise(out[out["group"] == g]) for g in out["group"].unique()}
    print(json.dumps(summary, indent=2))

    os.makedirs(os.path.join(ROOT, "results"), exist_ok=True)
    out.to_csv(os.path.join(ROOT, "results", "live_test_details.csv"), index=False)
    with open(os.path.join(ROOT, "results", "live_test_results.json"), "w") as f:
        json.dump(summary, f, indent=2)
    print("Saved results/live_test_results.json and results/live_test_details.csv")


if __name__ == "__main__":
    main()
