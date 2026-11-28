"""
PhishGuard - builds the "popular domains" reputation list from Tranco.

    python ml/build_allowlist.py --tranco data/top-1m.csv --top 10000

Writes server/models/popular_domains.txt.  The detector does not let the ML
model alone raise a warning on these very popular, long-established sites
(strong rule hits are still reported).  Sites with Tranco rank above --top are
NOT in the list, so they are used for the false-alarm test.

Popular domains where anyone can publish content are not trusted:
  * a fixed list of hosting / file-sharing platforms (USER_CONTENT_HOSTS) is left out;
  * for every popular domain that hosted phishing in the PhiUSIIL TRAINING split:
      - phishing spread over many user subdomains (pantheonsite.io, myqcloud.com)
        -> the whole domain is left out;
      - phishing concentrated on a few hosts (docs.google.com, forms.office.com,
        bit.ly) -> only those hosts are untrusted (untrusted_hosts.txt); the rest
        of the site (www.google.com, accounts.google.com) stays trusted.
Only the training split is used, so the test set stays unseen.
"""

import argparse
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

import pandas as pd

from sklearn.model_selection import train_test_split

from core.features import FREE_HOSTING_SUFFIXES, get_hostname, get_registered_domain, normalize_url

MIN_PHISHING_TO_EXCLUDE = 2   # a domain with fewer phishing URLs in training is left alone
SPREAD_HOSTS = 5              # phishing on >= 5 different hosts ...
SPREAD_TOP_SHARE = 0.5        # ... with no host holding half of it -> user-subdomain platform
HOST_SHARE = 0.2              # a host with >= 20% of a domain's phishing is untrusted
SEED = 42  # must match ml/train.py so the same training split is used


# Big platforms where anyone can upload files or pages; often abused to host phishing.
USER_CONTENT_HOSTS = {
    "amazonaws.com", "cloudfront.net", "windows.net", "azureedge.net", "googleapis.com",
    "googleusercontent.com", "appspot.com", "ipfs.io", "cloudflare-ipfs.com", "dweb.link", "w3s.link",
    "digitaloceanspaces.com", "backblazeb2.com", "wixsite.com", "weebly.com", "blogspot.com",
    "wordpress.com", "github.io", "gitlab.io", "netlify.app", "vercel.app", "pages.dev", "web.app",
    "firebaseapp.com", "herokuapp.com", "glitch.me", "000webhostapp.com", "ngrok.io", "ngrok-free.app",
    "r2.dev", "workers.dev", "square.site", "godaddysites.com", "webflow.io", "myshopify.com",
    "translate.goog", "sharepoint.com", "my.site.com", "jimdofree.com", "yolasite.com", "site123.me",
}


def phishing_hosts_in_training(data_path):
    """Registered domains of phishing URLs in the training split (same split as train.py)."""
    df = pd.read_csv(data_path, usecols=["URL", "label"]).drop_duplicates(subset="URL").reset_index(drop=True)
    y = (df["label"] == 0).astype(int).values
    train_idx, _ = train_test_split(range(len(df)), test_size=0.2, stratify=y, random_state=SEED)
    counts = {}   # registered domain -> {host: phishing count}
    for i in train_idx:
        if y[i] == 1:
            host = get_hostname(normalize_url(str(df["URL"][i])))
            reg = get_registered_domain(host)
            counts.setdefault(reg, {})
            counts[reg][host] = counts[reg].get(host, 0) + 1
    return counts


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--tranco", default=os.path.join(ROOT, "data", "top-1m.csv"))
    ap.add_argument("--data", default=os.path.join(ROOT, "data", "PhiUSIIL_Phishing_URL_Dataset.csv"))
    ap.add_argument("--top", type=int, default=10000)
    args = ap.parse_args()

    abused = phishing_hosts_in_training(args.data)
    excluded, untrusted_hosts = [], []
    sites = pd.read_csv(args.tranco, header=None, names=["rank", "domain"], nrows=args.top)
    domains = []
    for d in sites["domain"].astype(str).str.lower():
        reg = get_registered_domain(d)
        # Never trust a whole free-hosting platform: anyone can publish a page there.
        blocked = FREE_HOSTING_SUFFIXES | USER_CONTENT_HOSTS
        if reg in blocked or any(reg.endswith("." + s) for s in blocked):
            continue
        hosts = abused.get(reg, {})
        total = sum(hosts.values())
        if total >= MIN_PHISHING_TO_EXCLUDE:
            top_share = max(hosts.values()) / total
            if len(hosts) >= SPREAD_HOSTS and top_share < SPREAD_TOP_SHARE:
                if reg not in excluded:
                    excluded.append(reg)
                continue
            for host, n in hosts.items():
                host = host[4:] if host.startswith("www.") else host
                if n >= 2 and n / total >= HOST_SHARE and host not in untrusted_hosts:
                    untrusted_hosts.append(host)
        if reg not in domains:
            domains.append(reg)

    out = os.path.join(ROOT, "server", "models", "popular_domains.txt")
    os.makedirs(os.path.dirname(out), exist_ok=True)
    with open(out, "w") as f:
        f.write("\n".join(domains) + "\n")
    with open(os.path.join(os.path.dirname(out), "untrusted_hosts.txt"), "w") as f:
        f.write("\n".join(untrusted_hosts) + "\n")
    old = os.path.join(os.path.dirname(out), "abused_popular_domains.txt")
    if os.path.exists(old):
        os.remove(old)
    print(f"Left out {len(excluded)} popular platforms with phishing on many user subdomains "
          f"(e.g. {', '.join(excluded[:5])})")
    print(f"Marked {len(untrusted_hosts)} hosts of popular sites as untrusted "
          f"(e.g. {', '.join(untrusted_hosts[:6])})")
    print(f"Saved {len(domains):,} popular domains to {out}")


if __name__ == "__main__":
    main()
