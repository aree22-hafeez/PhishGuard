"""
PhishGuard - false-alarm test on popular legitimate websites (Tranco list).

    python ml/evaluate_tranco.py --tranco data/top-1m.csv

Every site in the Tranco list is legitimate, so every "phishing" or
"suspicious" result is a false alarm.  Two tests:

  A) model only   - URL-only model on the top 10,000 sites (no rules, no
                    popular-site list): how often does the ML model alone
                    raise a false alarm?
  B) full system  - rules + model + popular-site list on ranks 10,001-20,000,
                    i.e. sites that are NOT in the popular-site list, so the
                    list cannot hide false alarms.

WHOIS is switched off so the test runs fast and offline.  Domains that also
appear in the training data are removed.  Page features need the live page,
see live_test.py for that.
"""

import argparse
import json
import os
import sys
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

import pandas as pd

from server.detector import Detector


def load(path, start, count, train_domains):
    sites = pd.read_csv(path, header=None, names=["rank", "domain"], skiprows=start - 1, nrows=count)
    before = len(sites)
    sites = sites[~sites["domain"].str.lower().isin(train_domains)]
    print(f"  ranks {start:,}-{start + count - 1:,}: {before:,} sites, {before - len(sites):,} removed (in training data)")
    return sites


def run(det, sites, model_only):
    rows = []
    start = time.perf_counter()
    for rank, domain in zip(sites["rank"], sites["domain"]):
        r = det.check(f"https://{domain}/")
        label = ("phishing" if r["phishing_probability"] >= 0.5 else "safe") if model_only else r["label"]
        rows.append({"rank": rank, "domain": domain, "label": label,
                     "prob": r["phishing_probability"], "reasons": " | ".join(r["reasons"])})
    out = pd.DataFrame(rows)
    n = len(out)
    counts = out["label"].value_counts().to_dict()
    summary = {
        "sites_tested": n,
        "safe": counts.get("safe", 0), "suspicious": counts.get("suspicious", 0), "phishing": counts.get("phishing", 0),
        "false_alarm_rate_phishing": counts.get("phishing", 0) / n,
        "false_alarm_rate_any_warning": (counts.get("phishing", 0) + counts.get("suspicious", 0)) / n,
        "avg_ms_per_url": (time.perf_counter() - start) * 1000 / n,
    }
    return summary, out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--tranco", default=os.path.join(ROOT, "data", "top-1m.csv"))
    ap.add_argument("--data", default=os.path.join(ROOT, "data", "PhiUSIIL_Phishing_URL_Dataset.csv"))
    ap.add_argument("--count", type=int, default=10000)
    args = ap.parse_args()

    train_domains = set()
    if os.path.exists(args.data):
        train_domains = set(pd.read_csv(args.data, usecols=["Domain"])["Domain"].str.lower()
                            .str.replace(r"^www\.", "", regex=True))

    print("Loading Tranco list ...")
    top = load(args.tranco, 1, args.count, train_domains)
    rest = load(args.tranco, args.count + 1, args.count, train_domains)

    print("\nA) URL-only ML model, no rules, on the top sites")
    a, a_rows = run(Detector(use_whois=False, use_popular_list=False), top, model_only=True)
    print(json.dumps(a, indent=2))

    print(f"\nB) Full PhishGuard pipeline on ranks {args.count + 1:,}-{2 * args.count:,} (not in the popular list)")
    b, b_rows = run(Detector(use_whois=False, use_popular_list=True), rest, model_only=False)
    print(json.dumps(b, indent=2))

    os.makedirs(os.path.join(ROOT, "results"), exist_ok=True)
    b_rows[b_rows["label"] != "safe"].to_csv(os.path.join(ROOT, "results", "tranco_false_alarms.csv"), index=False)
    with open(os.path.join(ROOT, "results", "tranco_results.json"), "w") as f:
        json.dump({"A_model_only_top_sites": a, "B_full_pipeline_next_sites": b}, f, indent=2, default=float)
    print("\nSaved results/tranco_results.json and results/tranco_false_alarms.csv")


if __name__ == "__main__":
    main()
