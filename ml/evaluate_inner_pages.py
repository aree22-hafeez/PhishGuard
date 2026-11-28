"""
PhishGuard - false-alarm test on real legitimate INNER pages.

    python ml/evaluate_inner_pages.py

PhiUSIIL only contains home pages of legitimate sites, so this test uses
data/legit_deep_urls.txt (login pages, articles, dashboards of real sites)
to check how the system behaves on normal browsing.  URL only, no WHOIS.
"""

import json
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from server.detector import Detector


def main():
    path = os.path.join(ROOT, "data", "legit_deep_urls.txt")
    urls = [l.strip() for l in open(path, encoding="utf-8") if l.strip() and not l.startswith("#")]
    out = {}
    for name, det in [("model_only", Detector(use_whois=False, use_popular_list=False)),
                      ("full_pipeline", Detector(use_whois=False, use_popular_list=True))]:
        labels, flagged = {}, []
        for u in urls:
            r = det.check(u)
            label = ("phishing" if r["phishing_probability"] >= 0.5 else "safe") if name == "model_only" else r["label"]
            labels[label] = labels.get(label, 0) + 1
            if label != "safe":
                flagged.append(u)
        out[name] = {"pages": len(urls), "labels": labels, "warned": len(flagged),
                     "warned_rate": len(flagged) / len(urls), "warned_urls": flagged}
        print(f"{name:14s} {len(flagged)}/{len(urls)} real inner pages got a warning")
    os.makedirs(os.path.join(ROOT, "results"), exist_ok=True)
    with open(os.path.join(ROOT, "results", "inner_pages_results.json"), "w") as f:
        json.dump(out, f, indent=2)


if __name__ == "__main__":
    main()
