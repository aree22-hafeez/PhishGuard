# PhishGuard — Phishing Website Detection Using Machine Learning

CS3002 Information Security (Fall 2026) — Term Project
**Aima Aftab (23L-0536)** and **Areej Hafeez (23L-0983)**, BCS-7K, FAST-NUCES Lahore

PhishGuard is a Chrome extension (Manifest V3) with a Flask back-end. It checks every website you open and labels it **safe**, **suspicious** or **phishing**, and gives the reasons. Detection combines a machine-learning model, trained on the PhiUSIIL Phishing URL Dataset, with rule-based security checks: WHOIS domain age, look-alike brand domains, password forms that send data to another site, and similar.

```
PhishGuard/
├── extension/          Chrome extension (Manifest V3)
│   ├── manifest.json
│   ├── content.js      reads page features, shows the warning banner, Password Guard
│   ├── background.js   talks to the server, offline fallback, whitelist, icon colour
│   ├── rules.js        shared helpers + offline rule-based check
│   ├── popup.html/js/css   toolbar popup (result, reasons, whitelist, link checker)
│   └── icons/
├── server/             Flask back-end
│   ├── app.py          REST API (/api/check, /api/health, /api/info) + dashboard + demo pages
│   ├── dashboard.html  server dashboard at http://127.0.0.1:5000
│   ├── detector.py     combines ML model + rules into the final label
│   ├── models/         trained models, model_info.json, popular_domains.txt, untrusted_hosts.txt, demo_samples.json
│   └── demo/           harmless local test pages for the class demo
├── core/               shared Python code (used by training AND the server)
│   ├── features.py     URL feature extraction, page-feature definitions
│   └── rules.py        look-alike domains, domain age (RDAP/WHOIS, cached), rule checks
├── ml/
│   ├── train.py            trains + compares LR / RF / XGBoost, saves best model
│   ├── build_allowlist.py  builds the popular-site list from Tranco
│   ├── evaluate_tranco.py  false-alarm test on popular legitimate sites
│   ├── evaluate_inner_pages.py  false-alarm test on real inner pages (login pages etc.)
│   └── live_test.py        live end-to-end test on real legit pages (needs internet)
├── data/               datasets (download, see step 2) + legit_deep_urls.txt
├── results/            metrics.json, graphs, Tranco results
├── tests/              unit tests
└── docs/               project report (Word)
```

## How to run (Windows)

### 1. Install Python packages
Python 3.10 or newer is needed. Open a terminal in the `PhishGuard` folder (in VS Code: *Terminal → New Terminal*):

```bash
python -m venv venv
venv\Scripts\activate
pip install -r requirements.txt
```

### 2. Download the datasets into `data/`
* **PhiUSIIL**: https://archive.ics.uci.edu/dataset/967/phiusiil+phishing+url+dataset. Unzip it and save the CSV as `data/PhiUSIIL_Phishing_URL_Dataset.csv`.
* **Tranco top-1M**: https://tranco-list.eu/. Unzip it and save the CSV as `data/top-1m.csv`.

The datasets are not in the repository because of their size.

### 3. Train the models (about 5–10 minutes on a normal laptop CPU, no GPU needed)
```bash
python ml/train.py
python ml/build_allowlist.py
```
`build_allowlist.py` builds the popular-site list from the Tranco top 10,000. It leaves out platforms where anyone can publish pages: phishing spread over many user subdomains in the training data (e.g. `pantheonsite.io`) removes the whole domain, and phishing concentrated on one host (e.g. `docs.google.com`, `bit.ly`) marks only that host as untrusted.
This trains Logistic Regression, Random Forest and XGBoost with 5-fold cross-validation, prints the comparison table, saves the best model to `server/models/`, and saves graphs to `results/`.

* The **main model** (URL + page features) is the one with the highest cross-validation F1. The test set is only used to report results, never to choose the model.
* The **URL-only model**, used when no page is available (for example the popup's link checker), is chosen separately. It is the model with the fewest false alarms on Tranco validation sites (ranks 20,001–30,000), among the models whose cross-validation F1 is within 0.01 of the best.

Optional evaluations:
```bash
python ml/evaluate_tranco.py     # false alarms on popular legit sites (~8 min)
python ml/evaluate_inner_pages.py # false alarms on 107 real inner pages
python ml/live_test.py --top 100 # downloads 100 real home pages + 107 real inner pages, runs the full system
python -m unittest discover tests
```

### 4. Start the server
```bash
python server/app.py
```
It listens on `http://127.0.0.1:5000` and is only reachable from your own computer. Keep this terminal open while browsing.

Open **`http://127.0.0.1:5000`** in Chrome to see the **server dashboard**. It shows:
* the selected model and its accuracy
* the comparison of the three models
* a link checker
* the last 20 checks, which update live as you browse with the extension. Only domains are kept, in memory, never on disk.

### 5. Load the extension in Chrome
1. Open `chrome://extensions`.
2. Turn on **Developer mode** (top right).
3. Click **Load unpacked** and select the `PhishGuard/extension` folder.
4. Pin the PhishGuard shield to the toolbar.

Now browse normally. The shield turns **green** (safe), **orange** (suspicious) or **red** (phishing). Click it to see the reasons. If the server is not running, the extension still works with its offline rules.

**Password Guard:** on a page flagged as phishing or suspicious, PhishGuard blocks typing into password fields and blocks submitting a form that contains a password. It shows a dialog with "Leave this site" and "I understand the risk, let me continue". The banner only warns; the guard stops the password from being sent.

## Demo for the evaluation

1. **Fake login page**: open `http://127.0.0.1:5000/demo/fake-login.html`. You get a red banner with these reasons: password sent to another domain, password over HTTP, hidden iframe, and the ML model score. Click the password box and try to type: **Password Guard** blocks it. Pressing "Verify" is blocked too.
2. **Check a link without opening it** (popup or dashboard):

   | Expected | Example links |
   |---|---|
   | 🟢 safe | `https://github.com/login`, `https://www.wikipedia.org`, `https://flex-student.nu.edu.pk/Login` |
   | 🟠 suspicious | `https://cheap-deals-online.store`, `https://student-portal-login.net` |
   | 🔴 phishing | `http://paypa1-account-verify.com/login`, `https://login-microsoft-office.web.app`, `https://secure-netflix-billing.xyz/update` |
3. **Look-alike domain on a real page** (optional, needs admin rights):
   * Open Notepad as Administrator.
   * Edit `C:\Windows\System32\drivers\etc\hosts` and add the line `127.0.0.1 paypa1-account-verify.com`.
   * Open `http://paypa1-account-verify.com:5000/demo/fake-login.html`. It is flagged as a typosquatted PayPal domain.
   * Remove the line after the demo.
4. **Whitelist**: on any warning, click **Trust this site**. The site turns green and appears in the popup's trusted list.
5. **Offline fallback**: stop the server (Ctrl+C) and reload the fake page. It is still flagged, and the banner says "Offline rules".
6. **Real sites**: open google.com, github.com/login or flex-student.nu.edu.pk. They should be green.
7. **Dashboard**: keep `http://127.0.0.1:5000` open in a second window. Every page you visit appears under "Recent checks" with its result.
8. **Live accuracy on real phishing (safe)**: on the dashboard, click **"Test 20 random unseen pages"**. PhishGuard checks 10 real phishing and 10 legitimate pages from the held-out test set, using their saved page features, and shows a score such as "20 / 20 correct". No phishing site is opened.

## How PhishGuard decides

For every page, the server combines four things:

1. **ML model:** XGBoost/Random Forest on 34 features (13 from the registered domain, 21 from the page). It gives a phishing probability *p*.
2. **Security rules:**
   * **Strong:** look-alike/typosquatted brand domain, brand name in a subdomain, raw public IP address, punycode, password form sending data to another site, password asked over HTTP, domain younger than 30 days.
   * **Weak:** '@' in the URL, many subdomains, abused TLD, free hosting, very long URL, login-type words, hidden iframes, mostly external or empty links, domain younger than 180 days.
3. **Domain age:** RDAP over HTTPS, falling back to WHOIS. Cached for 24 h, with a 4-second limit.
4. **Popular-site list:** Tranco top 10k, minus abused platforms and hosts.

| Condition | Label |
|---|---|
| Domain in the user's whitelist | trusted (never sent to the server) |
| Popular site | safe, or suspicious if a strong rule fires |
| *p* ≥ 0.85 and the domain is not older than 1 year, OR *p* ≥ 0.5 + a strong rule, OR 2+ strong rules | **phishing** |
| *p* ≥ 0.5, OR 1 strong rule, OR 2+ weak rules on a domain younger than 1 year | **suspicious** |
| otherwise | **safe** |

On a phishing or suspicious page, **Password Guard** blocks password typing and submission until the user accepts the risk. If the server is unreachable, the extension uses its own offline copy of the rules (`extension/rules.js`).

## Known limitations
* PhiUSIIL has strong biases: every legitimate URL is a `www.` home page, and many phishing pages were already taken down when crawled. For that reason the model uses no path or subdomain features, and the system is also tested on real inner pages and Tranco sites (see `results/` and the report).
* Phishing on a trusted host of a popular site (for example `storage.cloud.google.com`) is caught only by the strong rules.
* Only the top-level page is analysed. A login form inside a cross-site iframe, or a password sent with JavaScript `fetch()` instead of a form, is not seen by Password Guard.
* The look-alike check covers 35 brands.
* The server is a single-user local prototype (Flask development server).

## API

`POST /api/check`
```json
{ "url": "https://example.com/login", "page_features": { "has_password_field": 1, "num_self_refs": 12, "...": 0 } }
```
`page_features` is optional; without it, the URL-only model is used. Response:
```json
{ "label": "phishing", "phishing_probability": 0.97, "reasons": ["..."], "model": "Random Forest",
  "domain": "example.com", "domain_age_days": 3, "popular_site": false, "time_ms": 31.2 }
```

## Settings
* `PHISHGUARD_NO_WHOIS=1` turns off domain-age lookups (RDAP and WHOIS), for example when offline.
* `PHISHGUARD_PORT` changes the port. If you change it, also change `host_permissions` in `manifest.json` and `DEFAULT_SERVER` in `background.js`.

## References
1. Prasad, A., & Chandra, S. (2023). PhiUSIIL Phishing URL Dataset. Mendeley Data / UCI. https://doi.org/10.17632/shwpxscxy2.2
2. Prasad, A., & Chandra, S. (2023). PhiUSIIL: A diverse security profile empowered phishing URL detection framework based on similarity index and incremental learning. *Computers & Security*, 103545.
3. Tranco top-sites list. https://tranco-list.eu/
