# PhishGuard - Phishing Website Detection Using Machine Learning
 
PhishGuard is a Chrome extension with a Flask back-end that checks every website the user opens and labels it as **safe**, **suspicious** or **phishing**, along with the reasons. It combines a machine learning model, trained on the PhiUSIIL Phishing URL Dataset, with security rules such as domain age, look-alike brand domains, and password forms that send data to another website.
 
## Features
- Checks every page automatically and shows a warning banner on suspicious and phishing pages
- Toolbar icon colour: green (safe), orange (suspicious), red (phishing)
- Password Guard: blocks typing or submitting a password on a flagged page
- Popup with the reasons, a whitelist ("Trust this site") and a link checker
- Offline rules when the server is not running
- Server dashboard with model results, recent checks and a live accuracy test
## Project structure
```
PhishGuard/
├── extension/     Chrome extension (manifest, content script, background worker, popup, offline rules)
├── server/        Flask API, detector, dashboard, trained models, demo page
├── core/          feature extraction and security rules (shared by training and server)
├── ml/            training and evaluation scripts
├── data/          datasets (not included, see setup)
├── results/       metrics and graphs
├── tests/         unit tests
└── docs/          report and contribution statements
```
 
## Setup
1. Install Python (3.10 or newer) and create a virtual environment:
```
python -m venv venv
venv\Scripts\activate
pip install -r requirements.txt
```
2. Download the datasets and put them in the `data/` folder:
   - PhiUSIIL: https://archive.ics.uci.edu/dataset/967/phiusiil+phishing+url+dataset, saved as `data/PhiUSIIL_Phishing_URL_Dataset.csv`
   - Tranco top 1M: https://tranco-list.eu/, saved as `data/top-1m.csv`
3. Train the models and build the popular-site list:
```
python ml/train.py
python ml/build_allowlist.py
```
4. Run the tests (optional):
```
python -m unittest discover tests
```
 
## How to run
1. Start the server and keep the terminal open:
```
python server/app.py
```
2. Open `chrome://extensions`, turn on Developer mode, click **Load unpacked** and select the `extension` folder.
3. Browse normally. Click the PhishGuard icon to see the result and reasons.
4. The dashboard is at `http://127.0.0.1:5000`.
## Demo
- Phishing page: open `http://127.0.0.1:5000/demo/fake-login.html`. A red banner appears. Typing in the password box or pressing Verify is blocked by Password Guard.
- Safe pages: google.com, github.com/login, www.nu.edu.pk.
- Link checker (popup or dashboard):
  - safe: `https://github.com/login`
  - suspicious: `https://cheap-deals-online.store`
  - phishing: `http://paypa1-account-verify.com/login`, `https://login-microsoft-office.web.app`
  These example domains are made up and are only for the link checker, not for opening in the browser.
- Offline mode: stop the server and reload the demo page. It is still flagged using the offline rules.
- Dashboard: click "Test 20 random unseen pages" to check real phishing and legitimate pages from the test set, without opening them.
## Demo for the evaluation
 
1. **Fake login page**: open `http://127.0.0.1:5000/demo/fake-login.html`. You get a red banner with these reasons: password sent to another domain, password over HTTP, hidden iframe, and the ML model score. Click the password box and try to type: **Password Guard** blocks it. Pressing "Verify" is blocked too.
2. **Check a link without opening it** (popup or dashboard):
   | Expected | Example links |
   |---|---|
   | 🟢 safe | `https://github.com/login`, `https://www.wikipedia.org`, `https://www.nu.edu.pk` |
   | 🟠 suspicious | `https://cheap-deals-online.store`, `https://student-portal-login.net` |
   | 🔴 phishing | `http://paypa1-account-verify.com/login`, `https://login-microsoft-office.web.app`, `https://secure-netflix-billing.xyz/update` |
   The suspicious and phishing examples are made-up domains for the link checker only; do not type them into the address bar. To test real, current phishing links safely, copy them from https://openphish.com into the link checker without opening them.
3. **Look-alike domain on a real page** (optional, needs admin rights):
   * Open Notepad as Administrator.
   * Edit `C:\Windows\System32\drivers\etc\hosts` and add the line `127.0.0.1 paypa1-account-verify.com`.
   * Open `http://paypa1-account-verify.com:5000/demo/fake-login.html`. It is flagged as a typosquatted PayPal domain.
   * Remove the line after the demo.
4. **Whitelist**: on any warning, click **Trust this site**. The site turns green and appears in the popup's trusted list.
5. **Offline fallback**: stop the server (Ctrl+C) and reload the fake page. It is still flagged, and the banner says "Offline rules".
6. **Real sites**: open google.com, github.com/login or www.nu.edu.pk. They should be green.
7. **Dashboard**: keep `http://127.0.0.1:5000` open in a second window. Every page you visit appears under "Recent checks" with its result.
8. **Live accuracy on real phishing (safe)**: on the dashboard, click **"Test 20 random unseen pages"**. PhishGuard checks 10 real phishing and 10 legitimate pages from the held-out test set, using their saved page features, and shows a score such as "20 / 20 correct". No phishing site is opened.
 
## Results
Test set: 47,074 pages that were not used for training.
 
| Model | Accuracy | Precision | Recall | F1 | False positive rate |
|---|---|---|---|---|---|
| Logistic Regression | 99.27% | 99.05% | 99.25% | 0.9915 | 0.71% |
| Random Forest | 99.74% | 99.77% | 99.63% | 0.9970 | 0.17% |
| XGBoost (selected) | 99.76% | 99.78% | 99.66% | 0.9972 | 0.16% |
 
Tests on real legitimate websites:
- Tranco sites ranked 10,001-20,000: 0.70% labelled phishing
- 107 real inner pages (login pages, articles): 0 warnings
While working on the project we found that every legitimate URL in PhiUSIIL is a home page (`https://www.site.com`). A model using URL path features scored 0.98 F1 on the test set but flagged 98% of real inner pages as phishing. So our model only uses features of the main domain and the page content.
 
## Limitations
- The dataset has biases, so the test accuracy is higher than real-world accuracy.
- Phishing hosted on trusted parts of popular sites is only caught by the strong rules.
- Only the main page is checked, not iframes. Passwords sent with JavaScript instead of a form are not blocked.
- The look-alike check covers 35 brands.
- The server runs locally for one user.
## References
1. Prasad, A., & Chandra, S. (2023). PhiUSIIL Phishing URL Dataset. UCI Machine Learning Repository.
2. Prasad, A., & Chandra, S. (2023). PhiUSIIL: A diverse security profile empowered phishing URL detection framework based on similarity index and incremental learning. Computers & Security.
3. Tranco top sites list. https://tranco-list.eu/

## Contributors
**Areej Hafeez (23L-0983)** 
**Aima Aftab (23L-0536)**
