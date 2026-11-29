# Statement of Contribution — PhishGuard

CS3002 Information Security, Fall 2026 — BCS-7K

**Overall contribution: Areej Hafeez 65%, Aima Aftab 35%.**

## Aima Aftab (23L-0536) — Chrome extension, QR scanner, email analyzer, history and analytics (35%)

I designed and built the PhishGuard Chrome extension (Manifest V3), which is the part the user sees and uses:

- **Page feature extraction (`content.js`)**: reads 20 features from the open page, for example password fields, forms that submit to another domain, hidden fields, hidden iframes, and self, external and empty links. These are matched to the PhiUSIIL definitions so the model receives the same kind of input it was trained on. A page is re-checked if a password field appears later (single-page apps), and when the URL changes without a reload.
- **Warning banner**: a red or orange banner inside a closed Shadow DOM, so the page's own CSS cannot hide or restyle it. It shows the reasons and has "Leave this site", "Trust this site" and "Dismiss" buttons. All text from the server is escaped before it is shown.
- **Background service worker (`background.js`)**: sends the URL and page features to the server with a timeout, caches results, strips the `#fragment` from URLs, skips whitelisted sites, and sets the toolbar icon colour and badge for each tab.
- **Offline fallback (`rules.js`)**: a JavaScript copy of the rule-based checks (look-alike brands, IP hosts, punycode, password over HTTP, password sent to another site, and others), so the user is still protected when the server is down. I tested it against the Python version on 40,000 domains with no differences.
- **Popup**: shows the current result, reasons and probability, manages the whitelist, shows server status, and includes a "check a link before opening it" box.
- **QR code scanner** (`server/qr_scanner.py`, QR page of the web app): decodes QR codes from uploaded images with OpenCV and checks the link inside without opening it (protection against "quishing").
- **Email analyzer** (`server/email_analyzer.py`, Email Analyzer page of the web app): checks a pasted email for a fake sender (brand name with an unrelated or free email domain), links that show one address but lead to another, phishing links (checked without opening them) and pressure language.
- **History and analytics** (`server/storage.py`, History and Analytics pages): local SQLite history that stores only domains, search and filters, clearing the history, reported mistakes, and the analytics charts (results, last 7 days, top reasons, most flagged domains, sources).
- Icons, the demo pages and the demo plan for the in-class evaluation, and end-to-end testing of the extension in Chrome.

Signature: ____________________   Date: ____________

## Areej Hafeez (23L-0983) — Machine learning, server, web app and detection features (65%)

I built the detection back-end and the machine-learning pipeline:

- **Dataset and features (`core/features.py`)**: prepared the PhiUSIIL dataset, removed duplicate URLs, and wrote URL feature extraction that is shared by training and the live server, so the features are always computed the same way.
- **Dataset-bias analysis**: found that every legitimate URL in PhiUSIIL is a bare `www.` home page. A model using path or subdomain features scores 98.4% F1 on the test set but flags 98% of real inner pages (such as github.com/login). The model was therefore restricted to registered-domain features and page features, and the path and subdomain signals were moved into rules.
- **Model training (`ml/train.py`)**: trained Logistic Regression, Random Forest and XGBoost, tuned them with 5-fold cross-validation, and compared them on accuracy, precision, recall, F1, false-positive rate, ROC-AUC and time per page. The main model is chosen by cross-validation F1 only, and the test set is used only for reporting. The URL-only model is chosen by its false-alarm rate on separate Tranco validation sites.
- **Flask server (`server/app.py`, `server/detector.py`)**: the `/api/check` API with input validation, request size limit, origin check and localhost-only binding. The detector combines the model with the rule checks into safe, suspicious or phishing, and gives plain-English reasons.
- **Rule checks (`core/rules.py`)**: domain age (RDAP over HTTPS with a WHOIS fallback, a 24-hour cache and a 4-second time limit), look-alike and typosquatting detection for 35 brands, and the popular-site reputation list built from Tranco. Popular platforms and hosts that hosted phishing in the training data are excluded from that list.
- **Password Guard** (added to the extension): on a page flagged as phishing or suspicious, typing into password fields and submitting password forms is blocked (capture-phase listeners that run before the page's own scripts) until the user explicitly accepts the risk.
- **Web app** (`server/web/`): the multi-page front-end (Home, URL Scanner, Model & Research, Threat Intelligence, Security & Privacy) with SVG charts, and the live accuracy test.
- **Explainable AI**: per-feature contribution analysis shown as a chart in the web app and the extension popup.
- **Brand impersonation and stolen-icon rules**, in Python and in the extension's offline rules.
- **Live threat intelligence** (`server/threat_feed.py`): hourly OpenPhish feed download and lookup (hybrid blacklist + ML).
- **Extension upgrades**: link scanner that outlines dangerous links on a page, explanation chart, "report mistake" and daily stats in the popup.
- **Server hardening**: Host check against DNS rebinding, Content-Security-Policy and other security headers, size limits.
- **Evaluation**: held-out test set, Tranco false-alarm tests, the real inner-pages test, the live test on downloaded real pages, and the unit tests.

Signature: ____________________   Date: ____________

## Shared work
We wrote the documentation, the security analysis and the presentation together, and reviewed each other's code.
