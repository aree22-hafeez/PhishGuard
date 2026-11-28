// Builds docs/PhishGuard_Report.docx from the result files in results/.
// Run from the project root:  node docs/make_report.js
const fs = require("fs");
const path = require("path");
const {
  Document, Packer, Paragraph, TextRun, Table, TableRow, TableCell, ImageRun, AlignmentType,
  HeadingLevel, LevelFormat, BorderStyle, WidthType, ShadingType, PageBreak, Footer, PageNumber,
} = require("docx");

const ROOT = path.join(__dirname, "..");
const R = (f) => JSON.parse(fs.readFileSync(path.join(ROOT, "results", f), "utf8"));
const metrics = R("metrics.json");
const tranco = R("tranco_results.json");
const inner = R("inner_pages_results.json");

const pct = (x, d = 2) => (x * 100).toFixed(d) + "%";
const num = (x) => Number(x).toLocaleString("en-US");
const f4 = (x) => Number(x).toFixed(4);

const FONT = "Arial";
const W = 9026; // A4 width minus 1" margins, in DXA
const border = { style: BorderStyle.SINGLE, size: 4, color: "B7BEC9" };
const borders = { top: border, bottom: border, left: border, right: border };

// "**bold** text" -> runs
function runs(text, extra = {}) {
  return text.split(/(\*\*[^*]+\*\*|`[^`]+`)/).filter(Boolean).map((part) => {
    if (part.startsWith("**")) return new TextRun({ text: part.slice(2, -2), bold: true, font: FONT, ...extra });
    if (part.startsWith("`")) return new TextRun({ text: part.slice(1, -1), font: "Consolas", size: 20, ...extra });
    return new TextRun({ text: part, font: FONT, ...extra });
  });
}
const P = (text, opts = {}) => new Paragraph({ children: runs(text), spacing: { after: 120, line: 276 }, alignment: AlignmentType.JUSTIFIED, ...opts });
const H1 = (text) => new Paragraph({ heading: HeadingLevel.HEADING_1, children: [new TextRun({ text, font: FONT })] });
const H2 = (text) => new Paragraph({ heading: HeadingLevel.HEADING_2, children: [new TextRun({ text, font: FONT })] });
const B = (text, level = 0) => new Paragraph({ numbering: { reference: "bullets", level }, children: runs(text), spacing: { after: 60, line: 264 } });
const N = (text, ref = "steps") => new Paragraph({ numbering: { reference: ref, level: 0 }, children: runs(text), spacing: { after: 60, line: 264 } });
const Caption = (text) => new Paragraph({ alignment: AlignmentType.CENTER, spacing: { before: 60, after: 200 }, children: [new TextRun({ text, italics: true, size: 18, font: FONT, color: "444444" })] });

function table(rows, widths, opts = {}) {
  const total = widths.reduce((a, b) => a + b, 0);
  return new Table({
    width: { size: total, type: WidthType.DXA },
    columnWidths: widths,
    rows: rows.map((row, i) => new TableRow({
      tableHeader: i === 0,
      cantSplit: true,
      children: row.map((cell, j) => new TableCell({
        borders,
        width: { size: widths[j], type: WidthType.DXA },
        shading: i === 0 ? { fill: "1F2A44", type: ShadingType.CLEAR, color: "auto" }
          : (opts.highlight && opts.highlight(i) ? { fill: "E8F1E8", type: ShadingType.CLEAR, color: "auto" } : undefined),
        margins: { top: 60, bottom: 60, left: 100, right: 100 },
        children: String(cell).split("\n").map((line) => new Paragraph({
          children: runs(line, i === 0 ? { bold: true, color: "FFFFFF", size: 19 } : { size: 19 }),
        })),
      })),
    })),
  });
}

function image(file, widthPx) {
  const buf = fs.readFileSync(file);
  const w = buf.readUInt32BE(16), h = buf.readUInt32BE(20); // PNG header
  const height = Math.round(widthPx * h / w);
  return new Paragraph({ alignment: AlignmentType.CENTER, spacing: { before: 120 },
    children: [new ImageRun({ type: "png", data: buf, transformation: { width: widthPx, height },
      altText: { title: path.basename(file), description: path.basename(file), name: path.basename(file) } })] });
}

// ---------- numbers ----------
const res = metrics.results;
const models = Object.keys(res);
const best = metrics.selected_model;
const b = res[best];
const bias = metrics.path_bias_experiment;
const A = tranco.A_model_only_top_sites;
const Bt = tranco.B_full_pipeline_next_sites;
const hasXgb = models.includes("XGBoost");

// ---------- content ----------
const children = [];

// Title page
children.push(
  new Paragraph({ alignment: AlignmentType.CENTER, spacing: { before: 600, after: 120 }, children: [new TextRun({ text: "CS3002 Information Security (Fall 2026)", size: 28, font: FONT })] }),
  new Paragraph({ alignment: AlignmentType.CENTER, spacing: { after: 600 }, children: [new TextRun({ text: "Term Project — Final Report", size: 26, font: FONT, color: "555555" })] }),
);
if (fs.existsSync(path.join(ROOT, "extension/icons/safe-128.png"))) children.push(image(path.join(ROOT, "extension/icons/safe-128.png"), 110));
children.push(
  new Paragraph({ alignment: AlignmentType.CENTER, spacing: { before: 300, after: 120 }, children: [new TextRun({ text: "PhishGuard", bold: true, size: 56, font: FONT, color: "1F2A44" })] }),
  new Paragraph({ alignment: AlignmentType.CENTER, spacing: { after: 700 }, children: [new TextRun({ text: "Phishing Website Detection Using Machine Learning", size: 30, font: FONT })] }),
  table([["Name", "Roll No.", "Section", "Part of the project"],
    ["Aima Aftab", "23L-0536", "BCS-7K", "Chrome extension"],
    ["Areej Hafeez", "23L-0983", "BCS-7K", "Machine learning + server"]], [2600, 1700, 1500, 3226]),
  new Paragraph({ alignment: AlignmentType.CENTER, spacing: { before: 900 }, children: [new TextRun({ text: "National University of Computer and Emerging Sciences", size: 24, font: FONT })] }),
  new Paragraph({ alignment: AlignmentType.CENTER, children: [new TextRun({ text: "Department of Computer Science, Lahore Campus", size: 24, font: FONT })] }),
  new Paragraph({ alignment: AlignmentType.CENTER, spacing: { before: 120 }, children: [new TextRun({ text: "November 2026", size: 24, font: FONT })] }),
  new Paragraph({ children: [new PageBreak()] }),
  new Paragraph({ children: [new TextRun({ text: "Contents", bold: true, size: 30, font: FONT, color: "1F2A44" })], spacing: { after: 200 } }),
  ...[["1.", "Introduction"], ["2.", "System Architecture"], ["", "2.1 Components · 2.2 How a page is checked · 2.3 Decision rules · 2.4 Features"],
      ["3.", "Machine Learning"], ["", "3.1 Dataset · 3.2 Dataset shortcuts (bias findings) · 3.3 Training and model selection"],
      ["4.", "Testing on Real-World Data"], ["", "4.1 Tranco popular sites · 4.2 Real inner pages · 4.3 End-to-end extension test"],
      ["5.", "Security Analysis"], ["", "5.1 Threat model · 5.2 Evasion · 5.3 Security of PhishGuard · 5.4 Limitations · 5.5 Lessons learned"],
      ["6.", "Changes from the Proposal"], ["7.", "How to Run"], ["8.", "Team Contributions"], ["", "References"]]
    .map(([n, t]) => new Paragraph({ spacing: { after: n || t === "References" ? 100 : 160 }, indent: { left: n || t === "References" ? 0 : 400 },
      children: [new TextRun({ text: (n ? n + "  " : "") + t, font: FONT, size: n || t === "References" ? 24 : 20, bold: !!n || t === "References", color: n || t === "References" ? "222222" : "555555" })] })),
  new Paragraph({ children: [new PageBreak()] }),
);

// 1 Introduction
children.push(
  H1("1. Introduction"),
  P("Phishing sites copy the look of banks, email providers and university portals to steal passwords and card details. Browsers mostly rely on blacklists, which only work after a site has been reported, while many phishing sites stay online for only a few hours."),
  P("**PhishGuard** is a Chrome extension with a Flask back-end that checks every website the user opens and labels it **safe**, **suspicious** or **phishing**, together with the reasons. It does not depend on a blacklist. Instead, a machine-learning model trained on the PhiUSIIL Phishing URL Dataset is combined with rule-based security checks, such as WHOIS domain age, look-alike brand domains, and password forms that send data to another site. The extension reads the features from the page the user has already opened, so the server never visits a suspicious site itself."),
  P("This report describes the architecture (Section 2), the machine-learning work (Section 3), testing on real-world data (Section 4), and the security analysis (Section 5). The analysis covers our findings, how an attacker could get around PhishGuard, how PhishGuard itself is protected, and its limitations. Instructions for running the project are in Section 7 and in `README.md`."),
);

// 2 Architecture
children.push(
  H1("2. System Architecture"),
  image(path.join(ROOT, "docs/img/architecture.png"), 560),
  Caption("Figure 1. PhishGuard architecture"),
  H2("2.1 Components"),
  P("**Chrome extension (Manifest V3)**"),
  B("`content.js` runs in every page. It reads 20 page features from the open page, sends them to the background worker, and shows a warning banner. The banner is placed inside a closed Shadow DOM so the page's own CSS cannot hide or restyle it. If a password field appears later, for example in a single-page app, the page is checked again."),
  B("`background.js` (service worker) checks the user's whitelist and a 10-minute result cache, then sends the URL and page features to the server with a 6-second timeout. It colours the toolbar icon green, orange or red for each tab. If the server cannot be reached, it uses the offline rules."),
  B("`rules.js` contains shared helpers and an offline rule-based check: look-alike brands, IP hosts, punycode, password over HTTP, password sent to another site, and others."),
  B("`popup` shows the current result, the reasons and the phishing probability. It also has a whitelist manager, the server status and a \"check a link before opening it\" box."),
  P("**Flask server (listens on 127.0.0.1 only)**"),
  B("`app.py` provides the REST API (`POST /api/check`, `GET /api/health`), with input validation and an origin check."),
  B("`detector.py` combines the ML model, the rule checks, WHOIS domain age and the popular-site list into the final label and plain-English reasons."),
  B("`core/features.py` and `core/rules.py` hold the feature extraction and rule code. The same code is used for training and for live detection, so the model always receives features computed in exactly the same way."),
  P("**Offline training**: `ml/train.py` trains and compares the three models and saves the best one to `server/models/`."),
  H2("2.2 How a page is checked"),
  N("The user opens a page. Once the page has loaded, `content.js` reads the page features, such as password fields, form targets and link counts, from the live page."),
  N("`background.js` skips the check if the domain is on the user's whitelist. It removes the `#fragment` from the URL and sends `{url, page_features}` to `http://127.0.0.1:5000/api/check`."),
  N("The server validates the input and computes 13 URL features from the registered domain. It then runs the model: the full model when page features are present, or the URL-only model when they are not."),
  N("The rule checks run: look-alike or typosquatted brand, IP address host, punycode, password form to another domain, password over HTTP, hidden iframes, free hosting, abused TLD, and WHOIS domain age. WHOIS results are cached for 24 hours, and a lookup is stopped after 4 seconds."),
  N("The detector applies the decision rules in Table 1 and returns the label, the probability and the reasons."),
  N("The extension colours the toolbar icon and, for suspicious or phishing pages, shows the banner with the reasons and \"Leave this site\", \"Trust this site\" and \"Dismiss\" buttons."),
  H2("2.3 Decision rules"),
  table([["Condition", "Final label"],
    ["Domain is on the user's whitelist", "Trusted (not sent to the server)"],
    ["Domain is in the popular-site list (Tranco top 10,000)", "Safe; Suspicious if a strong rule fires"],
    ["Model ≥ 0.85 and the domain is not older than 1 year, OR model ≥ 0.50 plus at least one strong rule, OR two or more strong rules", "Phishing"],
    ["Model ≥ 0.50, OR one strong rule, OR two or more weak rules", "Suspicious"],
    ["Otherwise", "Safe"]], [6626, 2400]),
  Caption("Table 1. How the model and the rules are combined"),
  P("**Strong rules:** look-alike/typosquatted brand domain; brand name in a subdomain (paypal.com.verify-account.xyz); a raw public IP address as the host; punycode domain; a password form that submits to another domain; a password asked over HTTP; a domain registered fewer than 30 days ago. **Weak rules:** '@' in the URL; three or more subdomains; an abused TLD (.xyz, .top, .tk …); free hosting (github.io, web.app …); a URL longer than 100 characters; several words like 'login' or 'verify' in the URL; hidden iframes; most links external or empty; a domain younger than 180 days."),
  H2("2.4 Features used by the model"),
  table([["Group", "Features", "Source"],
    ["URL (13)", "domain length, hyphens, digits and digit ratio in the domain, domain entropy, login-type words in the domain, TLD length, abused TLD, free hosting, IP host, non-standard port, punycode, HTTPS", "Computed by the server from the URL (registered domain only, see Section 3.2)"],
    ["Page (19)", "password field, form submitting to another domain, hidden fields, submit button, iframes, external / self / empty links, title, favicon, description, copyright, social-media links, images, CSS, scripts, mentions of bank / pay / crypto", "Read by content.js from the open page; PhiUSIIL columns for training"],
    ["Derived (2)", "external-link ratio, self-link ratio", "Computed from the page counts"]], [1400, 4826, 2800]),
  Caption("Table 2. The 34 model features"),
);

// 3 Machine learning
children.push(
  H1("3. Machine Learning"),
  H2("3.1 Dataset"),
  P(`We used the PhiUSIIL Phishing URL Dataset (235,795 labelled URLs with URL and page-based features). After removing duplicate URLs, **${num(metrics.dataset_rows)}** samples remained: 100,520 phishing and 134,850 legitimate. In PhiUSIIL, label 1 means legitimate, so we flipped it so that 1 means phishing, the class we want to catch. The data was split 80/20 with stratification into ${num(metrics.train_rows)} training and ${num(metrics.test_rows)} test samples. Only features that the extension can also compute from a live URL and page were used. For example, PhiUSIIL's URLSimilarityIndex, LineOfCode and redirect counts were not used.`),
  H2("3.2 Finding: the dataset has shortcuts that do not hold in real browsing"),
  P("Before training the final model we checked how the data was collected, and found three biases. Each would give a very high test score but a useless detector in real use."),
  P("**(a) Every legitimate URL is a bare home page on \"www.\".** All 134,850 legitimate URLs have the form `https://www.site.com`, with no path and no other subdomain. In contrast, 60% of phishing URLs have a path and 51% use HTTP. A model that sees the path or the subdomain learns \"has a path = phishing\". To measure this we trained the same URL-only Random Forest three ways. We tested each on the PhiUSIIL test set and on 107 real legitimate inner pages that we collected, such as github.com/login, accounts.google.com, flex-student.nu.edu.pk and Daraz product pages."),
  table([["URL features given to the model", "Test F1", "Test FPR", "Real inner pages flagged"],
    ...Object.entries(bias).map(([k, v]) => [k, f4(v.test_f1), pct(v.test_fpr), pct(v.real_inner_pages_flagged, 1)])],
    [3926, 1500, 1500, 2100], { highlight: (i) => i === 1 }),
  Caption("Table 3. Path and subdomain features look better on the dataset but fail on real pages (controlled experiment: default Random Forest, 100 trees)"),
  P(`With path features the model reaches ${f4(Object.values(bias)[2].test_f1)} F1 on the test set, yet it flags **${pct(Object.values(bias)[2].real_inner_pages_flagged, 1)}** of normal inner pages as phishing. We therefore compute the model's URL features from the **registered domain only** (\"google.com\" for \"accounts.google.com\"), and we ignore \"www.\". Path and subdomain signals are still used, but only in the rules (long URL, login words, brand in a subdomain, many subdomains), where they add a reason without dominating the decision.`),
  P("**(b) Many phishing pages were already taken down when they were crawled.** 46.5% of phishing pages have 10 or fewer lines of HTML (median 12 lines), while no legitimate page does (median 1,105 lines). The page features mostly measure how rich a page is. A single feature alone already separates the classes very well:"),
  table([["Single feature (decision tree, depth 3)", "Test accuracy"],
    ...Object.entries(metrics.leakage_check_top10).slice(0, 5).map(([k, v]) => [k, pct(v)])], [6026, 3000]),
  Caption("Table 4. Accuracy of one page feature alone"),
  P("This means the model learns \"a bare page with few links is phishing\". It explains why we combine the model with security rules that encode how phishing actually works (a password sent to another domain, a look-alike domain, a new domain), and why the final label never depends on the model alone for long-established domains (Table 1)."),
  P("**(c) Phishing often lives on big platforms.** Many phishing URLs are hosted on docs.google.com, sites.google.com or firebase, so the URL-only model gives even google.com a high phishing score. We added a popular-site reputation list (Tranco top 10,000). The ML score alone never raises a warning on these sites, but strong rules still do. Platforms where anyone can upload content (amazonaws.com, github.io, web.app, blogspot.com and about 40 others) are deliberately left out of the list."),
  H2("3.3 Training and model selection"),
  P(`Logistic Regression (with feature scaling), Random Forest and XGBoost were each tuned with randomized search (8 settings per model) and 5-fold stratified cross-validation, optimising F1, on a 60,000-row stratified sample of the training set to keep tuning fast on a laptop CPU. The best settings were then refitted on the full training set. The selection rule was: **highest F1 among models whose false-positive rate is at most 1%**, because a detector that warns on real sites is quickly ignored by users.`),
  table([["Model", "Acc.", "Prec.", "Recall", "F1", "FPR", "AUC", "ms/page"],
    ...models.map((m) => [m === best ? m + " ✓" : m, pct(res[m].accuracy), pct(res[m].precision), pct(res[m].recall), f4(res[m].f1), pct(res[m].fpr), f4(res[m].roc_auc), res[m].single_page_ms.toFixed(1)])],
    [2226, 1000, 1000, 900, 900, 800, 1000, 1200], { highlight: (i) => models[i - 1] === best }),
  Caption(`Table 5. Results on the held-out test set (${num(metrics.test_rows)} pages, threshold 0.5). ✓ = selected model`),
);
if (!hasXgb) children.push(P("**Note:** XGBoost is added to this table when `ml/train.py` is run on a machine with the `xgboost` package installed (it is in `requirements.txt`)."));
children.push(
  P(`The selected **${best}** detects ${pct(b.recall)} of phishing pages in the test set, with a false-positive rate of ${pct(b.fpr)} (${num(b.fp)} of ${num(b.fp + b.tn)} legitimate pages). It missed ${num(b.fn)} phishing pages. Classifying one page takes about ${b.single_page_ms.toFixed(0)} ms. A full check, including the rules, takes about 30–60 ms when the WHOIS result is cached and up to about 4 seconds on the first visit to a new domain (the WHOIS time limit). The URL-only model, used when no page features are available, reaches F1 ${f4(metrics.url_only_results.f1)}.`),
  image(path.join(ROOT, "results/roc_curves.png"), 380),
  Caption("Figure 2. ROC curves on the test set"),
  image(path.join(ROOT, "results/confusion_matrices.png"), 560),
  Caption("Figure 3. Confusion matrices on the test set"),
  image(path.join(ROOT, "results/feature_importance.png"), 450),
  Caption(`Figure 4. Most important features of the ${best} model`),
);

// 4 Real-world testing
children.push(
  H1("4. Testing on Real-World Data"),
  H2("4.1 Popular legitimate websites (Tranco)"),
  P("All Tranco sites are legitimate, so every warning on them is a false alarm. Domains that also appear in the training data were removed first. Two tests were run: (A) the URL-only ML model alone on the top 10,000 sites, and (B) the full PhishGuard pipeline on ranks 10,001–20,000. Those sites are not in the popular-site list, so the list cannot hide false alarms there. WHOIS was switched off to make the test fast and repeatable, so the old-domain protection in Table 1 was not active. Test B is therefore a worst case."),
  table([["Test", "Sites", "Safe", "Suspicious", "Phishing", "Any warning"],
    ["A. ML model only, top 10k", num(A.sites_tested), num(A.safe), "–", num(A.phishing), pct(A.false_alarm_rate_any_warning)],
    ["B. Full pipeline, ranks 10k–20k", num(Bt.sites_tested), num(Bt.safe), num(Bt.suspicious), num(Bt.phishing), pct(Bt.false_alarm_rate_any_warning)]],
    [3126, 1000, 1100, 1300, 1100, 1400]),
  Caption("Table 6. False alarms on legitimate popular websites"),
  P(`Only ${pct(Bt.false_alarm_rate_phishing)} of the less-popular legitimate sites were labelled phishing; most other warnings are \"suspicious\". Looking at the false alarms in \`results/tranco_false_alarms.csv\`, most are domains that really look unusual: random-looking or digit-heavy names, punycode, and cheap TLDs such as .xyz, .top or .click. Brand and look-alike false alarms (google.si, rappler.com, cloud.ru) were found in an earlier run of this test and fixed by tightening the rule. The Python and JavaScript versions of the rule were then checked against each other on 40,000 domains, with no differences.`),
  H2("4.2 Real inner pages"),
  P(`On the 107 real legitimate inner pages (login pages, inboxes, articles, dashboards), the URL-only model alone warns on ${inner.model_only.warned} pages (${pct(inner.model_only.warned_rate, 1)}). The full pipeline warns on **${inner.full_pipeline.warned}** (${pct(inner.full_pipeline.warned_rate, 1)}).`),
  H2("4.3 End-to-end test of the extension"),
  P("The extension was loaded unpacked in Chromium and tested against the running server:"),
  B("The demo fake-login page is labelled **phishing** with the reasons: password form sending data to another domain, password asked over HTTP, hidden iframe, and the ML score. The toolbar icon turns red (Figure 5)."),
  B("With the server stopped, the same page is still flagged by the offline rules, and the banner says \"Offline rules (server not reachable)\"."),
  B("\"Trust this site\" adds the domain to the whitelist; the icon turns green and the site is no longer sent to the server."),
  B("The popup's link checker labels `http://paypa1-account-verify.com/login` as phishing (typosquatted PayPal domain)."),
  B("15 unit tests cover feature extraction, look-alike detection and the API: bad input, blocked origin, an obvious phishing URL, and a popular site. All pass."),
);
const shot = path.join(ROOT, "docs/img/banner.png");
if (fs.existsSync(shot)) children.push(image(shot, 540), Caption("Figure 5. Warning banner on the demo phishing page"));
const pop = path.join(ROOT, "docs/img/popup.png");
if (fs.existsSync(pop)) children.push(image(pop, 260), Caption("Figure 6. Popup: checking a link before opening it"));

// 5 Security analysis
children.push(
  H1("5. Security Analysis"),
  H2("5.1 Threat model"),
  P("The attacker publishes a page that imitates a trusted service and wants the victim to type credentials or card details into it. The attacker controls the page content, the URL, and the hosting (a new domain, a compromised old domain, or a free hosting platform). PhishGuard runs in the victim's browser. It sees the page exactly as the victim sees it and must decide before the victim types anything. We assume the victim's computer and browser are not compromised."),
  H2("5.2 How an attacker could get around PhishGuard"),
  table([["Evasion technique", "Effect on PhishGuard", "What limits it"],
    ["Copy the full HTML of the real site (all links, images, copyright, social links)", "Page features look legitimate, so the ML score drops", "Rules still fire on the look-alike domain, a password form posting to another domain, and a new domain. If the form sends data with JavaScript (fetch) instead of a form action, this is not detected (limitation)."],
    ["Host on an old, compromised domain", "Domain age looks trustworthy", "The model and rules still run; an old domain only limits a model-only verdict to \"suspicious\" instead of \"phishing\"."],
    ["Host on a popular platform (Google Forms, SharePoint)", "The popular-site list suppresses model-only warnings", "Strong rules still fire. Upload platforms (amazonaws, github.io, web.app …) are excluded from the list. Google Forms phishing remains a known gap."],
    ["Cloaking: show a harmless page to scanners", "Ineffective", "PhishGuard analyses the page in the user's own browser, and the server never visits the URL."],
    ["Inject the login form a few seconds after load", "First check sees no form", "The page is checked again as soon as a password field appears."],
    ["Put the login form in an iframe from another domain", "Form fields are not seen in the top page", "Iframes and hidden iframes are counted, but the iframe content is not analysed (limitation)."],
    ["Look-alike letters (paypa1, rnicrosoft, Cyrillic letters)", "Detected", "Homoglyph normalisation, edit distance, and the punycode rule."],
    ["Tune the URL to look benign (.com, HTTPS, short name)", "Lowers the URL score", "The page features and rules still apply; the URL is only part of the decision."],
    ["Page script removes the banner", "Banner disappears", "The banner is in a closed Shadow DOM, so CSS cannot hide it, but a script could remove the element. The toolbar icon stays red because it is outside the page's reach."]],
    [2700, 2526, 3800]),
  Caption("Table 7. Evasion techniques and how far they work"),
  H2("5.3 Security of PhishGuard itself"),
  B("**Local only:** the server binds to 127.0.0.1, so it cannot be reached from the network."),
  B("**Origin check:** requests with a web-page Origin are rejected with 403, so a malicious website cannot use the local API through the victim's browser. JSON requests also trigger a CORS preflight, which the server does not approve."),
  B("**Input validation:** only http and https URLs up to 4,096 characters are accepted, the request body is limited to 64 KB, and every page feature is converted to a number and clamped to a safe range. A page therefore cannot push extreme values into the model."),
  B("**No server-side fetching:** the server never downloads the checked URL. This avoids SSRF, never contacts the attacker's server, and is not affected by cloaking."),
  B("**Availability:** WHOIS lookups run in a thread pool with a 4-second time limit and a 24-hour cache. The extension has a 6-second timeout and an offline rule fallback, so a slow or dead server never leaves the user unprotected."),
  B("**Privacy:** the `#fragment` is removed from URLs, whitelisted sites are never sent, and checked URLs are not stored on disk."),
  B("**Safe UI:** all text shown in the banner and popup is escaped or set with `textContent`, so a malicious page title or URL cannot inject script into the extension."),
  B("**Minimal permissions:** the extension asks only for `storage`, `tabs`, and host access to `127.0.0.1:5000`."),
  H2("5.4 Limitations"),
  B("The training data has strong biases (Section 3.2). The test-set accuracy of over 99% is optimistic. The real-world tests in Section 4 are the more honest measure."),
  B("Page features are read from the live DOM by the extension, while PhiUSIIL computed them from raw HTML, so counts can differ slightly on JavaScript-heavy pages."),
  B("The look-alike list covers 35 brands; a brand that is not on the list is only caught by the other signals."),
  B("WHOIS data is sometimes hidden or rate-limited, and some country TLDs do not return creation dates."),
  B("The project is a prototype: Flask's development server is for a single local user, and only Chrome is supported (as stated in the proposal)."),
  H2("5.5 Lessons learned"),
  B("A high test score does not mean a good detector. Our first URL model scored 98% F1 on the test set but flagged 98% of real inner pages. Real use must be tested with data from real use."),
  B("Combining ML with security rules gives explanations the user can understand and covers cases the data never showed."),
  B("Sharing one feature-extraction module between training and the live server, and checking that the JavaScript and Python versions agree, avoids silent train/serve differences."),
  B("False positives matter as much as detection: every design decision was checked against the Tranco and inner-page false-alarm tests."),
);

// 6 Changes from proposal
children.push(
  H1("6. Changes from the Proposal"),
  table([["Proposal", "Final project", "Reason"],
    ["URL features: length, '@', subdomains, HTTPS, suspicious words …", "The model uses registered-domain features; length, '@', subdomains and words are rules", "Dataset bias (Section 3.2a)"],
    ["Tranco list used for testing", "Also used as a popular-site reputation list (top 10k)", "Platform-hosted phishing biases the model against big sites (Section 3.2c); testing uses sites outside the list"],
    ["—", "Popup \"check a link before opening it\"", "Lets the user check a link without visiting it; useful for the demo"],
    ["—", "Re-check when a password field appears", "Phishing kits often add the form after the page loads"]], [2800, 3226, 3000]),
  Caption("Table 8. Differences from the proposal"),
);

// 7 How to run
children.push(
  H1("7. How to Run"),
  P("Full instructions are in `README.md`. In short (Windows, Python 3.10 or newer):"),
  N("`python -m venv venv`, then `venv\\Scripts\\activate`, then `pip install -r requirements.txt`", "run"),
  N("Put `PhiUSIIL_Phishing_URL_Dataset.csv` and Tranco `top-1m.csv` in the `data/` folder", "run"),
  N("`python ml/train.py` and `python ml/build_allowlist.py` (about 5–10 minutes, CPU only)", "run"),
  N("`python server/app.py` (keep this terminal open)", "run"),
  N("In Chrome, open `chrome://extensions`, turn on Developer mode, click Load unpacked, and select the `extension` folder", "run"),
  N("To test, open `http://127.0.0.1:5000/demo/fake-login.html`", "run"),
);

// 8 Contributions
children.push(
  H1("8. Team Contributions"),
  P("**Aima Aftab (23L-0536) — Chrome extension:** page feature extraction (`content.js`), warning banner, background worker with caching, whitelist and icon states, the JavaScript offline rule engine and its parity check with Python, popup with link checker, icons, demo pages, and end-to-end testing in Chrome."),
  P("**Areej Hafeez (23L-0983) — ML and server:** dataset preparation and the bias analysis, shared feature extraction, training and comparison of LR / RF / XGBoost with cross-validation, the Flask API and its input security, the detector's decision logic, WHOIS caching, look-alike detection, the popular-site list, and the Tranco and inner-page evaluations."),
  P("Both members wrote the documentation, the security analysis and the presentation, and reviewed each other's code. Signed individual statements are in `docs/CONTRIBUTIONS.md`."),
);

// References
children.push(
  H1("References"),
  P("[1] Prasad, A., & Chandra, S. (2023). PhiUSIIL Phishing URL Dataset. UCI Machine Learning Repository / Mendeley Data. https://doi.org/10.17632/shwpxscxy2.2"),
  P("[2] Prasad, A., & Chandra, S. (2023). PhiUSIIL: A diverse security profile empowered phishing URL detection framework based on similarity index and incremental learning. Computers & Security, 103545. https://doi.org/10.1016/j.cose.2023.103545"),
  P("[3] Le Pochat, V., et al. (2019). Tranco: A Research-Oriented Top Sites Ranking Hardened Against Manipulation. NDSS 2019. https://tranco-list.eu/"),
  P("[4] Google. Chrome Extensions — Manifest V3 documentation. https://developer.chrome.com/docs/extensions"),
  P("[5] Pedregosa, F., et al. (2011). Scikit-learn: Machine Learning in Python. JMLR 12, 2825–2830."),
);

const doc = new Document({
  creator: "Aima Aftab, Areej Hafeez",
  title: "PhishGuard — Final Report",
  styles: {
    default: { document: { run: { font: FONT, size: 22 } } },
    paragraphStyles: [
      { id: "Heading1", name: "Heading 1", basedOn: "Normal", next: "Normal", quickFormat: true,
        run: { font: FONT, size: 30, bold: true, color: "1F2A44" }, paragraph: { spacing: { before: 320, after: 140 }, keepNext: true, outlineLevel: 0 } },
      { id: "Heading2", name: "Heading 2", basedOn: "Normal", next: "Normal", quickFormat: true,
        run: { font: FONT, size: 24, bold: true, color: "3B6EA5" }, paragraph: { spacing: { before: 220, after: 100 }, keepNext: true, outlineLevel: 1 } },
    ],
  },
  numbering: {
    config: [
      { reference: "bullets", levels: [{ level: 0, format: LevelFormat.BULLET, text: "•", alignment: AlignmentType.LEFT, style: { paragraph: { indent: { left: 540, hanging: 270 } } } }] },
      { reference: "steps", levels: [{ level: 0, format: LevelFormat.DECIMAL, text: "%1.", alignment: AlignmentType.LEFT, style: { paragraph: { indent: { left: 540, hanging: 300 } } } }] },
      { reference: "run", levels: [{ level: 0, format: LevelFormat.DECIMAL, text: "%1.", alignment: AlignmentType.LEFT, style: { paragraph: { indent: { left: 540, hanging: 300 } } } }] },
    ],
  },
  features: { updateFields: true },
  sections: [{
    properties: { page: { size: { width: 11906, height: 16838 }, margin: { top: 1440, bottom: 1440, left: 1440, right: 1440 } } },
    footers: { default: new Footer({ children: [new Paragraph({ alignment: AlignmentType.CENTER, children: [
      new TextRun({ text: "PhishGuard — CS3002 Term Project    |    Page ", size: 16, color: "777777", font: FONT }),
      new TextRun({ children: [PageNumber.CURRENT], size: 16, color: "777777", font: FONT })] })] }) },
    children,
  }],
});

Packer.toBuffer(doc).then((buf) => {
  const out = path.join(ROOT, "docs", "PhishGuard_Report.docx");
  fs.writeFileSync(out, buf);
  console.log("Saved", out);
});
