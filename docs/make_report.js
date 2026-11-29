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
const urlc = metrics.url_only_candidates || {};
const shot = (f) => path.join(ROOT, "docs/img", f);

const children = [];

// ---------- title page ----------
children.push(
  new Paragraph({ alignment: AlignmentType.CENTER, spacing: { before: 600, after: 120 }, children: [new TextRun({ text: "CS3002 Information Security (Fall 2026)", size: 28, font: FONT })] }),
  new Paragraph({ alignment: AlignmentType.CENTER, spacing: { after: 600 }, children: [new TextRun({ text: "Term Project - Final Report", size: 26, font: FONT, color: "555555" })] }),
  image(path.join(ROOT, "extension/icons/safe-128.png"), 110),
  new Paragraph({ alignment: AlignmentType.CENTER, spacing: { before: 300, after: 120 }, children: [new TextRun({ text: "PhishGuard", bold: true, size: 56, font: FONT, color: "1F2A44" })] }),
  new Paragraph({ alignment: AlignmentType.CENTER, spacing: { after: 700 }, children: [new TextRun({ text: "Phishing Website Detection Using Machine Learning", size: 30, font: FONT })] }),
  table([["Name", "Roll No.", "Section"], ["Aima Aftab", "23L-0536", "BCS-7K"], ["Areej Hafeez", "23L-0983", "BCS-7K"]], [3626, 2700, 2700]),
  new Paragraph({ alignment: AlignmentType.CENTER, spacing: { before: 900 }, children: [new TextRun({ text: "National University of Computer and Emerging Sciences", size: 24, font: FONT })] }),
  new Paragraph({ alignment: AlignmentType.CENTER, children: [new TextRun({ text: "Department of Computer Science, Lahore Campus", size: 24, font: FONT })] }),
  new Paragraph({ alignment: AlignmentType.CENTER, spacing: { before: 120 }, children: [new TextRun({ text: "November 2026", size: 24, font: FONT })] }),
  new Paragraph({ children: [new PageBreak()] }),
  new Paragraph({ children: [new TextRun({ text: "Contents", bold: true, size: 30, font: FONT, color: "1F2A44" })], spacing: { after: 200 } }),
  ...[["1.", "Introduction"], ["2.", "System Architecture"], ["3.", "Dataset and Machine Learning"], ["4.", "Testing on Real Websites"],
      ["5.", "Security Analysis"], ["6.", "Changes from the Proposal"], ["7.", "How to Run"], ["8.", "Team Contributions"], ["", "References"]]
    .map(([n, t]) => new Paragraph({ spacing: { after: 140 }, children: [new TextRun({ text: (n ? n + "  " : "") + t, font: FONT, size: 24, bold: true })] })),
  new Paragraph({ children: [new PageBreak()] }),
);

// ---------- 1 ----------
children.push(
  H1("1. Introduction"),
  P("Phishing websites copy the look of banks, email services and university portals to steal passwords and card details. Browsers mostly use blacklists of reported sites, but a new phishing site is usually online for only a few hours or days, so it is often not on any list yet."),
  P("**PhishGuard** is a Chrome extension with a Flask back-end that checks every website the user opens and labels it as **safe**, **suspicious** or **phishing**, with the reasons. It does not depend on a blacklist. It combines a machine learning model, trained on the PhiUSIIL Phishing URL Dataset, with security rules such as domain age, look-alike brand domains and password forms that send data to another website. On a flagged page, **Password Guard** stops the user from typing or sending a password."),
  P("PhishGuard also includes a **web app** with a URL scanner, an email analyzer, a QR code scanner, history, analytics and threat intelligence pages; **explainable AI** that shows why the model decided; **brand impersonation** detection; a **live threat feed** of known phishing URLs; and a **link scanner** in the extension that marks dangerous links on any page."),
  P("The extension reads the page that the user has already opened, so the server never visits a suspicious website itself. The server runs only on the user's own computer, so the browsing history is never sent to the internet."),
);

// ---------- 2 ----------
children.push(
  H1("2. System Architecture"),
  image(path.join(ROOT, "docs/img/architecture.png"), 540),
  Caption("Figure 1. PhishGuard architecture"),
  H2("2.1 Components"),
  P("**Chrome extension (Manifest V3)**"),
  B("`content.js` runs in every page. It reads 20 features from the page (password fields, where forms send data, links, iframes, title, favicon and so on), shows the warning banner, and runs Password Guard."),
  B("`background.js` checks the user's whitelist and a short cache, sends the URL and page features to the server, and sets the toolbar icon colour (green, orange or red). If the server does not answer within 6 seconds, it uses the offline rules."),
  B("`rules.js` is a JavaScript copy of the security rules, used when the server is not running."),
  B("The popup shows the result, the reasons and the phishing probability, the whitelist, and a \"check a link before opening it\" box."),
  P("**Flask server (runs on 127.0.0.1 only)**"),
  B("`app.py` provides the API (`/api/check`) with input checks, and serves the dashboard and the demo page."),
  B("`detector.py` combines the ML model, the rules, the domain age and the popular-site list into the final label and reasons."),
  B("`core/features.py` and `core/rules.py` contain the feature extraction and the rules. The same code is used for training and for the live server, so the features are always computed in the same way."),
  B("`threat_feed.py` downloads the OpenPhish feed of known phishing URLs every hour (blacklist part of the hybrid system)."),
  B("`email_analyzer.py` and `qr_scanner.py` analyse pasted emails and uploaded QR code images; `storage.py` keeps the local history (domains only) in SQLite."),
  B("The web app (`http://127.0.0.1:5000`) has 9 pages: Home, URL Scanner, Email Analyzer, QR Code Scanner, History, Analytics, Threat Intelligence, Model & Research, and Security & Privacy."),
  H2("2.2 How a page is checked"),
  N("The user opens a page. When it has loaded, `content.js` reads the page features."),
  N("`background.js` skips the check if the site is on the whitelist. Otherwise it removes the `#fragment` from the URL and sends the URL and page features to the server."),
  N("The server computes 13 URL features from the registered domain and runs the ML model on all 34 features."),
  N("The server runs the security rules and looks up the domain age (RDAP over HTTPS, with WHOIS as a fallback, a 24-hour cache and a 4-second limit). It also checks whether the site is in the popular-site list."),
  N("The detector applies the decision rules (Table 1) and returns the label and the reasons."),
  N("The extension colours the icon and, for suspicious or phishing pages, shows the banner and turns on Password Guard."),
  H2("2.3 Decision rules"),
  table([["Condition", "Label"],
    ["Site is on the user's whitelist", "Trusted (not sent to the server)"],
    ["URL is on the OpenPhish threat feed", "Phishing"],
    ["Site is in the popular-site list (Tranco top 10,000)", "Safe, or Suspicious if a strong rule fires"],
    ["Model ≥ 0.85 and the domain is not older than 1 year, OR model ≥ 0.5 with a strong rule, OR 2 or more strong rules", "Phishing"],
    ["Model ≥ 0.5, OR 1 strong rule, OR 2 or more weak rules on a domain younger than 1 year", "Suspicious"],
    ["Otherwise", "Safe"]], [6626, 2400]),
  Caption("Table 1. How the model and the rules are combined"),
  P("**Strong rules:** URL or website on the threat feed, page that calls itself a brand (title, heading or logo text) and asks for a password but is not on that brand's domain, brand icon loaded from the brand's own website, look-alike brand domain (for example paypa1.com), brand name in a subdomain, raw public IP address, punycode domain, password form that sends data to another website, password asked over HTTP, domain younger than 30 days. **Weak rules:** '@' in the URL, many subdomains, abused TLD (.xyz, .top, …), free hosting, very long URL, words like 'login' or 'verify', hidden iframes, most links external or empty, domain younger than 180 days."),
  P("Rules give reasons that a user can understand. They also cover cases that the dataset does not show well, which is important because of the dataset problems described in Section 3.2."),
  H2("2.4 Features"),
  table([["Group", "Features", "Source"],
    ["URL (13)", "domain length, hyphens, digits, digit ratio, entropy, login words in the domain, TLD length, abused TLD, free hosting, IP address, port, punycode, HTTPS", "Computed by the server from the registered domain"],
    ["Page (19)", "password field, form sending to another site, hidden fields, submit button, iframes, external / own / empty links, title, favicon, description, copyright, social links, images, CSS, scripts, words bank / pay / crypto", "Read by content.js; PhiUSIIL columns for training"],
    ["Derived (2)", "external-link ratio, own-link ratio", "Computed from the link counts"]], [1400, 4826, 2800]),
  Caption("Table 2. The 34 model features"),
);

// ---------- 3 ----------
children.push(
  H1("3. Dataset and Machine Learning"),
  H2("3.1 Dataset"),
  P(`We used the PhiUSIIL Phishing URL Dataset (235,795 URLs with URL and page features). After removing duplicate URLs, **${num(metrics.dataset_rows)}** samples were left (100,520 phishing and 134,850 legitimate). We split the data 80/20 (stratified) into ${num(metrics.train_rows)} training and ${num(metrics.test_rows)} test samples. We only used features that the extension can also compute from a live page, so columns such as URLSimilarityIndex and LineOfCode were not used.`),
  H2("3.2 Problems we found in the dataset"),
  P("Before training the final model we checked how the data was collected and found three problems. Each one gives a very high test score but would make the extension fail on real websites."),
  P("**(a) Every legitimate URL is a home page.** All 134,850 legitimate URLs look like `https://www.site.com`, with no path and no other subdomain, while 60% of phishing URLs have a path. A model can learn \"URL has a path = phishing\". We tested this with a URL-only Random Forest on the test set and on 107 real legitimate inner pages that we collected (github.com/login, accounts.google.com, Daraz product pages and others):"),
  table([["URL features used", "Test F1", "Test false-positive rate", "Real inner pages flagged"],
    ...Object.entries(bias).map(([k, v]) => [k, f4(v.test_f1), pct(v.test_fpr), pct(v.real_inner_pages_flagged, 1)])],
    [3926, 1400, 1700, 2000], { highlight: (i) => i === 1 }),
  Caption("Table 3. Path and subdomain features look better on the dataset but fail on real pages"),
  P(`With path features the test F1 is ${f4(Object.values(bias)[2].test_f1)}, but **${pct(Object.values(bias)[2].real_inner_pages_flagged, 1)}** of normal pages are flagged. So our model only uses features of the registered domain (for example \"google.com\" for \"accounts.google.com\"). Path and subdomain signals are still used, but only as rules.`),
  P("**(b) Many phishing pages were already taken down when they were crawled.** 46.5% of phishing pages have 10 lines of HTML or less, while no legitimate page does. So the page features mostly measure how \"full\" a page is. One feature alone already gives very high accuracy:"),
  table([["One feature alone (decision tree, depth 3)", "Test accuracy"],
    ...Object.entries(metrics.leakage_check_top10).slice(0, 5).map(([k, v]) => [k, pct(v)])], [6026, 3000]),
  Caption("Table 4. Accuracy of one page feature alone"),
  P("This is why we do not trust the model alone. The final label also uses security rules and the domain age (Table 1)."),
  P("**(c) Phishing is often hosted on big platforms.** Many phishing URLs are on docs.google.com (Google Forms), pantheonsite.io, bit.ly and similar platforms, where anyone can publish a page. So we built the popular-site list from the Tranco top 10,000 and removed the risky parts using only the training data: platforms with phishing on many user subdomains are removed completely (47 platforms), and hosts where the phishing was concentrated are marked as untrusted (45 hosts, for example docs.google.com, forms.office.com and bit.ly). After this, only 0.37% of the test-set phishing pages are on a trusted host. Before this step, 4.8% were."),
  H2("3.3 Training and model selection"),
  P("We trained Logistic Regression (with scaling), Random Forest and XGBoost. Each model was tuned with randomized search (8 settings) and 5-fold cross-validation on a 60,000-row sample of the training set, and then retrained on the full training set. **The model was chosen by cross-validation F1 only; the test set was used only once, to report the results.**"),
  table([["Model", "Cross-validation F1"], ...models.map((m) => [m === best ? m + " (selected)" : m, f4(metrics.cv_f1[m])])], [5026, 4000], { highlight: (i) => models[i - 1] === best }),
  Caption("Table 5. Cross-validation F1 used for model selection"),
  P(`A second, URL-only model is used when the page itself is not available (the link checker). For this model, false alarms on real websites matter most, so it was chosen by its false-alarm rate on separate Tranco validation sites (ranks 20,001-30,000), among the models whose cross-validation F1 is within 0.02 of the best. The selected URL-only model is **${metrics.url_only_model}**.`),
  table([["URL-only model", "Cross-validation F1", "False alarms on validation sites"],
    ...Object.entries(urlc).map(([k, v]) => [k === metrics.url_only_model ? k + " (selected)" : k, f4(v.cv_f1), pct(v.tranco_validation_fpr)])], [3626, 2700, 2700]),
  Caption("Table 6. Choosing the URL-only model"),
  H2("3.4 Results on the test set"),
  table([["Model", "Acc.", "Prec.", "Recall", "F1", "FPR", "AUC", "ms/page"],
    ...models.map((m) => [m === best ? m + " ✓" : m, pct(res[m].accuracy), pct(res[m].precision), pct(res[m].recall), f4(res[m].f1), pct(res[m].fpr), f4(res[m].roc_auc), res[m].single_page_ms.toFixed(1)])],
    [2226, 1000, 1000, 900, 900, 800, 1000, 1200], { highlight: (i) => models[i - 1] === best }),
  Caption(`Table 7. Results on the test set (${num(metrics.test_rows)} pages). ✓ = selected model`),
  P(`**${best}** found ${pct(b.recall)} of the phishing pages with a false-positive rate of ${pct(b.fpr)} (${num(b.fp)} of ${num(b.fp + b.tn)} legitimate pages). It missed ${num(b.fn)} phishing pages. One page takes about ${b.single_page_ms.toFixed(0)} ms to classify. Random Forest is almost as good, but ${best} is faster. The URL-only model reaches F1 ${f4(metrics.url_only_results.f1)}, which is lower because it does not see the page.`),
  image(path.join(ROOT, "results/confusion_matrices.png"), 560),
  Caption("Figure 2. Confusion matrices on the test set"),
  image(path.join(ROOT, "results/roc_curves.png"), 360),
  Caption("Figure 3. ROC curves on the test set"),
  image(path.join(ROOT, "results/feature_importance.png"), 430),
  Caption(`Figure 4. Most important features of ${best}`),
  P("The most important features are the link counts, social links and HTTPS, which matches finding (b): the model mostly learns how complete a page looks."),
  P(`**Mistakes:** looking at the ${num(b.fn)} missed phishing pages, most are on hacked real websites (for example pages under wp-content/ of a normal WordPress site), where the domain and the page look normal. Most of the ${num(b.fp)} false alarms are small, simple legitimate sites with few links. Both kinds of mistake are listed in results/misclassified.csv.`),
);

// ---------- 4 ----------
children.push(
  H1("4. Testing on Real Websites"),
  P("Because of the dataset problems, a high test score is not enough. We also tested PhishGuard on real legitimate websites. All of these sites are legitimate, so every warning is a false alarm."),
  H2("4.1 Popular websites (Tranco list)"),
  P("Domains that also appear in the training data were removed first. Test A runs only the URL-only ML model on the top 10,000 sites. Test B runs the full PhishGuard system on ranks 10,001-20,000, which are not in the popular-site list, so the list cannot hide any false alarms. Domain age lookups were turned off in these tests, so they show the worst case."),
  table([["Test", "Sites", "Safe", "Suspicious", "Phishing", "Any warning"],
    ["A. ML model only, top 10k", num(A.sites_tested), num(A.safe), "-", num(A.phishing), pct(A.false_alarm_rate_any_warning)],
    ["B. Full system, ranks 10k-20k", num(Bt.sites_tested), num(Bt.safe), num(Bt.suspicious), num(Bt.phishing), pct(Bt.false_alarm_rate_any_warning)]],
    [3126, 1000, 1100, 1300, 1100, 1400]),
  Caption("Table 8. False alarms on legitimate websites"),
  P(`Only ${pct(Bt.false_alarm_rate_phishing)} of these sites were labelled phishing; most other warnings are only \"suspicious\". When we looked at the list (results/tranco_false_alarms.csv), most of these domains really look unusual: random or number-heavy names, punycode, and cheap TLDs such as .xyz, .top and .live. In an earlier run we also found false alarms caused by our brand rule (google.si, rappler.com, cloud.ru) and fixed the rule.`),
  H2("4.2 Real inner pages"),
  P("On the 107 real inner pages (login pages, inboxes, articles, dashboards), the URL-only model alone warned on 1 page (zoom.us/signin). The full system warned on 0 pages after we added the host-level popular-site list and the domain-age rule for weak signals."),
  H2("4.3 Testing the extension"),
  B("The demo phishing page is labelled phishing with the reasons: password sent to another website, password over HTTP, hidden iframe, and the ML score. The icon turns red."),
  B("Password Guard: on the demo page, typing in the password box and pressing the submit button are both blocked. After \"I understand the risk\", typing works. On a safe login page, typing is not blocked."),
  B("With the server stopped, the demo page is still flagged by the offline rules."),
  B("Real sites (google.com, github.com/login, wikipedia.org, nu.edu.pk) are safe."),
  B("Link checker: paypa1-account-verify.com is phishing (look-alike PayPal domain); cheap-deals-online.store is suspicious; github.com/login is safe."),
  B("Live accuracy test on the dashboard: 20 random unseen test-set pages (10 phishing, 10 legitimate) are checked by the full system; repeated runs gave 19-20 out of 20 correct."),
  B("The Python and JavaScript versions of the brand rule were compared on 40,000 domains with no differences, and 19 unit tests pass."),
);
const imgs = [["banner.png", "Figure 5. Warning banner on the demo phishing page", 520], ["password_guard.png", "Figure 6. Password Guard blocking a password on the demo page", 520]];
for (const [f, cap, w] of imgs) if (fs.existsSync(shot(f))) children.push(image(shot(f), w), Caption(cap));
children.push(
  H2("4.4 Testing the new features"),
  P("**Brand impersonation:** we made a fake \"PayPal: Log in\" page with many links and the PayPal icon loaded from paypalobjects.com, on an unrelated domain. The ML model gave only **40%**, because the page looked complete, but the two impersonation rules labelled it **phishing**. This shows why ML and rules are combined."),
  P("**Explainable AI:** for every check, each model feature is replaced by its typical value on legitimate sites and the change in the score is shown as a red (towards phishing) or green (towards safe) bar."),
  P("**Email analyzer:** a fake PayPal email sent from a Gmail address, with a link that shows paypal.com but goes to paypa1-account-verify.com, was labelled phishing with four reasons; a normal university email was safe. The visible link text is not treated as a link."),
  P("**QR scanner:** a QR code containing a phishing URL was decoded and labelled phishing; a QR code with plain text was reported as text, not a link; a non-image file was rejected."),
  P("**Threat feed:** URLs on the feed are labelled phishing even on Google Forms, while other Google Forms are not affected. When the download fails, the last list is kept and everything else keeps working."),
  P("**Link scanner:** on a test webmail page with four external links, the two phishing links were found and outlined in red."),
  P("**Security tests:** a request with another website's Origin and a request with a foreign Host header (DNS rebinding) were both rejected (403); an oversized request was rejected (413); a SQL injection attempt in the history search returned nothing. 27 unit tests pass."),
);
const imgs2 = [["webapp_scan.png", "Figure 7. Web app: URL scanner with explainable AI", 520], ["webapp_email.png", "Figure 8. Web app: email analyzer", 520], ["popup_v2.png", "Figure 9. Extension popup with explanation, report button and link scanner", 250]];
for (const [f, cap, w] of imgs2) if (fs.existsSync(shot(f))) children.push(image(shot(f), w), Caption(cap));
children.push(P("Note: the screenshots were taken during development, when Random Forest was the model in use."));

// ---------- 5 ----------
children.push(
  H1("5. Security Analysis"),
  H2("5.1 Threat model"),
  P("The attacker makes a page that looks like a trusted service and wants the user to type a password or card number into it. The attacker controls the page, the URL and the hosting (a new domain, a hacked old domain, or a free platform). PhishGuard runs in the user's browser and sees the page exactly as the user sees it. We assume the user's computer and browser are not already infected."),
  H2("5.2 How an attacker could avoid PhishGuard"),
  table([["Attack", "Effect", "What still protects the user"],
    ["Copy the full HTML of the real site (all links, images, copyright)", "Page features look normal, so the ML score drops", "Rules still catch a look-alike domain, a password form sending to another site, or a new domain. If the password is sent with JavaScript (fetch) instead of a form, Password Guard does not see it (limitation)."],
    ["Use an old, hacked domain", "Domain age looks safe", "The model and rules still run. An old domain only stops the model alone from giving \"phishing\"; it can still give \"suspicious\"."],
    ["Host on a popular platform (Google Forms, OneDrive)", "Could be hidden by the popular-site list", "Abused hosts such as docs.google.com and forms.office.com are excluded from the list. Phishing on other trusted hosts is only caught by strong rules (0.37% of test phishing)."],
    ["Show a clean page to scanners (cloaking)", "Does not work", "PhishGuard checks the page in the user's own browser, and the server never visits the URL."],
    ["Add the login form a few seconds after loading", "First check sees no form", "The page is checked again when a password field appears, and Password Guard works on fields added later."],
    ["Put the login form inside an iframe from another site", "Fields are not seen", "Hidden iframes are counted, but iframe content is not checked (limitation)."],
    ["Look-alike letters (paypa1, rnicrosoft, Cyrillic)", "Detected", "Look-alike letter replacement, edit distance and the punycode rule."],
    ["Copy the page but keep the brand's look", "Page features look normal", "The impersonation rules catch a brand name in the title or logo, or the brand's own icon file, on a domain that is not the brand's."],
    ["Re-use a phishing URL that was already reported", "-", "Caught immediately by the live threat feed."],
    ["Short or link-shortener URLs", "URL tells little", "bit.ly and similar hosts are not trusted; after the redirect the extension checks the real page."],
    ["Page script removes the banner", "Banner disappears", "The banner is in a closed Shadow DOM so CSS cannot hide it, but a script could remove it. The toolbar icon stays red because the page cannot change it."]],
    [2600, 2326, 4100]),
  Caption("Table 9. Possible attacks against PhishGuard"),
  H2("5.3 Security of PhishGuard itself"),
  B("**Local only:** the server listens on 127.0.0.1, so it cannot be reached from the network, and browsing data never leaves the computer."),
  B("**Origin check:** requests coming from normal web pages are rejected (403), so a malicious website cannot use the local API through the user's browser."),
  B("**Input checks:** only http/https URLs up to 4,096 characters are accepted, requests are limited to 64 KB, and page features are converted to numbers and limited to safe ranges."),
  B("**No server-side fetching:** the server never opens the checked URL, so there is no SSRF risk and no contact with the attacker."),
  B("**Availability:** domain-age lookups have a 4-second limit and a 24-hour cache; the extension has a 6-second timeout and offline rules, so a slow or stopped server never leaves the user without protection."),
  B("**Privacy:** the #fragment is removed from URLs, whitelisted sites are never sent, and the history can be cleared at any time."),
  B("**Host check (DNS rebinding):** the API only answers to 127.0.0.1 or localhost, so an attacker's domain pointed at 127.0.0.1 cannot read it."),
  B("**Safe display:** all text shown in the banner, popup and web app is inserted as plain text, so a page title, URL or email cannot inject script. The web app also sends a strict Content-Security-Policy (no inline scripts) and X-Frame-Options."),
  B("**Database:** history search uses parameterised SQL (no SQL injection); only domains are stored, never full URLs, page content or anything the user typed."),
  B("**Threat feed display:** phishing URLs from the feed are shown defanged (hxxp, [.]) so they cannot be clicked by mistake."),
  B("**Minimal permissions:** the extension only asks for storage, tabs and access to 127.0.0.1:5000."),
  B("**Defense in depth:** the banner warns the user, and Password Guard blocks the password even if the user ignores the banner."),
  H2("5.4 Limitations"),
  B("The dataset has biases (Section 3.2), so the test accuracy of over 99% is higher than the real-world accuracy. The real-website tests in Section 4 are more realistic."),
  B("The extension reads the live page, while PhiUSIIL used the raw HTML, so some counts can be slightly different on pages that use a lot of JavaScript."),
  B("The look-alike check covers 35 brands."),
  B("Domain age is sometimes hidden or not available for some country domains."),
  B("Only the main page is checked, not iframes, and passwords sent with JavaScript instead of a form are not blocked."),
  B("This is a prototype: the server is for one local user and only Chrome is supported."),
  H2("5.5 What we learned"),
  B("A high test score does not mean a good detector. Our first URL model scored 0.98 F1 but flagged 98% of real pages."),
  B("Choosing the model on the test set is a mistake; we used cross-validation for selection and kept the test set only for reporting."),
  B("Combining ML with security rules gives reasons that users can understand and covers cases that the data does not show."),
  B("False alarms matter as much as detection. Every change was checked against the Tranco and inner-page tests."),
);

// ---------- 6 ----------
children.push(
  H1("6. Changes from the Proposal"),
  table([["Proposal", "Final project", "Reason"],
    ["URL features: length, '@', subdomains, HTTPS, suspicious words", "The model uses registered-domain features; length, '@', subdomains and words are rules", "Dataset bias (Section 3.2a)"],
    ["Tranco list for testing", "Also used as a popular-site list (top 10k), without abused platforms and hosts", "Phishing on big platforms (Section 3.2c); testing uses sites outside the list"],
    ["Warning banner", "Banner + Password Guard", "The banner only warns; Password Guard stops the password from being sent"],
    ["-", "Link checker in the popup, server dashboard", "Check a link without opening it; show results in the demo"],
    ["WHOIS domain age", "RDAP over HTTPS first, WHOIS as fallback", "WHOIS (port 43) is often blocked on networks"],
    ["-", "Web app with 9 pages, explainable AI, brand impersonation rules, OpenPhish threat feed, email analyzer, QR scanner, history and analytics, link scanner", "Make the system more complete and closer to real security products"]], [2800, 3226, 3000]),
  Caption("Table 10. Differences from the proposal"),
);

// ---------- 7 ----------
children.push(
  H1("7. How to Run"),
  P("Full steps are in README.md. In short (Windows, Python 3.10 or newer):"),
  N("`python -m venv venv`, then `venv\\Scripts\\activate`, then `pip install -r requirements.txt`", "run"),
  N("Put `PhiUSIIL_Phishing_URL_Dataset.csv` and Tranco `top-1m.csv` in the `data/` folder", "run"),
  N("`python ml/train.py` and `python ml/build_allowlist.py`", "run"),
  N("`python server/app.py` (keep the terminal open)", "run"),
  N("In Chrome, open `chrome://extensions`, turn on Developer mode, click Load unpacked and select the `extension` folder", "run"),
  N("Open `http://127.0.0.1:5000/demo/fake-login.html` to test, and `http://127.0.0.1:5000` for the dashboard", "run"),
);

// ---------- 8 ----------
children.push(
  H1("8. Team Contributions"),
  P("**Overall contribution: Areej Hafeez 65%, Aima Aftab 35%.**"),
  P("**Aima Aftab (23L-0536) - 35%:** Chrome extension (page feature extraction, warning banner, background worker, whitelist and icon states, offline rules and their check against Python, popup with link checker, icons, demo page), the QR code scanner, the email analyzer, and the history and analytics (SQLite storage and the History and Analytics pages)."),
  P("**Areej Hafeez (23L-0983) - 65%:** dataset preparation and bias analysis, feature extraction, training and comparison of the three models, the Flask API and its security, the decision logic, domain age (RDAP/WHOIS), look-alike and brand impersonation rules, the popular-site list, Password Guard, the web app, explainable AI, the threat feed, the extension link scanner and popup upgrades, and the evaluations."),
  P("Both members wrote the documentation and the security analysis, prepared the presentation, and reviewed each other's code. Signed statements are in docs/CONTRIBUTIONS.md."),
);

// ---------- references ----------
children.push(
  H1("References"),
  P("[1] Prasad, A., & Chandra, S. (2023). PhiUSIIL Phishing URL Dataset. UCI Machine Learning Repository. https://doi.org/10.17632/shwpxscxy2.2"),
  P("[2] Prasad, A., & Chandra, S. (2023). PhiUSIIL: A diverse security profile empowered phishing URL detection framework based on similarity index and incremental learning. Computers & Security, 103545."),
  P("[3] Le Pochat, V., et al. (2019). Tranco: A Research-Oriented Top Sites Ranking Hardened Against Manipulation. NDSS 2019. https://tranco-list.eu/"),
  P("[4] Google. Chrome Extensions - Manifest V3 documentation. https://developer.chrome.com/docs/extensions"),
  P("[5] ICANN. Registration Data Access Protocol (RDAP). https://www.icann.org/rdap"),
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
