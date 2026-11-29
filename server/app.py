"""
PhishGuard - Flask back-end and web app.

Run:   python server/app.py          (then open http://127.0.0.1:5000)

Main API (all JSON):
  POST   /api/check         {"url", "page_features"?, "source"?}   check one page / link
  POST   /api/check_links   {"urls": [...]}                        check many links (extension link scanner)
  POST   /api/email         {"text", "sender"?}                    email phishing analyzer
  POST   /api/qr            multipart "image"                      QR code scanner
  GET    /api/history       ?label=&q=&limit=    DELETE /api/history
  GET    /api/stats         analytics            GET /api/info   model results
  GET    /api/feed          threat feed status   POST /api/feed/refresh
  POST   /api/feedback      report a mistake     GET /api/feedback
  GET    /api/demo_samples  unseen test pages for the live accuracy test and the quiz
  GET    /api/health
"""

import json
import os
import random
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from flask import Flask, abort, jsonify, request, send_from_directory

from server.detector import Detector
from server.email_analyzer import analyze_email
from server.qr_scanner import decode_qr
from server.storage import Storage
from server.threat_feed import ThreatFeed

HOST = "127.0.0.1"   # only reachable from this computer
PORT = int(os.environ.get("PHISHGUARD_PORT", 5000))
MAX_URL_LENGTH = 4096
MAX_JSON = 64 * 1024
MAX_EMAIL_JSON = 256 * 1024
MAX_LINKS = 200

SERVER_DIR = os.path.dirname(os.path.abspath(__file__))
ROOT_DIR = os.path.dirname(SERVER_DIR)
WEB_DIR = os.path.join(SERVER_DIR, "web")
DEMO_DIR = os.path.join(SERVER_DIR, "demo")
RESULTS_DIR = os.path.join(ROOT_DIR, "results")
OWN_HOSTS = {f"127.0.0.1:{PORT}", f"localhost:{PORT}"}
OWN_ORIGINS = {"http://" + h for h in OWN_HOSTS}

app = Flask(__name__)
app.json.sort_keys = False   # keep the order of results as computed
app.config["MAX_CONTENT_LENGTH"] = 6 * 1024 * 1024   # QR images; JSON limits are checked per route

feed = ThreatFeed(auto_update=os.environ.get("PHISHGUARD_NO_FEED") != "1")
detector = Detector(use_whois=os.environ.get("PHISHGUARD_NO_WHOIS") != "1", feed=feed)
storage = Storage(os.environ.get("PHISHGUARD_DB"))


# ---------------------------------------------------------------- security
@app.before_request
def protect_api():
    """
    * Origin check: only our extension, our own web app, or tools without an
      Origin header (curl, Python) may use the API.  A random website open in the
      browser cannot call it (stops CSRF-style abuse of the local server).
    * Host check: the API answers only to 127.0.0.1 / localhost.  This blocks
      DNS-rebinding attacks, where an attacker's domain is pointed at 127.0.0.1
      to read the API as "same origin".
    """
    if not request.path.startswith("/api/"):
        return None
    if request.host not in OWN_HOSTS:
        return jsonify({"error": "host not allowed"}), 403
    origin = request.headers.get("Origin")
    if origin is not None and not origin.startswith("chrome-extension://") and origin not in OWN_ORIGINS:
        return jsonify({"error": "origin not allowed"}), 403
    return None


@app.after_request
def security_headers(resp):
    resp.headers["X-Content-Type-Options"] = "nosniff"
    resp.headers["X-Frame-Options"] = "DENY"
    resp.headers["Referrer-Policy"] = "no-referrer"
    if request.path == "/" or request.path.startswith("/web/"):
        resp.headers["Content-Security-Policy"] = (
            "default-src 'self'; img-src 'self' data: blob:; style-src 'self' 'unsafe-inline'; script-src 'self'; "
            "connect-src 'self'; frame-ancestors 'none'")
    return resp


def json_body(limit=MAX_JSON):
    if request.content_length is not None and request.content_length > limit:
        abort(413)
    data = request.get_json(silent=True)
    return data if isinstance(data, dict) else None


def valid_url(url):
    return (isinstance(url, str) and url.strip() and len(url) <= MAX_URL_LENGTH
            and url.strip().lower().startswith(("http://", "https://")))


# ---------------------------------------------------------------- web app
@app.get("/")
def web_app():
    return send_from_directory(WEB_DIR, "index.html")


@app.get("/web/<path:name>")
def web_files(name):
    return send_from_directory(WEB_DIR, name)


@app.get("/results/<name>")
def result_images(name):
    if not name.endswith(".png"):
        abort(404)
    return send_from_directory(RESULTS_DIR, name)


@app.get("/demo/<path:name>")
def demo(name):
    """Harmless local test pages for the in-class demonstration."""
    return send_from_directory(DEMO_DIR, name)


# ---------------------------------------------------------------- checking
@app.post("/api/check")
def check():
    data = json_body()
    if data is None:
        return jsonify({"error": "send JSON: {\"url\": ..., \"page_features\": {...}}"}), 400
    url = data.get("url")
    if not valid_url(url):
        return jsonify({"error": "invalid url (only http and https links can be checked)"}), 400
    page = data.get("page_features")
    result = detector.check(url.strip(), page, use_whois=data.get("whois") is not False)
    if data.get("record") is not False:   # the live accuracy test and the quiz are not recorded
        source = "browser" if isinstance(page, dict) else data.get("source", "web")
        storage.add_check(result, source)
    return jsonify(result)


@app.post("/api/check_links")
def check_links():
    """Link scanner: check all links of a page by URL only (nothing is opened)."""
    data = json_body()
    urls = data.get("urls") if data else None
    if not isinstance(urls, list):
        return jsonify({"error": "send JSON: {\"urls\": [...]}"}), 400
    seen, flagged, checked = set(), [], 0
    for url in urls[:MAX_LINKS]:
        if not valid_url(url) or url in seen:
            continue
        seen.add(url)
        r = detector.check(url.strip(), None, use_whois=False, explain=False)
        checked += 1
        if r["label"] in ("phishing", "suspicious"):
            flagged.append({"url": url, "domain": r["domain"], "label": r["label"],
                            "probability": r["phishing_probability"], "reasons": r["reasons"][:3]})
            storage.add_check(r, "page_links")
    return jsonify({"checked": checked, "flagged": flagged})


@app.post("/api/email")
def email():
    data = json_body(MAX_EMAIL_JSON)
    if data is None or not isinstance(data.get("text"), str) or not data["text"].strip():
        return jsonify({"error": "paste the email text"}), 400
    result = analyze_email(data["text"], data.get("sender", ""), detector)
    storage.add_check({"domain": (result["sender"] or {}).get("domain", "email"), "label": result["label"],
                       "phishing_probability": None, "reasons": result["reasons"]}, "email")
    return jsonify(result)


@app.post("/api/qr")
def qr():
    file = request.files.get("image")
    if file is None:
        return jsonify({"error": "upload an image with the field name 'image'"}), 400
    try:
        texts = decode_qr(file.read())
    except RuntimeError as e:
        return jsonify({"error": str(e)}), 501
    except ValueError as e:
        return jsonify({"error": str(e)}), 400
    if not texts:
        return jsonify({"found": False, "message": "No QR code found in the image"})
    items = []
    for text in texts[:5]:
        candidate = text.strip()
        if candidate.lower().startswith("www."):
            candidate = "http://" + candidate
        if valid_url(candidate):
            r = detector.check(candidate, None, use_whois=True)
            storage.add_check(r, "qr")
            items.append({"text": text[:500], "is_link": True, "result": r})
        else:
            items.append({"text": text[:500], "is_link": False})
    return jsonify({"found": True, "codes": items})


# ---------------------------------------------------------------- history, analytics, feedback
@app.get("/api/history")
def history():
    try:
        limit = int(request.args.get("limit", 100))
    except ValueError:
        limit = 100
    return jsonify(storage.history(limit, request.args.get("label"), request.args.get("q")))


@app.delete("/api/history")
def clear_history():
    storage.clear_history()
    return jsonify({"ok": True})


@app.get("/api/stats")
def stats():
    return jsonify(storage.stats())


@app.post("/api/feedback")
def feedback():
    data = json_body()
    if data is None or not data.get("domain"):
        return jsonify({"error": "send JSON: {\"domain\", \"label\", \"verdict\", \"comment\"?}"}), 400
    try:
        storage.add_feedback(data["domain"], data.get("label", ""), data.get("verdict", ""), data.get("comment", ""))
    except ValueError as e:
        return jsonify({"error": str(e)}), 400
    return jsonify({"ok": True})


@app.get("/api/feedback")
def feedback_list():
    return jsonify(storage.feedback_list())


# ---------------------------------------------------------------- threat feed, model info
@app.get("/api/feed")
def feed_status():
    return jsonify(feed.status())


@app.post("/api/feed/refresh")
def feed_refresh():
    ok = feed.refresh()
    return jsonify(dict(feed.status(), ok=ok))


@app.get("/api/info")
def info():
    keys = ["selected_model", "selection_rule", "dataset_rows", "train_rows", "test_rows", "features",
            "results", "url_only_model", "url_only_results", "url_only_candidates", "cv_f1",
            "path_bias_experiment", "leakage_check_top10", "top_features"]
    data = {k: detector.info.get(k) for k in keys}
    for name in ("tranco_results.json", "inner_pages_results.json"):
        path = os.path.join(RESULTS_DIR, name)
        if os.path.exists(path):
            with open(path, encoding="utf-8") as f:
                data[name.replace(".json", "")] = json.load(f)
    return jsonify(data)


@app.get("/api/demo_samples")
def demo_samples():
    """Random unseen test-set pages (half phishing, half legitimate)."""
    path = os.path.join(SERVER_DIR, "models", "demo_samples.json")
    if not os.path.exists(path):
        return jsonify([])
    with open(path, encoding="utf-8") as f:
        samples = json.load(f)
    try:
        n = max(2, min(int(request.args.get("n", 20)), 40))
    except ValueError:
        n = 20
    phish = [s for s in samples if s["actual"] == "phishing"]
    legit = [s for s in samples if s["actual"] == "legitimate"]
    pick = random.sample(phish, min(n // 2, len(phish))) + random.sample(legit, min(n - n // 2, len(legit)))
    random.shuffle(pick)
    return jsonify(pick)


@app.get("/api/health")
def health():
    f = feed.status()
    return jsonify({
        "status": "ok",
        "model": detector.model_name,
        "url_model": detector.url_only["name"] if detector.url_only else None,
        "whois": bool(detector.whois),
        "feed_entries": f["entries"],
        "feed_updated": f["updated_at"],
    })


@app.errorhandler(413)
def too_large(_):
    return jsonify({"error": "request too large"}), 413


if __name__ == "__main__":
    print(f"PhishGuard server on http://{HOST}:{PORT}  (model: {detector.model_name})")
    print("Open http://127.0.0.1:5000 in Chrome for the web app.")
    app.run(host=HOST, port=PORT, debug=False, threaded=True)
