"""
PhishGuard - Flask back-end.

Run:   python server/app.py
API:   POST /api/check   {"url": "...", "page_features": {...}}
       GET  /api/health
"""

import json
import os
import random
import sys
import time
from collections import deque

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from flask import Flask, jsonify, request, send_from_directory

from server.detector import Detector

MAX_URL_LENGTH = 4096
HOST = "127.0.0.1"   # only reachable from this computer
PORT = int(os.environ.get("PHISHGUARD_PORT", 5000))

app = Flask(__name__)
app.config["MAX_CONTENT_LENGTH"] = 64 * 1024  # reject very large requests
detector = Detector(use_whois=os.environ.get("PHISHGUARD_NO_WHOIS") != "1")
SERVER_DIR = os.path.dirname(os.path.abspath(__file__))
DEMO_DIR = os.path.join(SERVER_DIR, "demo")
OWN_ORIGINS = {f"http://127.0.0.1:{PORT}", f"http://localhost:{PORT}"}

# Last 20 checks for the dashboard: RAM only, registered domain + label only.
recent = deque(maxlen=20)


def origin_allowed():
    """Only our extension, our own dashboard, or tools with no Origin (curl) may call
    the API. Stops a random website from using the local server through the browser."""
    origin = request.headers.get("Origin")
    return origin is None or origin.startswith("chrome-extension://") or origin in OWN_ORIGINS


@app.get("/")
def dashboard():
    return send_from_directory(SERVER_DIR, "dashboard.html")


@app.get("/api/info")
def info():
    keys = ["selected_model", "selection_rule", "dataset_rows", "train_rows", "test_rows",
            "features", "results", "url_only_model"]
    return jsonify({k: detector.info.get(k) for k in keys})


@app.get("/api/demo_samples")
def demo_samples():
    """Random unseen test-set pages (half phishing, half legitimate) for the dashboard."""
    path = os.path.join(SERVER_DIR, "models", "demo_samples.json")
    if not os.path.exists(path):
        return jsonify([])
    with open(path, encoding="utf-8") as f:
        samples = json.load(f)
    n = min(int(request.args.get("n", 20)), 40)
    phish = [s for s in samples if s["actual"] == "phishing"]
    legit = [s for s in samples if s["actual"] == "legitimate"]
    pick = random.sample(phish, min(n // 2, len(phish))) + random.sample(legit, min(n - n // 2, len(legit)))
    random.shuffle(pick)
    return jsonify(pick)


@app.get("/api/recent")
def recent_checks():
    return jsonify(list(reversed(recent)))


@app.get("/api/health")
def health():
    return jsonify({
        "status": "ok",
        "model": detector.model_name,
        "url_model": detector.url_only["name"] if detector.url_only else None,
        "whois": bool(detector.whois),
    })


@app.post("/api/check")
def check():
    if not origin_allowed():
        return jsonify({"error": "origin not allowed"}), 403
    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        return jsonify({"error": "send JSON: {\"url\": ..., \"page_features\": {...}}"}), 400
    url = data.get("url")
    if not isinstance(url, str) or not url.strip() or len(url) > MAX_URL_LENGTH:
        return jsonify({"error": "invalid url"}), 400
    if not url.lower().startswith(("http://", "https://")):
        return jsonify({"error": "only http and https URLs can be checked"}), 400
    # "whois": false is only used by the dashboard's sample demo, to keep it fast
    result = detector.check(url, data.get("page_features"), use_whois=data.get("whois") is not False)
    if data.get("whois") is not False:  # sample-demo checks are not "browsing", skip them
        recent.append({"time": time.strftime("%H:%M:%S"), "domain": result["domain"], "label": result["label"]})
    return jsonify(result)


@app.get("/demo/<path:name>")
def demo(name):
    """Harmless local test pages for the in-class demonstration."""
    return send_from_directory(DEMO_DIR, name)


if __name__ == "__main__":
    print(f"PhishGuard server on http://{HOST}:{PORT}  (model: {detector.model_name})")
    app.run(host=HOST, port=PORT, debug=False, threaded=True)
