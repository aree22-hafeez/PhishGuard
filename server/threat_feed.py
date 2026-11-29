"""
PhishGuard - live threat intelligence.

Downloads the free OpenPhish community feed (a list of currently active
phishing URLs) when the server starts and then every hour, in a background
thread.  A URL that is on the list is "known phishing"; the ML model and the
rules are for the new phishing that no list knows yet.  Together this is a
hybrid system: blacklist + machine learning.
"""

import os
import threading
import time
from datetime import datetime, timezone

from core.features import get_hostname, get_registered_domain, normalize_url

FEED_URL = "https://openphish.com/feed.txt"
REFRESH_SECONDS = 3600
DATA_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "data")
FEED_FILE = os.path.join(DATA_DIR, "openphish_feed.txt")


def _key(url):
    """Same normalisation for feed URLs and checked URLs (no trailing '/', no #fragment)."""
    return normalize_url(url).rstrip("/")


class ThreatFeed:
    def __init__(self, auto_update=True):
        self.lock = threading.Lock()
        self.urls, self.hosts, self.latest = set(), set(), []
        self.updated_at, self.last_error = None, None
        self._load_file()
        if auto_update:
            threading.Thread(target=self._loop, daemon=True).start()

    # ---------- loading ----------
    def _set(self, lines, updated_at):
        urls, hosts = set(), set()
        for line in lines:
            line = line.strip()
            if not line or line.startswith("#") or not line.lower().startswith(("http://", "https://")):
                continue
            try:
                urls.add(_key(line))
                hosts.add(get_hostname(normalize_url(line)))
            except ValueError:
                continue
        with self.lock:
            self.urls, self.hosts = urls, hosts
            self.latest = [l.strip() for l in lines if l.strip().lower().startswith(("http://", "https://"))][:50]
            self.updated_at = updated_at

    def _load_file(self):
        if not os.path.exists(FEED_FILE):
            return
        with open(FEED_FILE, encoding="utf-8", errors="ignore") as f:
            lines = f.read().splitlines()
        stamp = None
        if lines and lines[0].startswith("# updated:"):
            stamp = lines[0].split(":", 1)[1].strip()
        self._set(lines, stamp)

    def refresh(self):
        """Download the feed. Keeps the old list if the download fails."""
        try:
            import requests
            resp = requests.get(FEED_URL, timeout=20, headers={"User-Agent": "PhishGuard-student-project"})
            resp.raise_for_status()
            lines = resp.text.splitlines()
            if len(lines) < 10:
                raise ValueError("feed looks empty")
            stamp = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
            os.makedirs(DATA_DIR, exist_ok=True)
            with open(FEED_FILE, "w", encoding="utf-8") as f:
                f.write(f"# updated: {stamp}\n" + "\n".join(lines) + "\n")
            self._set(lines, stamp)
            self.last_error = None
            return True
        except Exception as e:
            self.last_error = f"{type(e).__name__}: {e}"[:200]
            return False

    def _loop(self):
        while True:
            self.refresh()
            time.sleep(REFRESH_SECONDS)

    # ---------- lookups ----------
    def lookup(self, url, popular_domains=frozenset()):
        """
        "url"  -> this exact URL is on the feed
        "host" -> other pages of this website are on the feed (not used for
                  popular domains, where one bad page says nothing about the rest)
        None   -> not listed
        """
        key, host = _key(url), get_hostname(normalize_url(url))
        with self.lock:
            if key in self.urls:
                return "url"
            if host in self.hosts and get_registered_domain(host) not in popular_domains:
                return "host"
        return None

    def status(self):
        with self.lock:
            return {"source": "OpenPhish community feed", "entries": len(self.urls), "hosts": len(self.hosts),
                    "updated_at": self.updated_at, "last_error": self.last_error,
                    "latest": list(self.latest[:20])}
