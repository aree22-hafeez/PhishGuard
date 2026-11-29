"""
PhishGuard - local history and feedback (SQLite).

Privacy: only the registered domain is stored, never the full URL, the page
content or anything the user typed.  The database stays on this computer
(server/data/phishguard.db) and can be cleared from the web app.
"""

import atexit
import json
import os
import sqlite3
import threading
import time

DATA_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "data")
SOURCES = {"browser", "link", "web", "email", "qr", "page_links"}
LABELS = {"safe", "suspicious", "phishing", "trusted"}


class Storage:
    def __init__(self, path=None):
        self.path = path or os.path.join(DATA_DIR, "phishguard.db")
        if self.path != ":memory:":
            os.makedirs(os.path.dirname(self.path), exist_ok=True)
        self.lock = threading.Lock()
        self.db = sqlite3.connect(self.path, check_same_thread=False)
        self.db.row_factory = sqlite3.Row
        atexit.register(self.db.close)
        with self.lock:
            self.db.executescript("""
                CREATE TABLE IF NOT EXISTS checks (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    ts REAL NOT NULL,
                    domain TEXT NOT NULL,
                    label TEXT NOT NULL,
                    probability REAL,
                    source TEXT NOT NULL,
                    reasons TEXT
                );
                CREATE INDEX IF NOT EXISTS idx_checks_ts ON checks(ts);
                CREATE TABLE IF NOT EXISTS feedback (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    ts REAL NOT NULL,
                    domain TEXT NOT NULL,
                    label TEXT NOT NULL,
                    verdict TEXT NOT NULL,
                    comment TEXT
                );
            """)
            self.db.commit()

    def add_check(self, result, source):
        source = source if source in SOURCES else "web"
        with self.lock:
            self.db.execute(
                "INSERT INTO checks (ts, domain, label, probability, source, reasons) VALUES (?, ?, ?, ?, ?, ?)",
                (time.time(), str(result.get("domain", ""))[:253], result.get("label", ""),
                 result.get("phishing_probability"), source, json.dumps(result.get("reasons", [])[:5])))
            self.db.commit()

    def history(self, limit=100, label=None, query=None):
        sql, args = "SELECT * FROM checks WHERE 1=1", []
        if label in LABELS:
            sql += " AND label = ?"
            args.append(label)
        if query:
            sql += " AND domain LIKE ?"
            args.append(f"%{query[:100]}%")   # parameterised: no SQL injection
        sql += " ORDER BY id DESC LIMIT ?"
        args.append(max(1, min(int(limit), 1000)))
        with self.lock:
            rows = self.db.execute(sql, args).fetchall()
        return [{"time": time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(r["ts"])), "domain": r["domain"],
                 "label": r["label"], "probability": r["probability"], "source": r["source"],
                 "reasons": json.loads(r["reasons"] or "[]")} for r in rows]

    def stats(self):
        with self.lock:
            q = lambda sql, *a: self.db.execute(sql, a).fetchall()
            by_label = {r[0]: r[1] for r in q("SELECT label, COUNT(*) FROM checks GROUP BY label")}
            by_source = {r[0]: r[1] for r in q("SELECT source, COUNT(*) FROM checks GROUP BY source")}
            since = time.time() - 7 * 86400
            days = q("SELECT date(ts, 'unixepoch', 'localtime') AS d, label, COUNT(*) FROM checks "
                     "WHERE ts >= ? GROUP BY d, label ORDER BY d", since)
            top = q("SELECT domain, COUNT(*) AS n FROM checks WHERE label IN ('phishing','suspicious') "
                    "GROUP BY domain ORDER BY n DESC LIMIT 10")
            reason_rows = q("SELECT reasons FROM checks WHERE label IN ('phishing','suspicious') ORDER BY id DESC LIMIT 2000")
            feedback = q("SELECT verdict, COUNT(*) FROM feedback GROUP BY verdict")
        per_day = {}
        for d, label, n in days:
            per_day.setdefault(d, {"safe": 0, "suspicious": 0, "phishing": 0, "trusted": 0})[label] = n
        reasons = {}
        for (text,) in reason_rows:
            for r in json.loads(text or "[]"):
                key = r.split(" (")[0].split(":")[0][:80]
                if key.startswith("Machine learning model"):
                    key = "Machine learning model score"
                reasons[key] = reasons.get(key, 0) + 1
        return {
            "total": sum(by_label.values()), "by_label": by_label, "by_source": by_source,
            "per_day": per_day, "top_flagged_domains": [{"domain": d, "count": n} for d, n in top],
            "top_reasons": sorted(({"reason": k, "count": v} for k, v in reasons.items()), key=lambda x: -x["count"])[:8],
            "feedback": {v: n for v, n in feedback},
        }

    def clear_history(self):
        with self.lock:
            self.db.execute("DELETE FROM checks")
            self.db.commit()

    def add_feedback(self, domain, label, verdict, comment=""):
        if verdict not in ("false_alarm", "missed_phishing", "correct"):
            raise ValueError("verdict must be false_alarm, missed_phishing or correct")
        with self.lock:
            self.db.execute("INSERT INTO feedback (ts, domain, label, verdict, comment) VALUES (?, ?, ?, ?, ?)",
                            (time.time(), str(domain)[:253], str(label)[:20], verdict, str(comment)[:300]))
            self.db.commit()

    def feedback_list(self, limit=100):
        with self.lock:
            rows = self.db.execute("SELECT * FROM feedback ORDER BY id DESC LIMIT ?", (min(int(limit), 500),)).fetchall()
        return [{"time": time.strftime("%Y-%m-%d %H:%M", time.localtime(r["ts"])), "domain": r["domain"],
                 "label": r["label"], "verdict": r["verdict"], "comment": r["comment"]} for r in rows]
