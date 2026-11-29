"""Run:  python -m unittest discover tests"""
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ["PHISHGUARD_NO_WHOIS"] = "1"
os.environ["PHISHGUARD_NO_FEED"] = "1"      # no internet download during tests
os.environ["PHISHGUARD_DB"] = ":memory:"    # do not touch the real history database

from core.features import ALL_FEATURES, get_registered_domain, url_features, clean_page_features
from core.rules import check_lookalike
from server.app import app

PHISH_PAGE = {"has_password_field": 1, "has_external_form_submit": 1, "has_hidden_fields": 1,
              "has_submit_button": 1, "num_iframes": 1, "num_hidden_iframes": 1, "num_external_refs": 0,
              "num_self_refs": 0, "num_empty_refs": 3, "has_title": 1, "has_favicon": 0,
              "has_description": 0, "has_copyright": 0, "has_social_links": 0, "num_images": 0,
              "num_css": 1, "num_js": 0, "mentions_bank": 1, "mentions_pay": 0, "mentions_crypto": 0}


class TestFeatures(unittest.TestCase):
    def test_registered_domain(self):
        self.assertEqual(get_registered_domain("login.secure.paypal.co.uk"), "paypal.co.uk")
        self.assertEqual(get_registered_domain("evil.github.io"), "evil.github.io")
        self.assertEqual(get_registered_domain("www.google.com"), "google.com")
        self.assertEqual(get_registered_domain("flex.nu.edu.pk"), "nu.edu.pk")

    def test_www_does_not_change_features(self):
        self.assertEqual(url_features("https://www.example.com/a"), url_features("https://example.com/a"))

    def test_trailing_slash_and_fragment_ignored(self):
        self.assertEqual(url_features("https://example.com/"), url_features("https://example.com#top"))

    def test_ip_and_at(self):
        f = url_features("http://user@192.168.0.1/login")
        self.assertEqual(f["has_ip"], 1)
        self.assertEqual(f["has_at"], 1)

    def test_page_features_are_cleaned(self):
        p = clean_page_features({"num_images": "-5", "has_password_field": 7, "num_js": 10 ** 9})
        self.assertEqual(p["num_images"], 0)
        self.assertEqual(p["has_password_field"], 1)
        self.assertEqual(p["num_js"], 2000)

    def test_feature_count(self):
        self.assertEqual(len(ALL_FEATURES), len(set(ALL_FEATURES)))


class TestLookalike(unittest.TestCase):
    def test_typosquat(self):
        self.assertEqual(check_lookalike("paypa1.com")[0], "typosquat")
        self.assertEqual(check_lookalike("gooogle.com")[0], "typosquat")

    def test_brand_in_other_domain(self):
        self.assertEqual(check_lookalike("paypal.com.verify-account.xyz")[0], "brand_in_subdomain")
        self.assertEqual(check_lookalike("secure-netflix-billing.com")[:3], ("brand_in_domain", "netflix", "strong"))
        self.assertEqual(check_lookalike("rnicrosoft-support.com")[0], "typosquat")

    def test_no_false_alarms_on_real_lookalike_names(self):
        for host in ["google.si", "google.com.gt", "rappler.com", "cloud.ru", "purchasely.io",
                     "thedrive.com", "paypalinc.com", "adobesign.com"]:
            self.assertNotEqual(check_lookalike(host)[2], "strong", host)

    def test_official_domains_are_fine(self):
        for host in ["www.paypal.com", "accounts.google.com", "login.microsoftonline.com", "github.com", "www.bbc.co.uk"]:
            self.assertIsNone(check_lookalike(host)[0], host)


class TestDomainAge(unittest.TestCase):
    def test_rdap_parsing(self):
        from core.rules import rdap_creation_date
        data = {"events": [{"eventAction": "last changed", "eventDate": "2024-01-01T00:00:00Z"},
                           {"eventAction": "registration", "eventDate": "1997-09-15T04:00:00Z"}]}
        self.assertEqual(rdap_creation_date(data).year, 1997)
        self.assertIsNone(rdap_creation_date({"events": []}))
        self.assertIsNone(rdap_creation_date("not json"))


class TestNewDetection(unittest.TestCase):
    def test_brand_impersonation(self):
        from core.rules import check_impersonation
        page = {"has_password_field": 1, "page_brand_text": "paypal: log in", "favicon_host": "www.paypalobjects.com"}
        self.assertEqual([s for s, _ in check_impersonation("secure-login.xyz", page)], ["strong", "strong"])
        self.assertEqual(check_impersonation("paypal.com", page), [])
        news = {"has_password_field": 0, "page_brand_text": "paypal shares rise", "favicon_host": "cnn.com"}
        self.assertEqual([s for s, _ in check_impersonation("cnn.com", news)], ["weak"])

    def test_threat_feed(self):
        from server.detector import Detector
        from server.threat_feed import ThreatFeed
        feed = ThreatFeed(auto_update=False)
        feed._set(["https://evil.example-phish.net/paypal/login", "https://docs.google.com/forms/d/e/BAD/viewform"], "test")
        det = Detector(use_whois=False, feed=feed)
        self.assertEqual(det.check("https://evil.example-phish.net/paypal/login/")["label"], "phishing")
        self.assertEqual(det.check("https://docs.google.com/forms/d/e/BAD/viewform")["threat_feed"], "url")
        self.assertIsNone(det.check("https://docs.google.com/forms/d/e/OTHER/viewform")["threat_feed"])

    def test_explanation(self):
        from server.detector import Detector
        det = Detector(use_whois=False)
        if not det.url_only:
            self.skipTest("no trained model")
        exp = det.check("http://paypa1-account-verify.com/login")["explanation"]
        self.assertTrue(exp)
        self.assertTrue(all({"feature", "label", "value", "impact"} <= set(e) for e in exp))


class TestTrust(unittest.TestCase):
    def test_host_level_trust(self):
        from server.detector import Detector
        det = Detector(use_whois=False)
        if not det.popular:
            self.skipTest("run ml/build_allowlist.py first")
        for url in ["https://www.google.com/search?q=phishing", "https://accounts.google.com/signin",
                    "https://mail.google.com/mail/u/0/"]:
            self.assertTrue(det.check(url)["popular_site"], url)
        self.assertFalse(det.check("https://docs.google.com/forms/d/e/abc/viewform")["popular_site"])
        self.assertFalse(det.check("https://bit.ly/3abcd")["popular_site"])


class TestDecision(unittest.TestCase):
    def test_weak_signals_ignored_on_old_domain(self):
        from server.detector import Detector
        det = Detector(use_whois=False, use_popular_list=False)   # test the age rule on its own
        url = "https://accounts.google.com/v3/signin/identifier?continue=https%3A%2F%2Fmail.google.com%2Fmail%2F&service=mail"

        class OldDomain:
            whois = True
            def domain_age_days(self, domain):
                return 10000

        det.whois = OldDomain()
        result = det.check(url)
        self.assertEqual(result["label"], "safe")
        self.assertTrue(any("Established domain" in r for r in result["reasons"]))


class LocalClient:
    """Test client that talks to the server as http://127.0.0.1:5000 (the only allowed host)."""

    def __init__(self):
        self.client = app.test_client()

    def __getattr__(self, method):
        def call(*args, **kwargs):
            kwargs.setdefault("base_url", "http://127.0.0.1:5000")
            return getattr(self.client, method)(*args, **kwargs)
        return call


class TestApi(unittest.TestCase):
    def setUp(self):
        self.client = LocalClient()

    def test_health(self):
        self.assertEqual(self.client.get("/api/health").status_code, 200)

    def test_rejects_bad_input(self):
        self.assertEqual(self.client.post("/api/check", json={"url": "javascript:alert(1)"}).status_code, 400)
        self.assertEqual(self.client.post("/api/check", json={"nothing": 1}).status_code, 400)
        self.assertEqual(self.client.post("/api/check", data="not json").status_code, 400)

    def test_rejects_web_page_origin(self):
        r = self.client.post("/api/check", json={"url": "https://a.com"}, headers={"Origin": "https://evil.com"})
        self.assertEqual(r.status_code, 403)

    def test_web_app_and_info(self):
        page = self.client.get("/")
        self.assertEqual(page.status_code, 200)
        self.assertIn("default-src 'self'", page.headers["Content-Security-Policy"])
        page.close()
        self.assertIn("selected_model", self.client.get("/api/info").get_json())
        self.assertIsInstance(self.client.get("/api/demo_samples").get_json(), list)
        r = self.client.post("/api/check", json={"url": "https://a.com", "source": "web"}, headers={"Origin": "http://127.0.0.1:5000"})
        self.assertEqual(r.status_code, 200)
        self.assertIn("explanation", r.get_json())
        self.assertEqual(self.client.get("/api/history?q=a.com").get_json()[0]["domain"], "a.com")

    def test_dns_rebinding_blocked(self):
        r = app.test_client().get("/api/history", base_url="http://attacker.example:5000")
        self.assertEqual(r.status_code, 403)

    def test_history_search_is_not_sql_injectable(self):
        self.assertEqual(self.client.get("/api/history?q=' OR 1=1 --").get_json(), [])

    def test_check_links_and_email(self):
        r = self.client.post("/api/check_links", json={"urls": ["https://github.com", "http://paypa1-account-verify.com/login"]}).get_json()
        self.assertEqual(r["checked"], 2)
        self.assertEqual([f["domain"] for f in r["flagged"]], ["paypa1-account-verify.com"])
        email = ('From: "PayPal Security" <alerts@gmail.com>\nYour account has been suspended. Verify your account '
                 'within 24 hours. <a href="http://paypa1-account-verify.com/login">https://www.paypal.com</a>')
        r = self.client.post("/api/email", json={"text": email}).get_json()
        self.assertEqual(r["label"], "phishing")
        self.assertEqual(r["mismatched_links"][0]["goes_to"], "paypa1-account-verify.com")
        self.assertEqual([l["domain"] for l in r["links"]], ["paypa1-account-verify.com"])   # shown text is not a link

    def test_qr(self):
        try:
            import cv2
        except ImportError:
            self.skipTest("opencv not installed")
        import io
        code = cv2.QRCodeEncoder.create().encode("http://paypa1-account-verify.com/login")
        code = cv2.copyMakeBorder(cv2.resize(code, None, fx=8, fy=8, interpolation=cv2.INTER_NEAREST), 40, 40, 40, 40, cv2.BORDER_CONSTANT, value=255)
        png = cv2.imencode(".png", code)[1].tobytes()
        r = self.client.post("/api/qr", data={"image": (io.BytesIO(png), "qr.png")}).get_json()
        self.assertEqual(r["codes"][0]["result"]["label"], "phishing")
        r = self.client.post("/api/qr", data={"image": (io.BytesIO(b"not an image"), "x.png")})
        self.assertEqual(r.status_code, 400)

    def test_feedback_validation(self):
        self.assertEqual(self.client.post("/api/feedback", json={"domain": "a.com", "verdict": "hack"}).status_code, 400)
        self.assertEqual(self.client.post("/api/feedback", json={"domain": "a.com", "verdict": "false_alarm"}).status_code, 200)

    def test_obvious_phishing(self):
        r = self.client.post("/api/check", json={"url": "http://203.0.113.7/paypal/webscr/login.php",
                                                   "page_features": PHISH_PAGE}).get_json()
        self.assertEqual(r["label"], "phishing")
        self.assertTrue(r["reasons"])

    def test_popular_site(self):
        r = self.client.post("/api/check", json={"url": "https://www.google.com/"}).get_json()
        self.assertEqual(r["label"], "safe")


if __name__ == "__main__":
    unittest.main()
