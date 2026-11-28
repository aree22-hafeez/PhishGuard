"""Run:  python -m unittest discover tests"""
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ["PHISHGUARD_NO_WHOIS"] = "1"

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


class TestApi(unittest.TestCase):
    def setUp(self):
        self.client = app.test_client()

    def test_health(self):
        self.assertEqual(self.client.get("/api/health").status_code, 200)

    def test_rejects_bad_input(self):
        self.assertEqual(self.client.post("/api/check", json={"url": "javascript:alert(1)"}).status_code, 400)
        self.assertEqual(self.client.post("/api/check", json={"nothing": 1}).status_code, 400)
        self.assertEqual(self.client.post("/api/check", data="not json").status_code, 400)

    def test_rejects_web_page_origin(self):
        r = self.client.post("/api/check", json={"url": "https://a.com"}, headers={"Origin": "https://evil.com"})
        self.assertEqual(r.status_code, 403)

    def test_dashboard_and_info(self):
        page = self.client.get("/")
        self.assertEqual(page.status_code, 200)
        page.close()
        self.assertIsInstance(self.client.get("/api/demo_samples").get_json(), list)
        self.assertIn("selected_model", self.client.get("/api/info").get_json())
        r = self.client.post("/api/check", json={"url": "https://a.com"}, headers={"Origin": "http://127.0.0.1:5000"})
        self.assertEqual(r.status_code, 200)
        self.assertEqual(self.client.get("/api/recent").get_json()[0]["domain"], "a.com")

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
