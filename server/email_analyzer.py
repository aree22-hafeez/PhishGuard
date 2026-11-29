"""
PhishGuard - email phishing analyzer.

The user pastes a suspicious email (plain text or HTML, optionally with the
"From:" line).  We look at:
  * every link in it (checked with the URL model + rules, without opening it)
  * links whose visible text shows one address but which go to another
  * the sender: brand name in the display name but an unrelated / free email domain
  * pressure language typical of phishing ("account suspended", "within 24 hours" ...)
"""

import html
import re

from core.features import get_hostname, get_registered_domain, normalize_url
from core.rules import BRAND_PHRASES, BRANDS, is_official_domain

MAX_LINKS = 30
FREE_MAIL = {"gmail.com", "yahoo.com", "outlook.com", "hotmail.com", "live.com", "aol.com", "icloud.com",
             "proton.me", "protonmail.com", "gmx.com", "mail.com", "yandex.com", "zoho.com"}

URGENCY = [
    ("account suspended", "Says your account is suspended"), ("account has been suspended", "Says your account is suspended"),
    ("account will be closed", "Threatens to close your account"), ("account locked", "Says your account is locked"),
    ("unusual activity", "Mentions unusual activity"), ("unusual sign-in", "Mentions an unusual sign-in"),
    ("verify your account", "Asks you to verify your account"), ("verify your identity", "Asks you to verify your identity"),
    ("confirm your identity", "Asks you to confirm your identity"), ("update your payment", "Asks you to update payment details"),
    ("payment failed", "Says a payment failed"), ("within 24 hours", "Gives a short deadline (24 hours)"),
    ("within 48 hours", "Gives a short deadline (48 hours)"), ("immediately", "Asks you to act immediately"),
    ("urgent", "Uses urgent language"), ("final notice", "Says it is a final notice"),
    ("password will expire", "Says your password will expire"), ("password expires", "Says your password will expire"),
    ("click here", "Uses a vague 'click here' link"), ("you have won", "Says you have won something"),
    ("winner", "Says you are a winner"), ("gift card", "Mentions gift cards"), ("lottery", "Mentions a lottery"),
    ("bank details", "Asks for bank details"), ("social security", "Asks for an ID number"),
    ("cnic", "Asks for your CNIC number"), ("otp", "Mentions an OTP code"), ("one-time password", "Mentions a one-time password"),
    ("invoice attached", "Mentions an attached invoice"), ("refund", "Promises a refund"),
    ("dear customer", "Uses a generic greeting ('Dear customer')"), ("dear user", "Uses a generic greeting ('Dear user')"),
]

URL_RE = re.compile(r"""(?:https?://|www\.)[^\s<>"'()\]]+""", re.I)
ANCHOR_RE = re.compile(r"""<a\s[^>]*href\s*=\s*["']([^"']+)["'][^>]*>(.*?)</a>""", re.I | re.S)
FROM_RE = re.compile(r"""^\s*from\s*:\s*(.+)$""", re.I | re.M)
ADDR_RE = re.compile(r"""^\s*"?([^"<]*?)"?\s*<\s*([^>\s]+@[^>\s]+)\s*>\s*$|^\s*([^\s<>]+@[^\s<>]+)\s*$""")


def _clean_url(u):
    u = html.unescape(u).strip().rstrip(".,;:!?")
    return u if u.lower().startswith("http") else "http://" + u


def analyze_email(text, sender, detector):
    text = (text or "")[:100000]
    sender = (sender or "").strip()[:300]
    if not sender:
        m = FROM_RE.search(text)
        sender = m.group(1).strip() if m else ""
    lower = html.unescape(re.sub(r"<[^>]+>", " ", text)).lower()

    signals = []   # (strength, message)

    # 1) sender checks
    sender_info = None
    if sender:
        m = ADDR_RE.match(sender)
        display, address = ((m.group(1) or "").strip(), m.group(2) or m.group(3)) if m else ("", "")
        if address:
            mail_domain = get_registered_domain(address.split("@")[-1].lower())
            sender_info = {"display_name": display, "address": address, "domain": mail_domain}
            for brand, phrases in BRAND_PHRASES.items():
                if any(re.search(r"\b" + re.escape(p.lower()) + r"\b", display.lower()) for p in phrases):
                    if not is_official_domain(mail_domain, brand):
                        where = "a free email service" if mail_domain in FREE_MAIL else mail_domain
                        signals.append(("strong", f"Sender calls itself '{display}' but the email comes from {where}"))
                    break

    # 2) links whose visible text shows a different address
    mismatched = []
    for href, label in ANCHOR_RE.findall(text):
        shown = re.sub(r"<[^>]+>", "", html.unescape(label)).strip()
        if URL_RE.match(shown) and href.lower().startswith("http"):
            a = get_registered_domain(get_hostname(normalize_url(_clean_url(shown))))
            b = get_registered_domain(get_hostname(normalize_url(_clean_url(href))))
            if a and b and a != b:
                mismatched.append({"shown": shown[:120], "goes_to": b})
    if mismatched:
        signals.append(("strong", f"{len(mismatched)} link(s) show one address but lead to another website"))

    # 3) every link
    seen, links = set(), []
    # Real link targets: the href of every <a>, plus plain-text URLs outside <a> tags.
    # The visible text inside an <a> is NOT a link target (it is what the attacker shows).
    plain = ANCHOR_RE.sub(" ", text)
    for raw in [h for h, _ in ANCHOR_RE.findall(text)] + URL_RE.findall(plain):
        if not raw.lower().startswith(("http", "www.")):
            continue
        url = _clean_url(raw)
        key = normalize_url(url)
        if key in seen:
            continue
        seen.add(key)
        if len(links) >= MAX_LINKS:
            break
        r = detector.check(url, None, use_whois=False, explain=False)
        links.append({"url": url[:300], "domain": r["domain"], "label": r["label"],
                      "probability": r["phishing_probability"], "reasons": r["reasons"][:3]})
    bad = [l for l in links if l["label"] == "phishing"]
    sus = [l for l in links if l["label"] == "suspicious"]
    if bad:
        signals.append(("strong", f"{len(bad)} link(s) lead to phishing websites"))
    elif sus:
        signals.append(("weak", f"{len(sus)} link(s) lead to suspicious websites"))

    # 4) pressure language
    found = []
    for phrase, msg in URGENCY:
        if re.search(r"\b" + re.escape(phrase) + r"\b", lower) and msg not in found:
            found.append(msg)
    if len(found) >= 3:
        signals.append(("strong", f"Uses typical phishing pressure language ({len(found)} signs)"))
    elif found:
        signals.append(("weak", "Uses some pressure language"))

    strong = [m for s, m in signals if s == "strong"]
    weak = [m for s, m in signals if s == "weak"]
    if len(strong) >= 2 or bad:
        verdict = "phishing"
    elif strong or len(weak) >= 2:
        verdict = "suspicious"
    else:
        verdict = "safe"
    return {"label": verdict, "reasons": strong + weak, "pressure_language": found, "sender": sender_info,
            "mismatched_links": mismatched, "links": links}
