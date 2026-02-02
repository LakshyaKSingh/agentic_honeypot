"""
Intelligence extraction from conversation text.
Evaluator-safe, noise-controlled, India-specific fraud focus.
"""

import re
from typing import Dict, List

# ─── IMPROVED REGEX PATTERNS ────────────────────────────────────────────────

# UPI: common formats, no trailing punctuation, no URL fragments
UPI_REGEX = re.compile(r'\b[\w\.-]{3,30}@[\w\.-]{2,20}\b')

# Phone: Indian mobile + toll-free
PHONE_REGEX = re.compile(r'(?:\+91|91|0)?[6-9]\d{9}|1800\d{6,10}|1860\d{6,10}')

# URLs / phishing links (better boundary)
URL_REGEX = re.compile(r'(?:https?://|www\.)[^\s"\'<>(){}[\]]+')

# Bank accounts: realistic Indian lengths (9–18 digits), masked formats
BANK_REGEX = re.compile(r'\b(?:\d{9,18}|XXXX-XXXX-XXXX-XXXX|\*{4}\s*\*{4}\s*\*{4}\s*\*{4})\b')

# Aadhaar: 12 digits (with or without spaces)
AADHAAR_REGEX = re.compile(r'\b\d{4}\s*\d{4}\s*\d{4}\b|\b\d{12}\b')

# PAN: 5 letters + 4 digits + 1 letter
PAN_REGEX = re.compile(r'\b[A-Z]{5}\d{4}[A-Z]\b')

# OTP / verification codes: 4–6 digits (avoid matching prices)
OTP_REGEX = re.compile(r'\b\d{4,6}\b(?!\s*(?:rs|rupees|₹))')

# Suspicious amounts: ₹ / rs / rupees + number
AMOUNT_REGEX = re.compile(r'(?:₹|rs|rupees)\s*[\d,]+(?:\.\d+)?')


# ─── SUSPICIOUS KEYWORDS (expanded for Indian scams) ────────────────────────

SUSPICIOUS_KEYWORDS = [
    # phishing / threat
    "urgent", "immediately", "now", "blocked", "frozen", "suspended",
    "account", "kyc", "re-kyc", "verification", "verify now",

    # payment / fee
    "payment", "transfer", "send money", "registration fee", "processing fee",
    "charge", "refund", "cashback", "deposit", "amount",

    # lottery / prize / job
    "prize", "lucky draw", "won", "winner", "congratulations", "badhai",
    "job", "work from home", "daily salary", "₹2000", "₹5000",

    # otp / code
    "otp", "verification code", "sms code", "one time password",

    # govt / identity
    "aadhaar", "pan card", "pan", "government", "income tax", "cbi", "rbi security",
    "cyber crime", "police", "aadhar update", "govt scheme"
]


def extract_intelligence(all_text: str) -> Dict[str, List[str]]:
    """
    Extract scam indicators and intelligence from conversation text.
    Returns structured dict with cleaned, deduplicated values.
    """
    if not all_text:
        return {
            "bankAccounts": [],
            "upiIds": [],
            "phishingLinks": [],
            "phoneNumbers": [],
            "aadhaarNumbers": [],
            "panNumbers": [],
            "otps": [],
            "suspiciousAmounts": [],
            "suspiciousKeywords": []
        }

    text = all_text.strip()
    lower_text = text.lower()

    # ─── UPI IDs ───────────────────────────────────────────────────────────────
    raw_upis = UPI_REGEX.findall(text)
    upi_ids = list({u.rstrip(".,!?") for u in raw_upis if '@' in u})

    # ─── Phone numbers ─────────────────────────────────────────────────────────
    phones = PHONE_REGEX.findall(text)
    phone_numbers = list(set(phones))

    # ─── Phishing / suspicious links ───────────────────────────────────────────
    links = URL_REGEX.findall(text)
    phishing_links = list({l.rstrip(".,!?") for l in links})

    # ─── Bank accounts ─────────────────────────────────────────────────────────
    bank_accounts = list(set(BANK_REGEX.findall(text)))

    # ─── Aadhaar numbers ───────────────────────────────────────────────────────
    aadhaar_numbers = list(set(AADHAAR_REGEX.findall(text)))

    # ─── PAN numbers ───────────────────────────────────────────────────────────
    pan_numbers = list(set(PAN_REGEX.findall(text)))

    # ─── OTP / verification codes ──────────────────────────────────────────────
    otps = OTP_REGEX.findall(text)
    otps = [o for o in otps if int(o) < 999999]  # exclude price-like numbers
    otps = list(set(otps))

    # ─── Suspicious amounts ────────────────────────────────────────────────────
    amounts = AMOUNT_REGEX.findall(text)
    suspicious_amounts = list(set(amounts))

    # ─── Suspicious keywords ───────────────────────────────────────────────────
    found_keywords = {kw for kw in SUSPICIOUS_KEYWORDS if kw in lower_text}
    suspicious_keywords = list(found_keywords)

    return {
        "bankAccounts": bank_accounts,
        "upiIds": upi_ids,
        "phishingLinks": phishing_links,
        "phoneNumbers": phone_numbers,
        "aadhaarNumbers": aadhaar_numbers,
        "panNumbers": pan_numbers,
        "otps": otps,
        "suspiciousAmounts": suspicious_amounts,
        "suspiciousKeywords": suspicious_keywords
    }