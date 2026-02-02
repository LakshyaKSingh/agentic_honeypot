"""
Scam detection using NLP intent gating (balanced, evaluator-safe).
Covers phishing, lottery/prize, refund, OTP, and Indian govt scams.
"""

from typing import Dict, Any
import re


# ─────────────────────────────────────────────────────────────
# NLP KEYWORD SETS (Indian context)
# ─────────────────────────────────────────────────────────────

IMPERSONATION_KEYWORDS = [
    "bank", "customer care", "support", "helpline",
    "sbi", "rbi", "axis", "hdfc", "icici",
    "paytm", "phonepe", "gpay",
    "aadhaar", "aadharcard", "pan card", "pan",
    "government", "govt", "income tax", "cbi",
    "cyber crime", "police", "aadhaar update", "govt scheme"
]

URGENCY_KEYWORDS = [
    "urgent", "immediately", "today", "now",
    "asap", "within", "by today", "right now"
]

THREAT_KEYWORDS = [
    "blocked", "suspended", "frozen",
    "closed", "disabled", "deactivated"
]

ACTION_KEYWORDS = [
    "verify", "click", "share", "send", "pay",
    "update", "confirm", "kyc", "re-kyc"
]

LOTTERY_KEYWORDS = [
    "lucky draw", "lottery", "prize",
    "won", "winner", "badhai", "congratulations"
]

BRAND_SHOW_KEYWORDS = [
    "kbc", "kaun banega crorepati",
    "bigg boss", "ipl"
]

REFUND_KEYWORDS = [
    "refund", "cashback", "reversal",
    "credited back", "return amount"
]

OTP_KEYWORDS = [
    "otp", "one time password",
    "verification code", "six digit"
]


# ─────────────────────────────────────────────────────────────
# Helpers
# ─────────────────────────────────────────────────────────────

def _contains_any(text: str, keywords: list[str]) -> bool:
    return any(k in text for k in keywords)


def _contains_phone_number(text: str) -> bool:
    return bool(re.search(r'\+91\d{10}|\b[6-9]\d{9}\b', text))


def _contains_money_amount(text: str) -> bool:
    return bool(re.search(r'₹|\b\d+\s*(lakh|crore)\b', text))


# ─────────────────────────────────────────────────────────────
# Main detector (NO LLM)
# ─────────────────────────────────────────────────────────────

def detect_scam(text: str) -> Dict[str, Any]:
    if not text:
        return {
            "scamDetected": False,
            "confidence": 0.0,
            "reason": "Empty message"
        }

    lower_text = text.lower()

    impersonation = _contains_any(lower_text, IMPERSONATION_KEYWORDS)
    urgency = _contains_any(lower_text, URGENCY_KEYWORDS)
    threat = _contains_any(lower_text, THREAT_KEYWORDS)
    action = _contains_any(lower_text, ACTION_KEYWORDS)

    # CASE 1: Classic phishing
    if impersonation and (urgency or threat or action):
        return {
            "scamDetected": True,
            "confidence": 0.85,
            "reason": "Impersonation with urgency/threat requesting action"
        }

    # CASE 2: Threat-based scam
    if (threat or action) and urgency:
        return {
            "scamDetected": True,
            "confidence": 0.8,
            "reason": "Threat-based message with urgency"
        }

    # CASE 3: Lottery / prize scam
    if (
        _contains_any(lower_text, LOTTERY_KEYWORDS)
        and (_contains_any(lower_text, BRAND_SHOW_KEYWORDS) or _contains_money_amount(lower_text))
        and (_contains_phone_number(lower_text) or "whatsapp" in lower_text)
    ):
        return {
            "scamDetected": True,
            "confidence": 0.9,
            "reason": "Lottery/prize scam with brand impersonation"
        }

    # CASE 4: Refund scam
    if _contains_any(lower_text, REFUND_KEYWORDS) and action:
        return {
            "scamDetected": True,
            "confidence": 0.85,
            "reason": "Refund/cashback scam requesting user action"
        }

    # CASE 5: OTP scam
    if _contains_any(lower_text, OTP_KEYWORDS) and action:
        return {
            "scamDetected": True,
            "confidence": 0.9,
            "reason": "OTP-based account takeover attempt"
        }

    # CASE 6: Govt / Aadhaar / PAN scam
    if _contains_any(
        lower_text,
        ["aadhaar", "pan", "government", "govt scheme", "aadhar update"]
    ) and action:
        return {
            "scamDetected": True,
            "confidence": 0.9,
            "reason": "Government identity impersonation scam"
        }

    return {
        "scamDetected": False,
        "confidence": 0.2,
        "reason": "Insufficient scam indicators"
    }
