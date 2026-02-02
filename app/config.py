"""
Application configuration (FINAL).

- LLM is disabled (no Groq, no proxies, no noise)
- Callback URL restored
- Evaluator-safe and deterministic
"""

import os

# ─── AUTH ────────────────────────────────────────────────
HONEYPOT_API_KEY = os.getenv("HONEYPOT_API_KEY", "abcde")

# ─── CALLBACK CONFIG ─────────────────────────────────────
CALLBACK_URL = os.getenv(
    "CALLBACK_URL",
    "http://localhost:9000/guvi-callback"  # safe default
)

# ─── LLM CONFIG (HARD DISABLED) ──────────────────────────
ENABLE_LLM = False

def get_client():
    """
    LLM client is intentionally disabled.
    Any attempt to use it is a configuration error.
    """
    raise RuntimeError("LLM is disabled by configuration")