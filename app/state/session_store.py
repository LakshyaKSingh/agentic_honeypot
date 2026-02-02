"""
In-memory session state manager (agentic).
"""

from typing import Dict, Any, Optional
import time


class SessionStore:
    def __init__(self):
        self._sessions: Dict[str, Dict[str, Any]] = {}

    def create_session(self, session_id: str, metadata: Dict[str, Any] = None) -> None:
        self._sessions[session_id] = {
            "created_at": time.time(),
            "message_count": 0,
            "scam_detected": False,
            "callback_sent": False,
            "intel_flags": {
                "upi": False,
                "bank": False,
                "link": False
            },
            "metadata": metadata or {}
        }

    def get_session(self, session_id: str) -> Optional[Dict[str, Any]]:
        return self._sessions.get(session_id)

    def update_session(self, session_id: str, updates: Dict[str, Any]) -> None:
        if session_id in self._sessions:
            self._sessions[session_id].update(updates)

    def update_intel_flags(self, session_id: str, intel: Dict[str, Any]) -> None:
        if session_id not in self._sessions:
            return

        flags = self._sessions[session_id]["intel_flags"]

        if intel.get("upiIds"):
            flags["upi"] = True
        if intel.get("bankAccounts"):
            flags["bank"] = True
        if intel.get("phishingLinks"):
            flags["link"] = True

    def session_exists(self, session_id: str) -> bool:
        return session_id in self._sessions


session_store = SessionStore()
