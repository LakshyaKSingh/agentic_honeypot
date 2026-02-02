"""GUVI hackathon callback logic (terminal-safe)."""

import requests
from typing import Dict, List
from app.config import CALLBACK_URL
from app.state.session_store import session_store


def should_trigger_callback(session_id: str) -> bool:
    session = session_store.get_session(session_id)

    if not session:
        return False

    if session["callback_sent"]:
        return False

    if session.get("phase") != "CONFIRM":
        return False

    if not session["scam_detected"]:
        return False

    return True


def send_guvi_callback(
    session_id: str,
    extracted_intelligence: Dict[str, List[str]],
    agent_notes: str
) -> None:
    session = session_store.get_session(session_id)
    if not session:
        return

    payload = {
        "sessionId": session_id,
        "scamDetected": True,
        "totalMessagesExchanged": session["message_count"],
        "extractedIntelligence": extracted_intelligence,
        "agentNotes": agent_notes
    }

    try:
        requests.post(CALLBACK_URL, json=payload, timeout=5)
        session_store.update_session(session_id, {"callback_sent": True, "phase": "COMPLETE"})
    except Exception as e:
        print(f"Callback failed: {e}")
