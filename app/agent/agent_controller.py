"""
LLM-only scam detection + optional reply generator.
Silent-fail design: if LLM fails, no agent reply is returned.
"""

import json
from typing import List, Dict, Optional
from app.config import get_client
from app.state.session_store import session_store

MODEL_NAME = "llama-3.1-8b-instant"


def generate_agent_reply(
    latest_text: str,
    history: List[Dict],
    session_id: str
) -> Dict[str, Optional[str]]:
    """
    Returns:
    {
        "scamDetected": bool,
        "agentNotes": str,
        "agentReply": str | None
    }
    """

    session = session_store.get_session(session_id)
    if not session:
        return {
            "scamDetected": False,
            "agentNotes": "Session not found",
            "agentReply": None
        }

    # Build short conversation context (last 4 turns)
    recent = history[-4:]
    convo_lines = []
    for msg in recent:
        role = "Scammer" if msg.get("sender") == "scammer" else "User"
        text = (msg.get("text") or "").strip()[:120]
        convo_lines.append(f"{role}: {text}")

    convo_text = "\n".join(convo_lines) if convo_lines else "(no prior conversation)"

    system_prompt = f"""
You are an AI system doing TWO tasks together.

TASK 1 — Scam Detection
Decide if the latest message is a scam.
Return:
- scamDetected: true or false
- reason: short, concrete explanation

TASK 2 — Reply Generation
ONLY if scamDetected = true:
Generate a short, natural reply that reacts directly to the latest message.
If scamDetected = false:
agentReply MUST be null.

Conversation so far:
{convo_text}

Latest message:
"{latest_text}"

Rules (STRICT):
- Output ONLY valid JSON
- Keys: scamDetected, reason, agentReply
- agentReply: max 1–2 short lines, max one question
- No emojis, no drama, no AI self-reference
- Do NOT invent entities
- If unsure, still classify scam if indicators are strong
"""

    try:
        client = get_client()

        resp = client.chat.completions.create(
            model=MODEL_NAME,
            messages=[{"role": "user", "content": system_prompt}],
            temperature=0.3,
            max_tokens=180
        )

        parsed = json.loads(resp.choices[0].message.content.strip())

        llm_scam = bool(parsed.get("scamDetected", False))
        reason = parsed.get("reason", "LLM analysis completed")

        # Decision lock: once scam, always scam
        if session.get("scam_detected"):
            llm_scam = True

        reply = parsed.get("agentReply") if llm_scam else None

        return {
            "scamDetected": llm_scam,
            "agentNotes": reason,
            "agentReply": reply
        }

    except Exception as e:
        # SILENT FAIL: no reply, no nested junk
        return {
            "scamDetected": session.get("scam_detected", True),
            "agentNotes": f"LLM unavailable: {str(e)}",
            "agentReply": None
        }
