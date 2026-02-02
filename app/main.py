from fastapi import FastAPI, HTTPException, Header, Request
from fastapi.responses import JSONResponse
from fastapi.staticfiles import StaticFiles
import time
import traceback

from app.schemas import IncomingRequest
from app.config import HONEYPOT_API_KEY
from app.detection.scam_detector import detect_scam
from app.intelligence.extractor import extract_intelligence
from app.state.session_store import session_store
from app.callbacks.guvi_callback import should_trigger_callback, send_guvi_callback

app = FastAPI(title="Scam Detection API (Intent-Gated NLP)")

app.mount("/static", StaticFiles(directory="static"), name="static")


@app.post("/message")
async def handle_message(
    body: IncomingRequest,
    x_api_key: str = Header(None),
    request: Request = None
):
    if x_api_key != HONEYPOT_API_KEY:
        raise HTTPException(status_code=401, detail="Invalid API Key")

    start_time = time.perf_counter()

    session_id = body.sessionId
    if not session_id:
        raise HTTPException(status_code=400, detail="sessionId is required")

    latest_text = (body.message.text or "").strip()
    history = body.conversationHistory or []
    metadata = body.metadata or {}

    if not session_store.session_exists(session_id):
        session_store.create_session(session_id, metadata)

    session = session_store.get_session(session_id)
    session["message_count"] = session.get("message_count", 0) + 1
    total_messages = session["message_count"]

    # ─── FULL CONTEXT TEXT ───
    full_text = " ".join(
        m.get("text", "") for m in history if isinstance(m, dict)
    ) + " " + latest_text

    # ─── SCAM DETECTION (AUTHORITATIVE) ───
    detection = detect_scam(full_text)

    scam_detected = detection["scamDetected"]
    confidence = detection["confidence"]
    agent_notes = detection["reason"]

    session_store.update_session(session_id, {
        "scam_detected": scam_detected
    })

    # ─── INTELLIGENCE EXTRACTION ───
    intel = extract_intelligence(full_text)
    session_store.update_intel_flags(session_id, intel)

    duration = round(time.perf_counter() - start_time, 3)

    response = {
        "status": "success",
        "scamDetected": scam_detected,
        "confidence": confidence,
        "engagementMetrics": {
            "engagementDurationSeconds": duration,
            "totalMessagesExchanged": total_messages
        },
        "extractedIntelligence": intel,
        "agentNotes": agent_notes,
        "agentReply": None   # explicitly suppressed
    }

    if scam_detected and should_trigger_callback(session_id):
        try:
            send_guvi_callback(
                session_id=session_id,
                extracted_intelligence=intel,
                agent_notes=agent_notes
            )
        except Exception as e:
            print("[CALLBACK ERROR]", e)

    return response


@app.exception_handler(Exception)
async def global_exception_handler(request: Request, exc: Exception):
    print("UNHANDLED ERROR:")
    print(traceback.format_exc())
    return JSONResponse(status_code=500, content={"detail": "Internal Server Error"})


@app.get("/health")
def health():
    return {"status": "healthy", "detector": "intent-gated-nlp"}


@app.get("/")
def root():
    return {"message": "Scam Detection API running"}
