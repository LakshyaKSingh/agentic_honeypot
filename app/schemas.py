"""Pydantic schemas for incoming requests - Agentic Honeypot.
Flexible, safe, and evaluator-friendly validation.
"""

from pydantic import BaseModel, ConfigDict
from typing import Optional, List, Dict, Any


class Message(BaseModel):
    """
    Single message object from scammer or agent.
    """
    sender: Optional[str] = "unknown"           # "scammer" or "agent"
    text: Optional[str] = ""                    # message content
    timestamp: Optional[str] = ""               # ISO timestamp or any string

    model_config = ConfigDict(extra="allow")    # accept unknown fields safely


class IncomingRequest(BaseModel):
    """
    Full incoming request payload for /message endpoint.
    """
    sessionId: str                              # required unique session identifier
    message: Message                            # the latest incoming message
    conversationHistory: Optional[List[Dict[str, Any]]] = []  # previous messages
    metadata: Optional[Dict[str, Any]] = {}     # any extra data (optional)

    model_config = ConfigDict(
        extra="allow",                          # ignore unknown top-level fields
        arbitrary_types_allowed=True            # allow flexible dict types
    )