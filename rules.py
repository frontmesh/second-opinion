"""Deterministic verdict rules for Second Opinion.

Day 1 scaffold: this module defines the verdict vocabulary and the shape of an
analysis result. Signal extraction and rule scoring are implemented next.
"""

from __future__ import annotations

from typing import Any

SCAM = "SCAM"
SUSPICIOUS = "SUSPICIOUS"
NO_RED_FLAGS = "NO_RED_FLAGS"
INSUFFICIENT = "INSUFFICIENT"

VERDICTS = (SCAM, SUSPICIOUS, NO_RED_FLAGS, INSUFFICIENT)


def analyze(message: str) -> dict[str, Any]:
    """Return the deterministic analysis document for ``message``.

    The final shape is already fixed here so the HTTP layer, stored cases, and
    the Box archive do not need to change when the rule engine is filled in.
    """
    return {
        "verdict": INSUFFICIENT,
        "summary": (
            "This is the Day 1 scaffold: signal checks and verdict rules are "
            "not wired yet."
        ),
        "advice": [
            "Do not send money, account details, or one-time codes based on this message.",
            "Verify the request through the organisation's official app or number.",
        ],
        "reasons": [],
        "checks_run": [],
        "entities": {
            "urls": [],
            "phones": [],
            "amounts": [],
            "brands": [],
        },
        "injection": {"detected": False, "note": ""},
        "model": {
            "used": False,
            "claimed_sender": None,
            "ask_type": None,
            "phrasing": None,
            "error": "model layer not wired in the scaffold",
        },
        "engine": "scaffold",
    }
