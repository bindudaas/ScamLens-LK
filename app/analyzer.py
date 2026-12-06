
"""
ScamLens LK - Unified Analysis Engine
Version: 0.3.0

Combines:
1. Rule-based text detection
2. Sri Lankan regional context detection
3. URL threat detection

Text and URL risk scores remain separate.
"""

from app.detectors.text_detector import analyze_message
from app.detectors.context_detector import detect_local_context
from app.detectors.url_detector import analyze_url


def analyze_content(message, url=None):
    """
    Analyse a message and optionally its associated URL.

    No external network requests are performed.
    """

    if not isinstance(message, str):
        raise TypeError("Message must be a string.")

    if not message.strip():
        raise ValueError("Message cannot be empty.")

    # Analyse message content.
    risk_result = analyze_message(message)

    # Identify Sri Lankan regional context.
    context_result = detect_local_context(message)

    # Analyse URL only when one is supplied.
    url_result = None

    if url is not None:
        url_result = analyze_url(url)

    return {
        "message_analysis": {
            "risk_score": risk_result["risk_score"],
            "risk_level": risk_result["risk_level"],
            "findings": risk_result["findings"],
            "categories_detected": risk_result["categories_detected"],
        },

        "regional_context": context_result,

        "url_analysis": url_result,

        "analysis_summary": {
            "message_analyzed": True,
            "url_analyzed": url is not None,
        },

        "engine": "ScamLens LK Unified Analysis Engine v0.3.0",

        "disclaimer": (
            "Heuristic assessment only. Text and URL scores "
            "are independent indicators. A low score does "
            "not guarantee safety."
        ),
    }
