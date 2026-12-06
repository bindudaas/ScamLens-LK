
"""
ScamLens LK - Regional Context Detector
Version: 0.2.0

Identifies Sri Lankan currency and language context.
These indicators do not increase scam risk scores.
"""

import re


CURRENCY_PATTERNS = {
    "LKR": re.compile(
        r"\bLKR\s*\d[\d,]*(?:\.\d{1,2})?\b",
        re.IGNORECASE
    ),
    "Rs": re.compile(
        r"\bRs\.?\s*\d[\d,]*(?:\.\d{1,2})?\b",
        re.IGNORECASE
    ),
    "Sinhala rupees": re.compile(
        r"රු\.?\s*\d[\d,]*(?:\.\d{1,2})?"
    ),
    "Tamil rupees": re.compile(
        r"ரூ\.?\s*\d[\d,]*(?:\.\d{1,2})?"
    ),
}


SINGLISH_PATTERNS = [
    r"\bobage\b",
    r"\bobata\b",
    r"\beka\b",
    r"\bwenawa\b",
    r"\bkaranna\b",
    r"\bthiyenawa\b",
    r"\bnadda\b",
    r"\bpuluwanda\b",
]

TANGLISH_PATTERNS = [
    r"\bungal\b",
    r"\bungalukku\b",
    r"\bennaku\b",
    r"\binniku\b",
    r"\baagum\b",
    r"\birukku\b",
    r"\bvenum\b",
    r"\bpanunga\b",
]


def detect_local_context(message):
    """
    Identify Sri Lankan regional context.

    Regional context does not calculate or change
    the scam risk score.
    """

    if not isinstance(message, str):
        raise TypeError("Message must be a string.")

    if not message.strip():
        raise ValueError("Message cannot be empty.")

    # Detect currency mentions
    currency_mentions = []

    for currency, pattern in CURRENCY_PATTERNS.items():
        matches = pattern.findall(message)

        for match in matches:
            currency_mentions.append({
                "type": currency,
                "text": match,
            })

    # Detect language context
    language_context = []

    if re.search(r"[\u0D80-\u0DFF]", message):
        language_context.append("Sinhala")

    if re.search(r"[\u0B80-\u0BFF]", message):
        language_context.append("Tamil")

    # Detect basic Romanized Sinhala (Singlish)
    if any(
        re.search(pattern, message, re.IGNORECASE)
        for pattern in SINGLISH_PATTERNS
    ):
        language_context.append("Singlish")

    # Detect basic Romanized Tamil (Tanglish)
    if any(
        re.search(pattern, message, re.IGNORECASE)
        for pattern in TANGLISH_PATTERNS
    ):
        language_context.append("Tanglish")

    return {
        "currency_mentions": currency_mentions,
        "language_context": language_context,
        "regional_context_detected": bool(
            currency_mentions or language_context
        ),
        "disclaimer": (
            "Regional context is not evidence of fraudulent activity."
        ),
    }
