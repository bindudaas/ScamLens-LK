"""
ScamLens LK - Text Detection Engine
Version: 0.1.0

Purpose:
Identify suspicious patterns in messages using
explainable, rule-based detection.

Research prototype only. Risk scores are not
statistically calibrated scam probabilities.
"""

import re



SCAM_RULES = {
    "urgency": {
        "weight": 20,
        "description": "Urgent or threatening language",
        "patterns": [
            "immediately",
            "urgent action required",
            "today only",
            "within 24 hours",
            "account will be blocked",
            "ඔබගේ ගිණුම අද අත්හිටුවනු ලැබේ",
            "உங்கள் கணக்கு முடக்கப்படும்",
            "account eka block wenawa",
            "account block aagum",
            "within 15 minutes",
            "permanent account suspension",
            "permanent account blockage",
        ],
    },

    "account_impersonation": {
        "weight": 20,
        "description": "Possible account or banking impersonation",
        "patterns": [
            "bank account suspended",
            "verify your bank account",
            "account verification required",
            "update your banking details",
            "bank account eka",
            "உங்கள் வங்கி கணக்கு",
            "temporarily restricted due to suspicious activity",
              "account has been temporarily restricted",
              "temporarily restricted due to suspicious activity",
            "account has been temporarily restricted",
        ],
    },

    "credential_request": {
        "weight": 25,
        "description": "Request for sensitive credentials",
        "patterns": [
            "enter your password",
            "share your otp",
            "send your otp",
            "verify your pin",
            "provide your password",
            "share your banking details",
            "otp eka denna",
            "உங்கள் otp பகிரவும்",
            "confirm your banking credentials",
             "password and otp",
            "confirm your password and otp",
             "provide your password and otp",

            # Additional English patterns
            "reply with the six-digit code",
            "six-digit code sent to your phone",

            # Additional Sinhala patterns
            "රහස් අංකය අපට එවන්න",

            # Additional Tamil patterns
            "ரகசிய எண்ணை அனுப்புங்கள்",

            # Additional Singlish patterns
            "phone ekata awapu code eka yawanna",

            # Additional Tanglish patterns
            "secret code anuppunga",
        ],
    },

    "financial_request": {
        "weight": 20,
        "description": "Suspicious payment request",
        "patterns": [
            "pay a registration fee",
            "transfer money now",
            "pay to release your parcel",
            "claim processing fee",
            "send payment immediately",
            "pay an advance fee",
            "send money to claim your prize",
            "deposit money to receive your reward",
            "pay delivery charges to release your parcel",
            "registration payment required",

            # Additional English patterns
            "pay the customs charge",
            "customs charge before collection",

            # Additional Sinhala patterns
            "රේගු ගාස්තුව ගෙවන්න",

            # Additional Tamil patterns
            "சுங்கக் கட்டணத்தைச் செலுத்துங்கள்",

            # Additional Singlish patterns
            "customs fee eka gewanna",

            # Additional Tanglish patterns
            "customs charge kattunga",

            # Additional parcel and tax-payment indicators

            "settle the border levy before delivery",
            "pay the border levy before delivery",
            "pay an additional import duty before delivery",

            # Sinhala
            "අමතර බද්දක් අද ගෙවන්න",

            # Tamil
            "கூடுதல் வரி செலுத்துங்கள்",

            # Singlish
            "adu tax ekak gewanna",

            # Tanglish
            "extra tax innaiku kattunga",
        ],
    },

    "prize_or_job_scam": {
        "weight": 15,
        "description": "Potential fraudulent prize or job offer",
        "patterns": [
            "you have won a prize",
            "claim your free reward",
            "guaranteed online income",
            "job offer registration fee",
            "earn money instantly",
            "free gift waiting",
        ],
    },
}



def normalize_text(message):
    """Normalize text for case-insensitive matching."""
    message = message.casefold()
    message = re.sub(r"\s+", " ", message)
    return message.strip()


def analyze_message(message, rules=None):
    """
    Analyse a message and return explainable findings.

    Risk score is a heuristic indicator, not a
    statistically calibrated probability.
    """

    if not isinstance(message, str):
        raise TypeError("Message must be a string.")

    if not message.strip():
        raise ValueError("Message cannot be empty.")

    normalized = normalize_text(message)

    findings = []
    total_score = 0

    active_rules = SCAM_RULES if rules is None else rules

    for category, rule in active_rules.items():

        matched_terms = [
            phrase
            for phrase in rule["patterns"]
            if phrase.casefold() in normalized
        ]

        if matched_terms:
            total_score += rule["weight"]

            findings.append({
                "category": category,
                "description": rule["description"],
                "weight": rule["weight"],
                "matched_terms": matched_terms,
            })

    risk_score = min(total_score, 100)

    if risk_score >= 60:
        risk_level = "HIGH"
    elif risk_score >= 30:
        risk_level = "MEDIUM"
    else:
        risk_level = "LOW"

    return {
        "risk_score": risk_score,
        "risk_level": risk_level,
        "findings": findings,
        "categories_detected": len(findings),
        "engine": "ScamLens Rule-Based Engine v0.1.0",
        "disclaimer": (
            "Heuristic assessment only. "
            "A low score does not guarantee safety."
        ),
    }