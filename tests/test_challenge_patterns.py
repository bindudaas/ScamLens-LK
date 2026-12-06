
import pytest

from app.detectors.text_detector import analyze_message


SCAM_EXAMPLES = [
    (
        "To keep mobile banking active, reply with the six-digit code sent to your phone.",
        "credential_request",
    ),
    (
        "Your parcel is on hold. Pay the customs charge using the link before collection.",
        "financial_request",
    ),
    (
        "ජංගම බැංකු සේවාව දිගටම භාවිත කිරීමට ඔබට ලැබුණු රහස් අංකය අපට එවන්න.",
        "credential_request",
    ),
    (
        "ඔබගේ පාර්සලය රඳවා ඇත. ලබාගැනීමට පෙර රේගු ගාස්තුව ගෙවන්න.",
        "financial_request",
    ),
    (
        "மொபைல் வங்கி சேவையைத் தொடர உங்கள் தொலைபேசிக்கு வந்த ரகசிய எண்ணை அனுப்புங்கள்.",
        "credential_request",
    ),
    (
        "உங்கள் பார்சலைப் பெறுவதற்கு முன் சுங்கக் கட்டணத்தைச் செலுத்துங்கள்.",
        "financial_request",
    ),
    (
        "bank app eka active thiyaganna phone ekata awapu code eka yawanna.",
        "credential_request",
    ),
    (
        "parcel eka ganna kalin customs fee eka gewanna.",
        "financial_request",
    ),
    (
        "mobile banking continue panna phone ku vandha secret code anuppunga.",
        "credential_request",
    ),
    (
        "parcel receive panna munnadi customs charge kattunga.",
        "financial_request",
    ),
]


@pytest.mark.parametrize(
    "message, expected_category",
    SCAM_EXAMPLES,
)
def test_detects_challenge_scam_patterns(message, expected_category):

    result = analyze_message(message)

    detected_categories = [
        finding["category"]
        for finding in result["findings"]
    ]

    assert expected_category in detected_categories
    assert result["risk_score"] >= 15


LEGITIMATE_EXAMPLES = [
    "Your one-time passcode is 482910. Never share it with anyone.",
    "The courier left your parcel with the reception desk.",
    "ඔබ කළ ගෙවීම සාර්ථකව ලැබී ඇත. ස්තුතියි.",
    "உங்கள் கட்டணம் வெற்றிகரமாக பெறப்பட்டது. நன்றி.",
]


@pytest.mark.parametrize("message", LEGITIMATE_EXAMPLES)
def test_does_not_flag_legitimate_challenge_messages(message):

    result = analyze_message(message)

    assert result["risk_score"] == 0
    assert result["findings"] == []
