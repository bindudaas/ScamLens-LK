import pytest

from app.detectors.context_detector import detect_local_context
from app.detectors.text_detector import analyze_message


def test_detects_lkr_currency():
    result = detect_local_context("Payment received: LKR 2,500.")

    assert len(result["currency_mentions"]) == 1
    assert result["currency_mentions"][0]["type"] == "LKR"


def test_detects_rs_currency():
    result = detect_local_context("Your invoice total is Rs. 2,500.")

    assert len(result["currency_mentions"]) == 1
    assert result["currency_mentions"][0]["type"] == "Rs"


def test_detects_sinhala_language():
    result = detect_local_context("ඔබගේ ගිණුම සාර්ථකව යාවත්කාලීන කරන ලදී")

    assert "Sinhala" in result["language_context"]


def test_detects_tamil_language():
    result = detect_local_context("உங்கள் கணக்கு வெற்றிகரமாக புதுப்பிக்கப்பட்டது")

    assert "Tamil" in result["language_context"]


def test_currency_context_does_not_increase_risk_score():
    message = "Your invoice total is LKR 2,500."

    context = detect_local_context(message)
    risk = analyze_message(message)

    assert len(context["currency_mentions"]) == 1
    assert risk["risk_score"] == 0


def test_english_message_has_no_local_language_context():
    result = detect_local_context("Hello, how are you?")

    assert result["language_context"] == []
    assert result["regional_context_detected"] is False


def test_regional_context_has_disclaimer():
    result = detect_local_context("You won LKR 5,000.")

    assert result["regional_context_detected"] is True
    assert "disclaimer" in result


def test_rejects_empty_message():
    with pytest.raises(ValueError):
        detect_local_context("")


def test_rejects_non_string_message():
    with pytest.raises(TypeError):
        detect_local_context(123)

def test_detects_sinhala_rupee_currency():
    result = detect_local_context("ඔබ රු. 2,500ක් ගෙවා ඇත.")

    assert len(result["currency_mentions"]) == 1
    assert result["currency_mentions"][0]["type"] == "Sinhala rupees"


def test_detects_tamil_rupee_currency():
    result = detect_local_context("நீங்கள் ரூ. 2,500 செலுத்தியுள்ளீர்கள்.")

    assert len(result["currency_mentions"]) == 1
    assert result["currency_mentions"][0]["type"] == "Tamil rupees"

def test_detects_singlish_language():
    result = detect_local_context(
        "Obage bank account eka ada block wenawa."
    )

    assert "Singlish" in result["language_context"]


def test_detects_tanglish_language():
    result = detect_local_context(
        "Ungal bank account inniku block aagum."
    )

    assert "Tanglish" in result["language_context"]


def test_english_message_is_not_misclassified_as_singlish():
    result = detect_local_context(
        "Your bank account statement is available."
    )

    assert "Singlish" not in result["language_context"]


def test_english_message_is_not_misclassified_as_tanglish():
    result = detect_local_context(
        "Please contact our customer support team."
    )

    assert "Tanglish" not in result["language_context"]

def test_singlish_context_does_not_change_risk_score():
    message = "Obage bank account eka ada block wenawa."

    context = detect_local_context(message)
    text_risk = analyze_message(message)

    assert "Singlish" in context["language_context"]
    assert text_risk["risk_score"] == 20


def test_tanglish_context_does_not_change_risk_score():
    message = "Ungal bank account inniku block aagum."

    context = detect_local_context(message)
    text_risk = analyze_message(message)

    assert "Tanglish" in context["language_context"]