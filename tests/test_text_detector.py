
import pytest

from app.detectors.text_detector import analyze_message


def test_detects_urgent_bank_message():
    message = (
        "Your bank account will be blocked today. "
        "Verify your bank account immediately."
    )

    result = analyze_message(message)

    assert result["risk_level"] == "MEDIUM"
    assert result["risk_score"] == 40


def test_detects_credential_request():
    message = "Please share your OTP."

    result = analyze_message(message)

    assert result["risk_score"] == 25
    assert result["risk_level"] == "LOW"


def test_detects_multiple_scam_indicators():
    message = (
        "Your bank account suspended. "
        "Share your OTP. "
        "Transfer money now."
    )

    result = analyze_message(message)

    assert result["risk_score"] == 65
    assert result["risk_level"] == "HIGH"


def test_detects_sinhala_indicator():
    message = "ඔබගේ ගිණුම අද අත්හිටුවනු ලැබේ"

    result = analyze_message(message)

    assert result["risk_score"] == 20


def test_detects_tamil_indicator():
    message = "உங்கள் கணக்கு முடக்கப்படும்"

    result = analyze_message(message)

    assert result["risk_score"] == 20


def test_rejects_empty_message():
    with pytest.raises(ValueError):
        analyze_message("")


def test_rejects_non_string_message():
    with pytest.raises(TypeError):
        analyze_message(123)


def test_legitimate_message_has_no_indicators():
    message = "Good morning. See you at the meeting."

    result = analyze_message(message)

    assert result["risk_score"] == 0
    assert result["risk_level"] == "LOW"


def test_legitimate_commercial_bank_notification():
    message = (
        "Dear Customer, "
        "Your Commercial Bank account statement for November 2026 "
        "is now available. Please log in through your official "
        "banking application to view your transactions. Thank you."
    )

    result = analyze_message(message)

    assert result["risk_score"] == 0
    assert result["risk_level"] == "LOW"
    assert result["findings"] == []


def test_detects_synthetic_banking_phishing_message():
    message = (
        "Your Commercial Bank account has been temporarily restricted "
        "due to suspicious activity. Verify your account immediately "
        "within 15 minutes to avoid permanent account blockage. "
        "Confirm your banking credentials and password and OTP."
    )

    result = analyze_message(message)

    assert result["risk_score"] == 65
    assert result["risk_level"] == "HIGH"
    assert result["categories_detected"] == 3


def test_duplicate_matched_terms_do_not_increase_risk_score():
    message = (
        "Your account has been temporarily restricted "
        "due to suspicious activity. "
        "Verify your account immediately."
    )

    result = analyze_message(message)

    # The urgency and account-impersonation categories
    # should each contribute their weight only once.
    assert result["risk_score"] == 40