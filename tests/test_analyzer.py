
import pytest

from app.analyzer import analyze_content


def test_unified_engine_returns_all_results():
    message = "Your invoice total is Rs. 2,500."

    result = analyze_content(message)

    assert "message_analysis" in result
    assert "regional_context" in result
    assert "url_analysis" in result
    assert result["url_analysis"] is None


def test_currency_does_not_increase_risk():
    message = "Your invoice total is Rs. 2,500."

    result = analyze_content(message)

    assert result["message_analysis"]["risk_score"] == 0
    assert len(
        result["regional_context"]["currency_mentions"]
    ) == 1


def test_detects_sinhala_context():
    message = "ඔබගේ ගිණුම අද අත්හිටුවනු ලැබේ"

    result = analyze_content(message)

    assert "Sinhala" in (
        result["regional_context"]["language_context"]
    )

    assert result["message_analysis"]["risk_score"] == 20


def test_detects_multiple_text_indicators():
    message = (
        "Your bank account suspended. "
        "Share your OTP. "
        "Transfer money now."
    )

    result = analyze_content(message)

    assert result["message_analysis"]["risk_score"] == 65
    assert result["message_analysis"]["risk_level"] == "HIGH"


def test_unified_engine_detects_url_threats():
    message = "Please verify your account using this link."

    result = analyze_content(
        message,
        "http://192.0.2.10/login"
    )

    assert result["url_analysis"] is not None
    assert result["url_analysis"]["hostname"] == "192.0.2.10"
    assert result["url_analysis"]["risk_score"] == 35


def test_message_and_url_scores_remain_separate():
    result = analyze_content(
        "Please share your OTP.",
        "http://example.com"
    )

    assert result["message_analysis"]["risk_score"] == 25
    assert result["url_analysis"]["risk_score"] == 10


def test_analysis_summary_identifies_inputs():
    result = analyze_content(
        "Suspicious message",
        "https://example.com"
    )

    assert result["analysis_summary"]["message_analyzed"] is True
    assert result["analysis_summary"]["url_analyzed"] is True


def test_rejects_empty_message():
    with pytest.raises(ValueError):
        analyze_content("")


def test_rejects_non_string_message():
    with pytest.raises(TypeError):
        analyze_content(123)


def test_rejects_invalid_url():
    with pytest.raises(ValueError):
        analyze_content("Please check this link.", "ftp://example.com")
