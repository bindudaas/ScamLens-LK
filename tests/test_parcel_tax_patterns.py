
import pytest

from app.detectors.text_detector import analyze_message


PARCEL_TAX_SCAMS = [
    "Settle the border levy before delivery.",
    "Pay an additional import duty before delivery.",
    "විදේශයෙන් එන පාර්සලය ලබා ගැනීමට අමතර බද්දක් අද ගෙවන්න.",
    "வெளிநாட்டிலிருந்து வரும் பொருளைப் பெற கூடுதல் வரி செலுத்துங்கள்.",
    "parcel eka release karaganna kalin adu tax ekak gewanna.",
    "parcel release panna extra tax innaiku kattunga.",
]


@pytest.mark.parametrize("message", PARCEL_TAX_SCAMS)
def test_detects_parcel_tax_payment_scam(message):

    result = analyze_message(message)

    categories = [
        finding["category"]
        for finding in result["findings"]
    ]

    assert "financial_request" in categories
    assert result["risk_score"] >= 15


LEGITIMATE_MESSAGES = [
    "Your annual income tax statement is available.",
    "All customs duties have already been paid. Your parcel is cleared.",
    "Your parcel will be delivered tomorrow. No additional payment is required.",
]


@pytest.mark.parametrize("message", LEGITIMATE_MESSAGES)
def test_does_not_flag_legitimate_tax_notifications(message):

    result = analyze_message(message)

    assert result["risk_score"] == 0
    assert result["findings"] == []
