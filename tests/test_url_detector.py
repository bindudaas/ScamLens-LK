
import pytest

from app.detectors.url_detector import analyze_url


def test_detects_ip_address():
    result = analyze_url("https://192.168.1.10/login")

    assert result["risk_score"] == 25

    categories = [
        finding["category"]
        for finding in result["findings"]
    ]

    assert "ip_address" in categories


def test_detects_url_credentials():
    result = analyze_url(
        "https://login.example.com@evil.com/login"
    )

    categories = [
        finding["category"]
        for finding in result["findings"]
    ]

    assert "userinfo" in categories


def test_detects_punycode():
    result = analyze_url(
        "https://xn--pple-43d.com/login"
    )

    categories = [
        finding["category"]
        for finding in result["findings"]
    ]

    assert "punycode" in categories


def test_detects_long_url():
    long_url = (
        "https://example.com/"
        + "a" * 110
    )

    result = analyze_url(long_url)

    assert "long_url" in [
        finding["category"]
        for finding in result["findings"]
    ]


def test_detects_many_subdomains():
    result = analyze_url(
        "https://a.b.c.d.evil.com/login"
    )

    categories = [
        finding["category"]
        for finding in result["findings"]
    ]

    assert "many_subdomains" in categories


def test_detects_unencrypted_http():
    result = analyze_url("http://example.com")

    assert result["risk_score"] == 10

    assert result["risk_level"] == "LOW"


def test_normal_https_url_has_no_indicators():
    result = analyze_url("https://example.com")

    assert result["risk_score"] == 0
    assert result["risk_level"] == "LOW"
    assert result["findings"] == []


def test_accepts_url_without_scheme():
    result = analyze_url("example.com/login")

    assert result["hostname"] == "example.com"


def test_rejects_empty_url():
    with pytest.raises(ValueError):
        analyze_url("")


def test_rejects_non_string_url():
    with pytest.raises(TypeError):
        analyze_url(123)


def test_rejects_unsupported_scheme():
    with pytest.raises(ValueError):
        analyze_url("ftp://example.com")

