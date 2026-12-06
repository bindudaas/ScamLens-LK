
"""
ScamLens LK - URL Threat Detection Engine
Version: 0.1.0

Purpose:
Identify potentially suspicious URL characteristics
using static analysis.

No external network requests are performed.
"""

import ipaddress
from urllib.parse import urlsplit


URL_RULES = {
    "ip_address": {
        "weight": 25,
        "description": "URL uses an IP address instead of a domain name",
    },
    "userinfo": {
        "weight": 25,
        "description": "URL contains username or password information",
    },
    "punycode": {
        "weight": 20,
        "description": "URL contains an internationalised Punycode domain",
    },
    "long_url": {
        "weight": 10,
        "description": "URL is unusually long",
    },
    "many_subdomains": {
        "weight": 10,
        "description": "URL contains an unusually high number of subdomains",
    },
    "unencrypted_http": {
        "weight": 10,
        "description": "URL uses unencrypted HTTP",
    },
}


def parse_url(url):
    """Parse and validate a URL without contacting its destination."""

    if not isinstance(url, str):
        raise TypeError("URL must be a string.")

    url = url.strip()

    if not url:
        raise ValueError("URL cannot be empty.")

    if any(character.isspace() for character in url):
        raise ValueError("URL cannot contain whitespace.")

    # Allow users to enter example.com without a scheme.
    if "://" not in url and not url.startswith("//"):
        url = "//" + url

    try:
        parsed = urlsplit(url)

        hostname = parsed.hostname

        # Accessing port also checks whether the port is valid.
        _ = parsed.port

    except ValueError as error:
        raise ValueError("Invalid URL format.") from error

    if not parsed.netloc or not hostname:
        raise ValueError("URL must contain a valid hostname.")

    scheme = parsed.scheme.casefold()

    if scheme not in ("", "http", "https"):
        raise ValueError("Only HTTP and HTTPS URLs are supported.")

    return url, parsed, hostname.casefold()


def analyze_url(url):
    """
    Analyse URL characteristics and calculate a
    heuristic risk score.

    This function does not perform DNS lookups,
    HTTP requests or website visits.
    """

    normalized_url, parsed, hostname = parse_url(url)

    findings = []
    total_score = 0

    def add_finding(category, evidence):
        nonlocal total_score

        rule = URL_RULES[category]

        total_score += rule["weight"]

        findings.append({
            "category": category,
            "description": rule["description"],
            "weight": rule["weight"],
            "evidence": evidence,
        })

    # Check whether the hostname is an IP address.
    try:
        ipaddress.ip_address(hostname)
        add_finding("ip_address", hostname)
    except ValueError:
        pass

    # Check for username/password information in URL.
    if parsed.username is not None or parsed.password is not None:
        add_finding("userinfo", "Credentials found in URL authority.")

    # Check for Punycode labels.
    domain_parts = hostname.split(".")

    if any(part.startswith("xn--") for part in domain_parts):
        add_finding("punycode", hostname)

    # Check URL length.
    if len(normalized_url) > 100:
        add_finding("long_url", f"{len(normalized_url)} characters")

    # Flag unusually high subdomain counts.
    if len(domain_parts) > 4:
        add_finding("many_subdomains", hostname)

    # HTTP is not encrypted in transit.
    if parsed.scheme.casefold() == "http":
        add_finding("unencrypted_http", "HTTP scheme detected.")

    risk_score = min(total_score, 100)

    if risk_score >= 60:
        risk_level = "HIGH"
    elif risk_score >= 30:
        risk_level = "MEDIUM"
    else:
        risk_level = "LOW"

    return {
        "url": normalized_url,
        "hostname": hostname,
        "risk_score": risk_score,
        "risk_level": risk_level,
        "findings": findings,
        "categories_detected": len(findings),
        "engine": "ScamLens URL Detection Engine v0.1.0",
        "analysis_mode": "Static analysis - no network requests",
        "disclaimer": (
            "Heuristic URL assessment only. "
            "A low score does not guarantee website safety."
        ),
    }
