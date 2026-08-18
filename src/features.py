import ipaddress
import re
from urllib.parse import urlparse


FEATURE_NAMES = [
    "url_length",
    "dot_count",
    "hyphen_count",
    "special_char_count",
    "at_count",
    "has_ip",
    "uses_https",
    "subdomain_count",
    "suspicious_word_count",
    "is_shortened",
    "digit_count",
    "slash_count",
    "query_length",
    "has_port",
]


SUSPICIOUS_WORDS = {
    "login", "signin", "verify", "verification", "account",
    "secure", "security", "update", "confirm", "confirmation",
    "password", "passwd", "authentication", "wallet", "bank",
    "payment", "billing", "unlock", "suspend", "support"
}

SHORTENERS = {
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "is.gd",
    "ow.ly", "buff.ly", "cutt.ly", "rb.gy", "shorturl.at"
}


def normalize_url(url):
    """Add a scheme for parsing if the user omitted one."""
    value = url.strip()
    if not value:
        raise ValueError("URL cannot be empty.")

    if not re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", value):
        value = "http://" + value

    return value


def is_valid_http_url(url):
    parsed = urlparse(url)

    if parsed.scheme not in {"http", "https"}:
        return False

    if not parsed.netloc:
        return False

    # A hostname must exist and must not contain whitespace.
    hostname = parsed.hostname
    if not hostname or any(ch.isspace() for ch in hostname):
        return False

    return True


def has_ip_address(hostname):
    if not hostname:
        return 0

    try:
        ipaddress.ip_address(hostname)
        return 1
    except ValueError:
        return 0


def count_subdomains(hostname):
    if not hostname:
        return 0

    # Ignore IP addresses.
    if has_ip_address(hostname):
        return 0

    parts = hostname.split(".")
    if len(parts) <= 2:
        return 0

    return max(0, len(parts) - 2)


def extract_features(url):
    normalized = normalize_url(url)

    if not is_valid_http_url(normalized):
        raise ValueError(
            "Please enter a valid HTTP/HTTPS URL, for example https://example.com"
        )

    parsed = urlparse(normalized)
    hostname = parsed.hostname or ""
    lowered = normalized.lower()

    special_chars = sum(
        1 for ch in normalized
        if not ch.isalnum() and ch not in "/:.-_"
    )

    suspicious_word_count = sum(
        1 for word in SUSPICIOUS_WORDS
        if re.search(rf"(?<![a-z]){re.escape(word)}(?![a-z])", lowered)
        or word in lowered
    )

    is_shortened = int(
        hostname.lower().removeprefix("www.") in SHORTENERS
    )

    query_length = len(parsed.query)

    return {
        "url_length": len(normalized),
        "dot_count": normalized.count("."),
        "hyphen_count": normalized.count("-"),
        "special_char_count": special_chars,
        "at_count": normalized.count("@"),
        "has_ip": has_ip_address(hostname),
        "uses_https": int(parsed.scheme.lower() == "https"),
        "subdomain_count": count_subdomains(hostname),
        "suspicious_word_count": suspicious_word_count,
        "is_shortened": is_shortened,
        "digit_count": sum(ch.isdigit() for ch in normalized),
        "slash_count": normalized.count("/"),
        "query_length": query_length,
        "has_port": int(parsed.port is not None),
    }
