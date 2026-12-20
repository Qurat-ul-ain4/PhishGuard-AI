"""Extract simple, explainable lexical features without visiting the URL."""

from __future__ import annotations

import ipaddress
import re
from urllib.parse import urlparse

FEATURE_NAMES = [
    "url_length",
    "hostname_length",
    "path_length",
    "count_dots",
    "count_hyphens",
    "count_at",
    "count_question",
    "count_equal",
    "count_digits",
    "count_percent",
    "count_subdomains",
    "has_ip",
    "has_at",
    "has_punycode",
    "has_shortener",
    "has_suspicious_word",
    "has_double_slash_path",
]
SUSPICIOUS_WORDS = (
    "login",
    "verify",
    "account",
    "secure",
    "update",
    "password",
    "signin",
    "confirm",
    "wallet",
)
SHORTENERS = {"bit.ly", "tinyurl.com", "t.co", "is.gd", "cutt.ly", "ow.ly", "rb.gy"}


def normalize_url(value: str) -> str:
    value = str(value).strip()
    if value and not re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", value):
        value = "http://" + value
    return value


def canonicalize_url(value: str) -> str:
    """Remove scheme and a leading www so collection-format quirks are not model signals."""
    url = normalize_url(value)
    parsed = urlparse(url)
    host = (parsed.hostname or "").lower()
    if host.startswith("www."):
        host = host[4:]
    port = f":{parsed.port}" if parsed.port else ""
    path = parsed.path or ""
    query = f"?{parsed.query}" if parsed.query else ""
    fragment = f"#{parsed.fragment}" if parsed.fragment else ""
    return f"{host}{port}{path}{query}{fragment}"


def extract_features(value: str) -> dict[str, int]:
    url = normalize_url(value)
    parsed = urlparse(url)
    host = (parsed.hostname or "").lower().strip(".")
    if host.startswith("www."):
        host = host[4:]
    try:
        ipaddress.ip_address(host)
        has_ip = 1
    except ValueError:
        has_ip = 0
    labels = host.split(".") if host else []
    path = parsed.path or ""
    lexical_url = canonicalize_url(url)
    lower = lexical_url.lower()
    return {
        "url_length": len(lexical_url),
        "hostname_length": len(host),
        "path_length": len(path),
        "count_dots": lexical_url.count("."),
        "count_hyphens": lexical_url.count("-"),
        "count_at": lexical_url.count("@"),
        "count_question": lexical_url.count("?"),
        "count_equal": lexical_url.count("="),
        "count_digits": sum(c.isdigit() for c in lexical_url),
        "count_percent": lexical_url.count("%"),
        "count_subdomains": max(0, len(labels) - 2),
        "has_ip": has_ip,
        "has_at": int("@" in lexical_url),
        "has_punycode": int("xn--" in host),
        "has_shortener": int(host in SHORTENERS),
        "has_suspicious_word": int(any(word in lower for word in SUSPICIOUS_WORDS)),
        "has_double_slash_path": int("//" in path),
    }


from functools import lru_cache
from pathlib import Path
import joblib
import pandas as pd


@lru_cache(2)
def read_model(filename):
    return joblib.load(Path(__file__).parent / "models" / filename)


def compare(host):
    scores = {}
    for name, file in [
        ("Character n-grams", "phishing_model.joblib"),
        ("Random Forest", "forest.joblib"),
    ]:
        try:
            a = read_model(file)
            row = (
                a["vectorizer"].transform([canonicalize_url(host)])
                if name.startswith("Character")
                else pd.DataFrame([extract_features(host)], columns=FEATURE_NAMES)
            )
            scores[name] = float(a["model"].predict_proba(row)[0, 1])
        except Exception:
            continue
    return scores
