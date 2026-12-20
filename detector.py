from __future__ import annotations

from pathlib import Path
from urllib.parse import urlparse

import joblib
import pandas as pd

from feature_extraction import FEATURE_NAMES, canonicalize_url, extract_features, normalize_url

MODEL_PATH = Path(__file__).parent / "models" / "phishing_model.joblib"


def _valid_url(value: str) -> tuple[str, str | None]:
    normalized = normalize_url(value)
    parsed = urlparse(normalized)
    if not value.strip():
        return normalized, "Please enter a URL."
    if not parsed.hostname or ("." not in parsed.hostname and parsed.hostname != "localhost"):
        return normalized, "Enter a valid URL with a hostname, such as example.com."
    try:
        parsed.port
    except ValueError:
        return normalized, "The URL contains an invalid port."
    if any(ch.isspace() for ch in normalized):
        return normalized, "The URL cannot contain spaces."
    return normalized, None


def analyze_url(value: str) -> dict:
    try:
        normalized, error = _valid_url(value)
    except ValueError:
        return {"error": "Invalid URL."}
    if error:
        return {"error": error}
    features = extract_features(normalized)
    reasons: list[str] = []
    if features["has_ip"]: reasons.append("The hostname is an IP address rather than a familiar domain.")
    if features["has_at"]: reasons.append("The URL contains an @ symbol that can make its destination confusing.")
    if features["has_punycode"]: reasons.append("The domain uses punycode encoded characters.")
    if features["has_shortener"]: reasons.append("A URL shortener hides the final destination.")
    if features["url_length"] > 100: reasons.append("The URL is unusually long.")
    if features["count_subdomains"] >= 3: reasons.append("The hostname has several subdomains.")
    if features["has_suspicious_word"]: reasons.append("The URL contains a word often used in account or credential lures.")
    if features["has_double_slash_path"]: reasons.append("The URL path contains repeated slashes.")
    if features["count_hyphens"] >= 4: reasons.append("The URL contains an unusually high number of hyphens.")


    scores = {}
    errors = []
    for name, path, kind in [
        ("Character n-gram", MODEL_PATH, "char_tfidf"),
        ("Random Forest", MODEL_PATH.with_name("forest.joblib"), "numeric"),
    ]:
        try:
            artifact = joblib.load(path)
            if artifact["kind"] != kind:
                raise ValueError("Unexpected model type")
            model = artifact["model"]
            if kind == "char_tfidf":
                row = artifact["vectorizer"].transform([canonicalize_url(normalized)])
            else:
                row = pd.DataFrame([features], columns=FEATURE_NAMES)
            scores[name] = float(model.predict_proba(row)[0, list(model.classes_).index(1)] * 100)
        except Exception as exc:
            errors.append(f"{name} unavailable ({type(exc).__name__}). Check {path.name} and dependencies.")

    points = sum((20 if features[k] else 0) for k in ("has_ip", "has_at", "has_punycode", "has_shortener"))
    points += min(20, max(0, features["url_length"] - 60) // 2)
    points += min(15, features["count_subdomains"] * 5)
    points += 15 if features["has_suspicious_word"] else 0
    points += 10 if features["has_double_slash_path"] else 0
    risk = float(min(100, points))

    scores["Rules baseline"] = risk
    mode = next(iter(scores))
    risk = scores[mode]
    def classify(risk):
        return "Phishing" if risk >= 70 else ("Suspicious" if risk >= 40 else "Likely safe")
    return {"error": None, "url": normalized, "risk": risk, "label": classify(risk),
            "reasons": reasons, "mode": mode, "errors": errors,
            "comparison": [(key, score, classify(score)) for key, score in scores.items()]}
