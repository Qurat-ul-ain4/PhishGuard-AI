from html_features import page_features
from functools import lru_cache
from pathlib import Path
import joblib


@lru_cache(1)
def page_model():
    return joblib.load(Path(__file__).parent / "models/snapshot.joblib")


def page_result(data):
    x = page_features(data)
    score = page_model().predict_proba([x])[0, 1]
    label = (
        "Phishing-like page structure" if score >= 0.5 else "Lower-risk page structure"
    )
    return f"{label} · {score:.1%} model score. Snapshot contains {x[7]} images, {x[9]} scripts and {x[4]} iframes. Password field detected: {'yes' if x[6] else 'no'}. This experimental check cannot authenticate the page or change the URL verdict."
