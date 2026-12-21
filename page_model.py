"""Approximate PhiUSIIL page attributes from untrusted static HTML without fetching anything."""

from collections import Counter
from html.parser import HTMLParser
from functools import lru_cache
from pathlib import Path
import joblib
import re


class Structure(HTMLParser):
    def __init__(self):
        super().__init__()
        self.n = Counter()

    def handle_starttag(self, tag, attrs):
        a = {k: (v or "").lower() for k, v in attrs}
        n = self.n
        n[tag] += 1
        if tag == "meta":
            n["meta_" + a.get("name", "")] += 1
        if tag == "link":
            rel = a.get("rel", "").split()
            n["icon"] += int("icon" in rel)
            n["css"] += int("stylesheet" in rel)
        if tag in ("input", "button"):
            n["field_" + a.get("type", "submit" if tag == "button" else "text")] += 1
        if tag == "a" and re.search(
            r"//(?:www\.)?(?:facebook|instagram|linkedin|youtube|twitter|x)\.com(?:/|$)",
            a.get("href", ""),
        ):
            n["social"] += 1


def page_features(data):
    if len(data) > 500000:
        raise ValueError
    html = data.decode("utf8", errors="replace")
    parser = Structure()
    parser.feed(html)
    parser.close()
    n = parser.n
    if not n["html"] or not n["body"]:
        raise ValueError
    lines = html.splitlines()
    return list(
        map(
            int,
            [
                len(lines),
                max(map(len, lines)),
                n["title"] > 0,
                n["meta_description"] > 0,
                n["iframe"],
                n["field_hidden"] > 0,
                n["field_password"] > 0,
                n["img"],
                n["css"] + n["style"],
                n["script"],
                bool(re.search("copyright|©|&copy;|&#169;", html, re.I)),
                n["social"] > 0,
                n["field_submit"] > 0,
                n["meta_viewport"] > 0,
                n["icon"] > 0,
            ],
        )
    )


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
