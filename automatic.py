"""Apply public HTML evidence to a single URL result. Keep raw pages out of Streamlit."""

import json, subprocess, sys, ipaddress
from pathlib import Path
from threading import BoundedSemaphore, Lock
from time import monotonic
from collections import deque
from detector import parse, psl, SHORT, KNOWN
from html_worker import public_target, Skip
from page_model import page_model
from fusion import combine

slots = BoundedSemaphore(3)
requests = deque()
gate = Lock()


def fetch_features(host, path):
    with gate:
        now = monotonic()
        while requests and now - requests[0] > 60:
            requests.popleft()
        if len(requests) >= 30 or not slots.acquire(False):
            return {"reason": "page scanner busy"}
        requests.append(now)
    try:
        proc = subprocess.run(
            [
                sys.executable,
                "-I",
                "-S",
                str(Path(__file__).with_name("html_worker.py")),
            ],
            input=json.dumps([host, path, ""]),
            text=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            timeout=9,
            env={},
            close_fds=True,
            check=True,
        )
        return json.loads(proc.stdout)
    finally:
        slots.release()


def review(url, r):
    if r.get("error"):
        return

    def skip(reason):
        r["html_status"] = "Address checks only. HTML skipped: " + reason + "."
        r["reasons"].append(r["html_status"])

    try:
        u, h = parse(url)
        if r["label"] in ("Threat listed", "High risk") or r["domain"] in SHORT:
            return skip("strong warning or hidden destination")
        if (
            u.scheme != "https"
            or u.port not in (None, 443)
            or u.username is not None
            or not psl(h).suffix
            or r["score"] is None
        ):
            return skip("requires a public HTTPS hostname and available model")
        path = public_target(h, u.path or "/", u.query)
        response = fetch_features(h, path)
        if "reason" in response:
            return skip(response["reason"])
        x = response["features"]
        score = float(page_model().predict_proba([x])[0, 1])
        combined = combine(r["score"], score)
    except Skip as exc:
        return skip(str(exc))
    except subprocess.TimeoutExpired:
        return skip("page timed out")
    except Exception:
        return skip("page analysis unavailable")
    r["page_score"] = score
    r["combined"] = combined
    r["html_status"] = "Static HTML analyzed over verified HTTPS."
    r["reasons"].append(
        f"Static HTML score {score:.1%}. Combined score {combined:.1%} (70% page, 30% hostname)."
    )
    r["reasons"].append(
        f"Page contains {x[7]} images, {x[9]} scripts, {x[4]} iframes. Password field: {'yes' if x[6] else 'no'}. No scripts ran."
    )
    if response["redirects"]:
        r["reasons"].append("Followed a same-host HTTPS redirect.")
    if u.query or u.fragment:
        r["reasons"].append(
            "Tracking parameters and fragments were omitted. Content can differ."
        )
    if combined >= 0.5:
        r["reasons"].append(
            "Page structure resembles phishing examples. Small or login-only pages can also match."
        )
        if (
            r["label"] in ("Low risk", "Caution")
            and r["score"] >= 0.80
            and r["domain"] not in KNOWN
        ):
            r["label"] = "Suspicious"
            r["action"] = (
                "Both page and address warrant review. Avoid entering credentials."
            )
        elif r["label"] == "Low risk":
            r["label"] = "Caution"
            r["action"] = "Check the page independently before entering any details."
    else:
        r["reasons"].append(
            "Combined score is below the model alert threshold. Existing warnings still apply."
        )
