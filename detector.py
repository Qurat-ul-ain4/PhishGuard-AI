import os, re, ipaddress, joblib, idna, requests, hashlib, json
from urllib.parse import urlsplit, parse_qsl, unquote
from pathlib import Path
from evidence import domain_report
from functools import lru_cache
from difflib import SequenceMatcher
from feature_extraction import root, lexical, psl, bounded_host

BASE = Path(__file__).parent
NAMES = ["Character n-grams", "Random Forest", "XGBoost"]
BRANDS = ["linkedin", "google", "microsoft", "github", "facebook", "paypal"]
KNOWN = {
    "linkedin.com",
    "google.com",
    "github.com",
    "youtube.com",
    "microsoft.com",
    "facebook.com",
    "paypal.com",
    "aiou.edu.pk",
}
SHORT = {
    "bit.ly",
    "tinyurl.com",
    "t.co",
    "lnkd.in",
    "goo.gl",
    "ow.ly",
    "rb.gy",
    "cutt.ly",
    "is.gd",
}


@lru_cache(1)
def load():
    return joblib.load(BASE / "models/ensemble.joblib")


def predict(host):
    v, models, blend, low, high = load()
    h = host.removeprefix("www.")
    row = v.transform([bounded_host(h)])
    nums = [lexical(h)]
    scores = [
        float(m.predict_proba(nums if i else row)[0, 1]) for i, m in enumerate(models)
    ]
    p = float(blend.predict_proba([scores])[0, 1])
    effects = row.multiply(models[0].coef_[0]).tocoo()
    inverse = vocabulary()
    terms = sorted(zip(effects.data, effects.col), key=lambda t: -abs(t[0]))[:3]
    detail = ", ".join(f"{inverse[i]} ({w:+.2f})" for w, i in terms)
    return p, low, high, dict(zip(NAMES, scores)), detail


@lru_cache(1)
def vocabulary():
    return {i: t for t, i in load()[0].vocabulary_.items()}


def reputation(origin):
    key = os.getenv("SAFE_BROWSING_KEY")
    if not key:
        return "Google Safe Browsing unavailable (no key)", False
    try:
        res = requests.get(
            "https://safebrowsing.googleapis.com/v5/urls:search",
            params={"urls": origin},
            headers={"X-Goog-Api-Key": key, "Accept": "application/json"},
            timeout=(4, 8),
            allow_redirects=False,
        )
        if res.status_code != 200:
            return f"Google Safe Browsing unavailable (HTTP {res.status_code})", False
        try:
            body = res.json()
        except requests.exceptions.JSONDecodeError:
            # Same provider and same origin only. Never infer a clean result from a parse failure.
            alt = requests.post(
                "https://safebrowsing.googleapis.com/v4/threatMatches:find",
                headers={"X-Goog-Api-Key": key, "Accept": "application/json"},
                json={
                    "client": {"clientId": "phishguard-ai", "clientVersion": "2.1"},
                    "threatInfo": {
                        "threatTypes": [
                            "MALWARE",
                            "SOCIAL_ENGINEERING",
                            "UNWANTED_SOFTWARE",
                        ],
                        "platformTypes": [
                            "ANY_PLATFORM",
                            "WINDOWS",
                            "ANDROID",
                            "LINUX",
                            "OSX",
                        ],
                        "threatEntryTypes": ["URL"],
                        "threatEntries": [{"url": origin}],
                    },
                },
                timeout=(4, 8),
                allow_redirects=False,
            )
            if alt.status_code != 200:
                return (
                    f"Google Safe Browsing unavailable (lookup HTTP {alt.status_code})",
                    False,
                )
            parsed = alt.json()
            if (
                isinstance(parsed, dict)
                and set(parsed) <= {"matches"}
                and isinstance(parsed.get("matches", []), list)
            ):
                if parsed.get("matches"):
                    return "Google Safe Browsing flagged this origin", True
                return (
                    "No Google Safe Browsing match for origin only (Lookup API)",
                    False,
                )
            return "Google Safe Browsing unavailable (invalid lookup response)", False
        if (
            isinstance(body, dict)
            and set(body) <= {"cacheDuration", "threats"}
            and isinstance(body.get("threats", []), list)
        ):
            if body.get("threats"):
                return "Google Safe Browsing flagged this origin", True
            return "No Google Safe Browsing match for origin only", False
    except requests.Timeout:
        return "Google Safe Browsing unavailable (timeout)", False
    except requests.exceptions.JSONDecodeError:
        return "Google Safe Browsing unavailable (invalid JSON)", False
    except requests.RequestException as exc:
        reason = str(exc).lower()
        category = next(
            (
                tag
                for token, tag in [
                    ("name resolution", "DNS lookup failed"),
                    ("name or service", "DNS lookup failed"),
                    ("network is unreachable", "network unavailable"),
                    ("certificate verify failed", "TLS verification failed"),
                    ("connection reset", "connection reset"),
                    ("remote end closed", "remote disconnect"),
                    ("refused", "connection refused"),
                    ("proxy", "proxy error"),
                ]
                if token in reason
            ),
            type(exc).__name__,
        )
        return f"Google Safe Browsing unavailable ({category})", False
    except ValueError:
        pass
    return "Google Safe Browsing unavailable (unexpected response)", False


def parse(value):
    s = value.strip()
    if not s or len(s) > 8192 or re.search(r"[\s\x00-\x1f\x7f\\]", s):
        raise ValueError
    if not re.match("(?i)^https?://", s):
        if "://" in s.split("?")[0]:
            raise ValueError
        s = "https://" + s
    u = urlsplit(s)
    if u.scheme not in ("http", "https") or not u.hostname or u.port == 0:
        raise ValueError
    h = u.hostname.removesuffix(".")
    try:
        ipaddress.ip_address(h)
    except ValueError:
        h = idna.encode(h, uts46=True, std3_rules=True).decode()
        if "." not in h or re.fullmatch(r"(?:0x[0-9a-f]+|[0-9]+)", h.split(".")[-1]):
            raise ValueError
    return u, h


def analyze_url(value, online=False, vt=False):
    try:
        u, h = parse(value)
    except (ValueError, UnicodeError):
        return {
            "error": "Enter a valid HTTP(S) address with a full hostname. Check spaces, port and brackets (limit 8192 characters)."
        }
    r = root(h)
    reasons = [f"Actual host is {h}. Domain boundary is {r}."]
    severe = []
    warn = []
    unknown = []
    info = []
    try:
        ip = ipaddress.ip_address(h)
    except ValueError:
        ip = None
    known = r in KNOWN
    if "://" not in value.split("?")[0]:
        info.append("No scheme provided. HTTPS was assumed, not tested.")
    if h == "enrollment.aiou.edu.pk":
        info.append("This hostname matches the AIOU student CMS guide.")
    if r == "linkedin.com" and u.path.startswith(
        ("/in/", "/jobs/", "/company/", "/help/")
    ):
        info.append(
            "LinkedIn domain and a common profile, jobs, help or company path match."
        )
    if h.startswith(("cms.", "portal.", "enrollment.")) or ".edu." in h:
        info.append(
            "Portal-style address. Course IDs and login paths do not raise the hostname score. Verify ownership with your university."
        )
    if u.username is not None:
        severe.append(
            "Text before @ is user information. The destination is " + h + "."
        )
    if ip:
        unknown.append("Direct IP address. Domain ownership cannot be checked.")
    elif not psl(h).suffix:
        unknown.append("No recognized public suffix. Domain ownership is unclear.")
    if (
        h
        in (
            "docs.google.com",
            "drive.google.com",
            "sites.google.com",
            "forms.gle",
            "github.com",
        )
        or r == "linkedin.com"
        and u.path.startswith(("/posts/", "/feed/"))
    ):
        warn.append("User-posted content has not been verified. Check who shared it.")
    if r in SHORT:
        unknown.append("Shortened link. Final destination is hidden.")
    if "xn--" in h:
        warn.append("Internationalized hostname. Check the spelling in its ASCII form.")
    if u.scheme == "http":
        warn.append("HTTP does not protect data in transit.")
    if u.port and u.port != (443 if u.scheme == "https" else 80):
        warn.append("Nonstandard port. Confirm it with the site owner.")
    for brand in BRANDS:
        if r == brand + ".com":
            continue
        label = r.split(".")[0]
        if ("." + brand + ".com.") in ("." + h):
            severe.append(f"{brand}.com appears before the real domain {r}.")
        elif (
            label == brand
            or brand in h.split(".")
            or any(
                brand in part and re.search("login|verify|secure|account", part)
                for part in h.split(".")
            )
        ):
            warn.append(f"Brand name {brand} appears outside its usual .com domain.")
        elif label != brand and SequenceMatcher(None, label, brand).ratio() >= 0.85:
            warn.append(f"Domain spelling resembles {brand}. Check for impersonation.")
    for k, x in parse_qsl(u.query, keep_blank_values=True):
        if k.lower() in (
            "url",
            "redirect",
            "redirect_uri",
            "next",
            "target",
            "return",
            "returnurl",
            "continue",
            "dest",
            "destination",
            "redirect_url",
            "redir",
            "out",
            "to",
            "u",
            "q",
        ):
            x = unquote(x).strip()
            if x.startswith("//"):
                x = "https:" + x
            if re.match("(?i)^https?://", x):
                try:
                    dest = parse(x)[1]
                except ValueError:
                    warn.append("An embedded destination could not be parsed.")
                    continue
                if root(dest) != r:
                    warn.append(
                        "Embedded external destination "
                        + dest
                        + " requires review. No redirect was followed."
                    )
    if r == "linkedin.com" and u.path.lower().startswith(("/redir", "/safety/go")):
        unknown.append("LinkedIn outbound link. Destination not verified.")
    if u.query or len(value) > 80:
        info.append("Length and tracking or query values alone add no penalty.")
    scores = {}
    p = None
    detail = ""
    if not ip:
        try:
            p, low, high, scores, detail = predict(h)
        except Exception:
            from legacy import compare

            scores = compare(h)
            if scores:
                info.append(
                    "Ensemble unavailable. Legacy hostname scores are for comparison only. Rules determine the verdict."
                )
                if not known:
                    unknown.append(
                        "The domain is unrecognized and the ensemble is offline."
                    )
            else:
                unknown.append("ML unavailable. Only address checks ran.")
    if p is not None:
        if p >= high:
            warn.append(
                f"Combined hostname score {p:.1%} reaches the validation alert threshold {high:.1%}. This alone cannot confirm phishing."
            )
        elif p > low:
            info.append(
                f"Hostname score {p:.1%} is in the uncertain band ({low:.1%} to {high:.1%})."
            )
        else:
            info.append(
                f"Hostname score {p:.1%} falls in the lower band (up to {low:.1%})."
            )
    rep = "Google origin check skipped" if online else "Google origin check off"
    hit = False
    if online and not ip and psl(h).suffix and u.username is None:
        rep, hit = reputation(
            f"{u.scheme}://{h}" + (f":{u.port}" if u.port else "") + "/"
        )
        if "unavailable" in rep:
            unknown.append(rep + ". No reputation verdict.")
    if vt and (ip or not psl(h).suffix or u.username is not None):
        info.append(
            "VirusTotal skipped because the address has no eligible public hostname."
        )
    if vt and not ip and psl(h).suffix and u.username is None:
        notes, flagged = domain_report(h)
        info.extend(notes)
        if flagged:
            warn.append("Vendor alerts need independent review.")
        if "unavailable" in notes[0]:
            unknown.append("Requested domain report unavailable.")
    feed = BASE / "models/feed.json"
    if feed.exists():
        try:
            digest = hashlib.sha256(value.strip().encode()).hexdigest()
            data = json.loads(feed.read_text())
            if digest in data["hashes"]:
                hit = True
                reasons.append(
                    "Exact match in imported feed dated " + data["date"] + "."
                )
            else:
                info.append("No exact local feed match (" + data["date"] + ").")
        except Exception:
            unknown.append("Local feed unavailable.")
    if p is not None and p > low and not known and not hit and not severe:
        info.append(
            "This domain is outside the recognized list. The hostname evidence is insufficient for a low-risk verdict."
        )
    if known and not warn and not unknown and not severe and not hit:
        info.append(
            "Recognized domain with no strong address warnings. This reduces uncertainty about the host only."
        )
    if hit:
        label = "Threat listed"
        reasons.append(rep if "flagged" in rep else "Local reputation alert.")
    elif severe:
        label = "High risk"
    elif len(warn) > 1:
        label = "Suspicious"
    elif unknown:
        label = "Unable to verify"
    elif warn or (p is not None and p > low and not known):
        label = "Caution"
    else:
        label = "Low risk"
    action = {
        "Low risk": "No strong address warnings. Verify the page before sharing information.",
        "Caution": "Confirm the address through the official site before signing in.",
        "Unable to verify": "Use an official bookmark. Do not rely on this incomplete check.",
    }.get(
        label,
        "Avoid entering credentials. Open the service independently and report unexpected links.",
    )
    return dict(
        error=None,
        domain=r,
        host=h,
        label=label,
        score=p,
        scores=scores,
        terms=detail,
        reasons=list(dict.fromkeys(reasons + severe + warn + unknown + info)),
        action=action,
        reputation=rep,
    )
