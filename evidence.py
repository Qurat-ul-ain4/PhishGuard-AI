"""Optional passive checks. No requests are made to the submitted host."""

import os, requests
from datetime import datetime, timezone
from html.parser import HTMLParser
from urllib.parse import urljoin, urlsplit
from feature_extraction import root


def domain_report(host):
    key = os.getenv("VT_API_KEY")
    if not key:
        return ["VirusTotal unavailable (no key)."], False
    try:
        res = requests.get(
            "https://www.virustotal.com/api/v3/domains/" + host,
            headers={"x-apikey": key},
            timeout=4,
            allow_redirects=False,
        )
        if res.status_code == 429:
            return ["VirusTotal unavailable. API limit reached. Retry later."], False
        if res.status_code == 404:
            return [
                "VirusTotal has no report for this hostname. No vendor verdict."
            ], False
        if res.status_code != 200:
            raise ValueError
        a = res.json()["data"]["attributes"]
        n = int(a["last_analysis_stats"]["malicious"])
        notes = [f"VirusTotal snapshot for {host} · {n} malicious vendor reports."]
        if a.get("creation_date"):
            date = datetime.fromtimestamp(a["creation_date"], timezone.utc)
            notes.append(
                f"Registration recorded {date.date()} ({(datetime.now(timezone.utc)-date).days} days ago)."
            )
        if "last_dns_records" in a:
            notes.append(f"Last recorded DNS entries: {len(a['last_dns_records'])}.")
        exp = a.get("last_https_certificate", {}).get("validity", {}).get("not_after")
        if exp:
            notes.append(
                f"Last observed certificate expiry {exp}. No live TLS handshake."
            )
        return notes, n > 0
    except (
        ValueError,
        TypeError,
        KeyError,
        AttributeError,
        OverflowError,
        OSError,
        requests.RequestException,
    ):
        return ["VirusTotal unavailable. Domain report not verified."], False


class Snapshot(HTMLParser):
    def __init__(self, host):
        super().__init__()
        self.host = host
        self.base = "https://" + host + "/"
        self.notes = []
        self.title = False
        self.forms = 0

    def handle_starttag(self, tag, attrs):
        d = dict(attrs)
        if tag == "title":
            self.title = True
        if tag == "base" and d.get("href"):
            self.base = urljoin(self.base, d["href"])
        if tag == "form":
            self.forms += 1
        if tag == "input" and (d.get("type") or "").lower() == "password":
            self.notes.append("Password field present. Verify the form destination.")
        if tag == "meta" and (d.get("http-equiv") or "").lower() == "refresh":
            self.notes.append(
                "Page includes a refresh directive. Destination not followed."
            )
        for key in ("action", "formaction"):
            if key in d:
                u = urlsplit(urljoin(self.base, d[key] or ""))
                if u.scheme != "https" or root(u.hostname or "") != root(self.host):
                    self.notes.append("Form may send data off-domain or without HTTPS.")

    def handle_endtag(self, tag):
        if tag == "title":
            self.title = False

    def handle_data(self, data):
        if self.title:
            for b in ("linkedin", "microsoft", "google", "paypal"):
                if b in data.lower() and root(self.host) != b + ".com":
                    self.notes.append("Title mentions " + b + " on a different domain.")


def inspect_html(host, data):
    if len(data) > 500000:
        raise ValueError
    parser = Snapshot(host)
    parser.feed(data.decode("utf8", errors="replace"))
    parser.close()
    return [f"{parser.forms} forms in supplied HTML. Scripts were not run."] + list(
        dict.fromkeys(parser.notes)
    )
