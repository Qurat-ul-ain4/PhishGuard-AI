from unittest.mock import patch, MagicMock
from email.message import Message
import pytest, subprocess
from streamlit.testing.v1 import AppTest
from automatic import review, fetch_features
from html_worker import public_ip, read_page, Skip
from detector import analyze_url


@pytest.mark.parametrize(
    "url",
    [
        "https://127.0.0.1/",
        "https://www.linkedin.com@other.example/",
        "https://example.org:8443/",
        "http://example.org/",
        "https://example.org/logout",
        "https://example.org/p?a=private",
        "https://example.org/%72eset",
        "https://example.org/invite/abc",
    ],
)
def test_skip(url):
    with patch("automatic.fetch_features") as fetch:
        r = analyze_url(url)
        review(url, r)
        fetch.assert_not_called()
        assert "HTML skipped" in r["html_status"]


@pytest.mark.parametrize(
    "addr",
    [
        "127.0.0.1",
        "10.0.0.1",
        "169.254.169.254",
        "192.168.1.1",
        "224.1.2.3",
        "168.63.129.16",
    ],
)
def test_mixed_dns(addr):
    with patch(
        "socket.getaddrinfo",
        return_value=[(0, 0, 0, "", (a, 443)) for a in ["8.8.8.8", addr]],
    ):
        with pytest.raises(Skip):
            public_ip("example.org")


def page():
    r = MagicMock()
    r.status = 200
    r.headers = Message()
    r.headers["Content-Type"] = "text/html"
    r.getheader.side_effect = lambda name, default=None: r.headers.get(name, default)
    r.read.return_value = (
        b"<html><head><title>Test</title></head><body><img src='a'>"
        + b"x" * 800
        + b"</body></html>"
    )
    r.length = len(r.read.return_value)
    return r


def test_redirect_limits():
    with patch("html_worker.PinnedHTTPS") as c:
        r = page()
        r.status = 302
        r.headers["Location"] = "https://other.example/path"
        c.return_value.getresponse.return_value = r
        with pytest.raises(Skip):
            read_page("example.org", "/", "")
        assert c.call_count == 1


def test_combined_ui():
    with patch("html_worker.PinnedHTTPS") as c:
        c.return_value.getresponse.return_value = page()
        x = read_page("example.org", "/", "utm_source=abc")
        assert c.return_value.request.call_args.args == ("GET", "/")
    with patch("automatic.fetch_features", return_value=x) as fetch:
        app = AppTest.from_file("app.py", default_timeout=40).run()
        app.text_input[0].set_value("https://www.linkedin.com/in/sample-student")
        app.button[0].click().run()
        fetch.assert_called_once_with("www.linkedin.com", "/in/sample-student")
        assert not app.exception
        r = app.session_state["results"][0]
        assert r["combined"] == pytest.approx(0.7 * r["page_score"] + 0.3 * r["score"])
        assert "Static HTML" in r["html_status"]


def test_timeout():
    url = "https://example.org"
    r = analyze_url(url)
    label = r["label"]
    with patch(
        "automatic.fetch_features", side_effect=subprocess.TimeoutExpired("worker", 9)
    ):
        review(url, r)
        assert "timed out" in r["html_status"] and r["label"] == label


def test_worker():
    assert "reason" in fetch_features("localhost", "/")
