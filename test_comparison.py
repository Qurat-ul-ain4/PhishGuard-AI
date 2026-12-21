from pathlib import Path

FULL = Path("models/ensemble.joblib").exists()
from streamlit.testing.v1 import AppTest
from unittest.mock import patch, Mock
import pytest, io
from detector import analyze_url
from extras import pdf, decode
from database import record


@patch("automatic.fetch_features", return_value={"reason": "test offline"})
def test_dashboard(mock_fetch):
    app = AppTest.from_file("app.py", default_timeout=30).run()
    app.text_input[0].set_value("https://www.linkedin.com/in/sample-student")
    app.button[0].click().run()
    assert not app.exception and app.success
    assert [m.label for m in app.metric] == (
        [
            "Character n-grams",
            "Random Forest",
            "XGBoost",
        ]
        if FULL
        else ["Character n-grams", "Random Forest"]
    )
    assert not app.session_state["history"]
    app.text_input[0].set_value("")
    app.button[0].click().run()
    assert app.error and not app.metric and not app.exception
    app.radio[0].set_value("Bulk").run()
    app.text_area[0].set_value(
        "enrollment.aiou.edu.pk\nhttps://linkedin.com.example.org"
    )
    app.checkbox[0].check()
    app.button[0].click().run()
    assert (
        not app.exception
        and app.success
        and app.error
        and len(app.session_state["history"]) == 2
    )
    next(b for b in app.button if b.label.startswith("Clear")).click().run()
    assert app.session_state["history"] == []


@pytest.mark.parametrize(
    "host",
    [
        "www.linkedin.com",
        "linkedin.com",
        "ca.linkedin.com",
        "enrollment.aiou.edu.pk",
        "cms.example.edu.pk",
        "cms.iefr.edu.pk",
        "cms.must.edu.pk",
        "cms.comsats.edu.pk",
        "cms.nu.edu.pk",
        "cms.bahria.edu.pk",
    ],
)
def test_paths(host):
    base = analyze_url(host)
    for path in [
        "/in/sample-student",
        "/jobs/view/1234567890/",
        "/student/login?semester=5&session=2026&course=InformationSecurity",
        "/student/attendance?token=" + "t" * 400,
        "/profile?q=student@example.org",
    ]:
        r = analyze_url("https://" + host + path)
        assert r["score"] == base["score"] and r["label"] == base["label"]
        if FULL:
            assert r["label"] in ("Low risk", "Caution") and len(r["scores"]) == 3
        else:
            assert (
                r["label"] in ("Low risk", "Unable to verify") and len(r["scores"]) == 2
            )
        assert len(r["reasons"]) >= 2 and r["action"]
    if host in ("www.linkedin.com", "enrollment.aiou.edu.pk"):
        assert base["label"] == "Low risk"


@pytest.mark.parametrize(
    "s",
    [
        "https://linkedin.com.example.org/login",
        "https://www.linkedin.com@other.example/login",
        "https://enrollment.aiou.edu.pk@other.example",
    ],
)
def test_deception(s):
    r = analyze_url(s)
    assert r["label"] == "High risk" and r["host"].endswith(
        ("example.org", "other.example")
    )


@pytest.mark.parametrize(
    "s",
    [
        "",
        "https://[bad",
        "ftp://example.org",
        "a b.com",
        "https://x.com:99999",
        "javascript:alert(1)",
        "https://127.1",
        "file:///tmp/a",
        "http://a.com\\@b.com",
    ],
)
def test_invalid(s):
    assert analyze_url(s)["error"]


def test_privacy():
    h = []
    with patch("detector.requests.get") as get:
        r = analyze_url("https://cms.example.edu.pk/student?token=PRIVATE_VALUE")
        record(h, r)
        assert (
            not get.called
            and "PRIVATE_VALUE" not in repr([h, r])
            and pdf(r).startswith(b"%PDF")
        )
        assert list(h[0]) == ["domain", "verdict"]


def test_reputation():
    with patch.dict("os.environ", {"SAFE_BROWSING_KEY": "test"}), patch(
        "detector.requests.get"
    ) as get:
        get.return_value = Mock(status_code=200)
        get.return_value.json.return_value = {"cacheDuration": "60s", "threats": [{}]}
        assert (
            analyze_url("https://linkedin.com/in/a?token=private", True)["label"]
            == "Threat listed"
        )
        assert get.call_args.kwargs["params"] == {"urls": "https://linkedin.com/"}
        get.return_value.status_code = 403
        assert analyze_url("https://linkedin.com", True)["label"] == "Unable to verify"


def test_fallback():
    with patch("detector.load", side_effect=FileNotFoundError), patch(
        "legacy.compare", return_value={}
    ):
        r = analyze_url("linkedin.com")
        assert not r["scores"] and r["label"] == "Unable to verify"


def test_redirect():
    assert (
        analyze_url("https://linkedin.com/?next=https%3A%2F%2Fexample.org")["label"]
        != "Low risk"
    )
    assert analyze_url("https://lnkd.in/short")["label"] == "Unable to verify"


def test_qr():
    import qrcode

    buf = io.BytesIO()
    qrcode.make("https://linkedin.com").save(buf, format="PNG")
    assert decode(buf.getvalue()) == "https://linkedin.com"


def test_evidence():
    from evidence import inspect_html

    notes = inspect_html(
        "example.org",
        b'<title>LinkedIn</title><form action="https://other.org"><input type=password></form>',
    )
    assert len(notes) == 4
    with patch.dict("os.environ", {"VT_API_KEY": "test"}), patch(
        "evidence.requests.get"
    ) as get:
        get.return_value.status_code = 200
        get.return_value.json.return_value = {
            "data": {
                "attributes": {
                    "last_analysis_stats": {"malicious": 3},
                    "last_dns_records": [],
                    "creation_date": 1500000000,
                }
            }
        }
        result = analyze_url("linkedin.com/in/user", vt=True)
        assert result["label"] != "Low risk" and any(
            "DNS" in x for x in result["reasons"]
        )


def test_existing_models_fallback():
    with patch("detector.load", side_effect=FileNotFoundError):
        r = analyze_url("linkedin.com/in/example")
        assert r["score"] is None and r["label"] == "Low risk" and r["scores"]
        assert (
            analyze_url("cms.example.edu.pk/student/login")["label"]
            == "Unable to verify"
        )
        assert analyze_url("linkedin.com.example.org")["label"] == "High risk"


def test_feed(tmp_path):
    import hashlib, json

    (tmp_path / "models").mkdir()
    url = "https://linkedin.com/in/example"
    (tmp_path / "models/feed.json").write_text(
        json.dumps(
            {"hashes": [hashlib.sha256(url.encode()).hexdigest()], "date": "test"}
        )
    )
    with patch("detector.BASE", tmp_path):
        assert analyze_url(url)["label"] == "Threat listed"


@pytest.mark.parametrize(
    "url",
    [
        "https://linkedin-login.example.org",
        "https://linkedln.com",
        "http://www.linkedin.com",
        "https://docs.google.com/forms/",
        "https://www.linkedin.com/redir/redirect?url=https://example.org",
    ],
)
def test_review(url):
    assert analyze_url(url)["label"] != "Low risk"


@pytest.mark.parametrize(
    "body,expected",
    [
        ({}, "Low risk"),
        ({"threats": []}, "Low risk"),
        ({"error": "unexpected"}, "Unable to verify"),
        ({"threats": 42}, "Unable to verify"),
    ],
)
def test_google_empty_and_invalid(body, expected):
    with patch.dict("os.environ", {"SAFE_BROWSING_KEY": "test"}), patch(
        "detector.requests.get"
    ) as get:
        get.return_value.status_code = 200
        get.return_value.json.return_value = body
        assert (
            analyze_url("https://www.linkedin.com/in/sample-student", True)["label"]
            == expected
        )


@pytest.mark.parametrize(
    "payload,label",
    [
        ({}, "Low risk"),
        ({"matches": [{}]}, "Threat listed"),
        ({"error": 1}, "Unable to verify"),
    ],
)
def test_google_lookup(payload, label):
    import requests

    with patch.dict("os.environ", {"SAFE_BROWSING_KEY": "test"}), patch(
        "detector.requests.get"
    ) as get, patch("detector.requests.post") as post:
        get.return_value.status_code = 200
        get.return_value.json.side_effect = requests.exceptions.JSONDecodeError(
            "invalid", "", 0
        )
        post.return_value.status_code = 200
        post.return_value.json.return_value = payload
        assert (
            analyze_url("https://linkedin.com/in/a?token=private", True)["label"]
            == label
        )
        assert post.call_args.kwargs["json"]["threatInfo"]["threatEntries"] == [
            {"url": "https://linkedin.com/"}
        ]


@pytest.mark.skipif(not FULL, reason="requires the released model")
def test_release_metrics_and_features():
    import json
    from detector import load
    from feature_extraction import lexical

    report = json.loads(Path("metrics.json").read_text())
    _, models, _, low, high = load()
    assert report["low"] == low and report["high"] == high
    assert all(m.n_features_in_ == len(lexical("linkedin.com")) for m in models[1:])
    (tn, fp), (fn, tp) = report["ensemble"]["matrix"]
    assert tn + fp == 20156 and fn + tp == 13274
    assert tn + tp > 28026 and tp > 8070 and fp / (tn + fp) < 0.011


def test_online_defaults_and_opt_out():
    with patch.dict(
        "os.environ", {"VT_API_KEY": "mock", "SAFE_BROWSING_KEY": "mock"}
    ), patch("detector.requests.get") as get:
        get.return_value.status_code = 200
        get.return_value.json.side_effect = [
            {},
            {"data": {"attributes": {"last_analysis_stats": {"malicious": 0}}}},
        ]
        app = AppTest.from_file("app.py", default_timeout=30).run()
        assert [c.value for c in app.checkbox] == [True, True, True, False]
        app.text_input[0].set_value(
            "https://www.linkedin.com/in/sample-student?token=private"
        )
        app.button[0].click().run()
        assert (
            not app.exception
            and get.call_count == 2
            and "private" not in str(get.call_args_list)
        )
        app.checkbox[0].uncheck().run()
        app.checkbox[1].uncheck().run()
        app.checkbox[2].uncheck().run()
        app.text_input[0].set_value("https://enrollment.aiou.edu.pk")
        app.button[0].click().run()
        assert not app.exception and get.call_count == 2
        app.radio[0].set_value("Bulk").run()
        app.radio[0].set_value("Single URL").run()
        assert not any(c.value for c in app.checkbox)


def test_page_parser():
    from page_model import page_features, page_result

    html = b'<html><head><title>Example</title></head><body><img><input type="password"><script></script></body></html>'
    assert page_features(html)[6:10] == [1, 1, 0, 1]
    assert "model score" in page_result(html)
    with pytest.raises(ValueError):
        page_result(b"<img>")
