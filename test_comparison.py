from streamlit.testing.v1 import AppTest
from unittest.mock import patch
import detector


def test_dashboard(tmp_path):
    with patch("database.DB_PATH", tmp_path / "history.db"):
        app = AppTest.from_file("app.py", default_timeout=30).run()
        app.text_input[0].set_value("https://example.org")
        app.button[0].click().run()
        assert not app.exception
        assert [m.label for m in app.metric][3:6] == ["Character n-gram", "Random Forest", "Rules baseline"]
        app.text_input[0].set_value("")
        app.button[0].click().run()
        assert app.error and len(app.metric) == 3


def test_fallback(tmp_path):
    with patch.object(detector, "MODEL_PATH", tmp_path / "missing.joblib"):
        result = detector.analyze_url("example.org")
        assert len(result["errors"]) == 2 and result["mode"] == "Rules baseline"
