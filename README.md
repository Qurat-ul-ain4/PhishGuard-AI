# PhishGuard AI — URL Phishing Detection

An educational URL-focused phishing detection project. It extracts URL features locally, produces an explainable baseline score, compares a character n-gram classifier and a Random Forest, and stores scan history in SQLite. The application never visits the URL.

## Run on Linux

```bash
cd PhishGuard-AI
python3 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
pip install -r requirements.txt
streamlit run app.py
```

Streamlit prints a local address (usually `http://localhost:8501`). On Windows, activate with `.venv\\Scripts\\Activate.ps1` and run the same `pip` and `streamlit` commands.

## Compare methods

Both trained models are included. Use Python 3.11 or 3.12. Run a scan to see three scores. The character model is primary, followed by Random Forest if unavailable, then a rules baseline. Warnings identify failures. Only the primary score enters history. Scores are uncalibrated and may be wrong.

## Reproduce training

Use the [UCI PhiUSIIL dataset](https://archive.ics.uci.edu/dataset/967/phiusil-phishing-url-dataset) by Prasad and Chandra (2024), CC BY 4.0. Save its CSV as dataset/phishing.csv. Run:

```bash
python train_model.py dataset/phishing.csv --url-column URL --label-column label --phishing-label 0
```

The split separates hostnames. Training writes models/forest.joblib and models/phishing_model.joblib. For generic URL/Label data the default phishing label is 1. Only load trusted joblib files. To check the dashboard, install pytest and run `python -m pytest -q test_comparison.py`.

## Project files

- `app.py` — Streamlit dashboard, scanner form, result explanations, history view
- `feature_extraction.py` — local URL parsing and numeric feature extraction
- `train_model.py` — deduplicated training/evaluation flow
- `detector.py` — inference and transparent baseline fallback
- `database.py` — SQLite history and dashboard counts
- `dataset/` — add a properly licensed labelled dataset here
- `models/` — trained model output is created here

## Security scope

This MVP inspects URL text only. It does not resolve DNS, follow redirects, fetch webpages, or open submitted links, which avoids exposing the app to malicious content during analysis. Do not test by visiting suspicious URLs. Scan history stores the submitted URL locally; avoid entering private tokens or sensitive query strings.

