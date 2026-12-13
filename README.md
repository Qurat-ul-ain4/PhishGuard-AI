# PhishGuard AI — URL Phishing Detection

An educational URL-focused phishing detection project. It extracts URL features locally, produces an explainable baseline score, can use a trained Random Forest, and stores scan history in SQLite. The application never visits the URL.

## Run on Linux

```bash
cd "Info Sec"
python3 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
pip install -r requirements.txt
streamlit run app.py
```

Streamlit prints a local address (usually `http://localhost:8501`). On Windows, activate with `.venv\\Scripts\\Activate.ps1` and run the same `pip` and `streamlit` commands.

## Train the ML model

Place a licensed, labelled CSV at `dataset/phishing.csv`. It must have columns `URL` and `Label`, with `0` for legitimate and `1` for phishing. Then run:

```bash
python train_model.py
```

For different column names, use `python train_model.py path/to/data.csv --url-column url --label-column label`. The script normalizes and deduplicates URLs before a stratified 80/20 split, trains a Random Forest, and reports accuracy, precision, recall, F1, and confusion matrix on the held-out split. The saved model is ignored by Git. Do not claim metrics until training has been run on a suitable dataset; keep the dataset source/license in your report.

Until a model exists, the app clearly identifies results as an explainable heuristic baseline. A risk score is not a calibrated probability and neither output guarantees a link is safe or malicious.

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
