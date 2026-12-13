## GitHub / Streamlit deployment

Upload the contents of this folder to the repository root, including models/phishing_model.joblib. Deploy app.py on Streamlit Community Cloud. Select Python 3.12. The model metadata records scikit-learn 1.10.0; availability and cloud compatibility must be verified at deployment. The public app uses per-session history rather than shared SQLite to avoid exposing other users’ URLs. History resets when the session ends and is capped at 1000 scans. The original SQLite module is retained for local reference. Training CSV and screenshots are excluded from this deployment package; obtain the dataset from its source if retraining. The project report describes the original local version.

# PhishGuard AI — URL Phishing Detection

An educational URL-focused phishing detection project. It extracts URL features locally, compares a Random Forest with a character n-gram classifier, and stores scan history in SQLite. The application never visits the URL.

## Run on Linux

```bash
cd PhishGuard_GitHub
python3 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
pip install -r requirements.txt
streamlit run app.py
```

Streamlit prints a local address (usually `http://localhost:8501`). On Windows, activate with `.venv\\Scripts\\Activate.ps1` and run the same `pip` and `streamlit` commands.

## Train the ML model

The project was trained with the UCI PhiUSIIL CSV at `dataset/phishing.csv`. Its headers are `URL` and lowercase `label`; source labels are `0` phishing and `1` legitimate. Run:

```bash
python train_model.py dataset/phishing.csv --url-column URL --label-column label --phishing-label 0
```

The `--phishing-label 0` option maps UCI labels to the app's internal convention (1=phishing). For another dataset, check its labels and license first, then supply matching column names and the value that means phishing.

For different column names, use `python train_model.py path/to/data.csv --url-column url --label-column label`. The script normalizes and deduplicates URLs, canonicalizes away scheme and a leading `www` to reduce collection-format shortcuts, separates train/test by hostname to reduce same-site leakage, compares a numeric Random Forest with a character n-gram URL model, and saves the higher-F1 model. It reports accuracy, precision, recall, F1, and confusion matrix for both on the same held-out split. The saved model is included for deployment. Do not claim metrics until training has been run on a suitable dataset; keep the dataset source/license in your report.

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
