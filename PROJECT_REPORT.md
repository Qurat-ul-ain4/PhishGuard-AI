# PhishGuard AI
## URL Based Phishing Attack Detection System

**Subject:** Information Security  
**Project type:** Educational machine learning prototype  
**Application:** Python, Streamlit, scikit-learn, SQLite

## Abstract

Phishing websites use deceptive URLs to impersonate trusted services and trick people into revealing credentials or other sensitive information. PhishGuard AI is a local web application that accepts a URL as text, extracts URL-based signals, and classifies it as likely safe, suspicious, or potential phishing. It displays a risk score and simple warning reasons, and keeps a local scan history. The submitted URL is not opened, fetched, or resolved by the application.

## Problem and objective

Users often have to judge suspicious links quickly, while URL appearance alone cannot prove that a website is malicious or safe. The objective of this project is to demonstrate how machine learning and explainable URL indicators can support an initial security review. The system is a screening aid, not a blocking product or a guarantee.

## Scope

The project analyzes URL text only. It does not inspect email bodies, attachments, page HTML, DNS, redirects, certificates, or live website reputation. The analyzer does not visit submitted links. Its prediction can be wrong, especially for URLs unlike the training data.

## System workflow

1. The user pastes a URL into the Streamlit page.
2. The application checks basic URL formatting and canonicalizes the input.
3. It derives lexical features such as URL length, hostname length, digits, subdomain count, IP address use, punycode, known shorteners, and suspicious words.
4. A trained model estimates the phishing class. Training compares a numeric Random Forest with a character n-gram URL classifier using a hostname-separated holdout.
5. The dashboard shows the category, model score, URL warning signals, and recent local scan history.

The input scheme (`http` or `https`) and a leading `www` are removed before feature/model processing to reduce collection-format shortcuts. HTTPS alone does not prove a site is safe.

## Dataset and label handling

The project used the [PhiUSIIL Phishing URL (Website) Dataset from UCI](https://archive.ics.uci.edu/dataset/967/phiusil-phishing-url-dataset), which contains URL and webpage-derived fields. This project uses only the raw `URL` string and `label`; it recomputes its own URL-only features. UCI defines label `0` as phishing and label `1` as legitimate. The training option `--phishing-label 0` maps these to the model's internal labels (`1` phishing, `0` legitimate). The dataset license is [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/); include attribution to Prasad and Chandra (2024) when sharing the project or report.

Exact duplicate URLs are removed, then the data is split by hostname so the same hostname is kept out of either the training or test portion. This reduces a common source of overly optimistic evaluation, though it does not eliminate every dataset bias or distribution shift.

## Current deployment

Each scan shows two trained models and a separate rules baseline. The character model supplies the primary result when available. The compact forest uses 64 trees, maximum depth 12 and minimum leaf size 5. On 47,514 held-out URLs, the retrained character model achieved accuracy 0.8867 and F1 0.8564. The compact forest achieved accuracy 0.8587 and F1 0.8095. These are classifier predictions at the default decision boundary, separate from the three risk bands in the UI.

## Historical model evaluation (original presentation)

The reported results are from the hostname-separated holdout in the user's completed Kali training run. Character n-gram model was selected by held-out F1; the numeric Random Forest was also evaluated.

| Model | Accuracy | Precision | Recall | F1 |
|---|---:|---:|---:|---:|
| Numeric Random Forest | 0.8591 | 0.9560 | 0.7057 | 0.8120 |
| Character n-gram | 0.8868 | 0.9449 | 0.7832 | 0.8565 |

Character n-gram confusion matrix (rows = actual class, columns = predicted class; class order 0=legitimate, 1=phishing): `[[26086, 936], [4442, 16050]]`. The model catches many phishing URLs, but the false-negative count shows that it still misses some. These are dataset holdout metrics, not a guarantee of real-world performance.

## Demonstration results

The following inputs were submitted as text to the app; neither URL was opened:

| Example | Observed output | Interpretation |
|---|---|---|
  | `https://example.com` | 50.6/100 · Suspicious | A false alarm is possible; no common URL warning signals were listed. |
  | `https://www.wikipedia.org/` | 24.7/100 · Likely safe | Known benign demonstration URL. |
  | `https://www.python.org/` | 26.9/100 · Likely safe | Known benign demonstration URL. |
  | `https://www.mozilla.org/` | 25.6/100 · Likely safe | Known benign demonstration URL. |
  | `http://198.51.100.42/login/verify/account` | 91.7/100 · Potential phishing | IP-address host and credential-related word. This documentation-only IP makes it a safe illustrative string; repeated scan returned the same score. |
  | `https://secure-login.example.test/account/verify` | 94.2/100 · Potential phishing | Synthetic test URL using the reserved `.test` domain; not a live phishing site. |
  | `http://paypal.com@198.51.100.42/login` | 85.6/100 · Potential phishing | Synthetic URL illustrating confusing `@` syntax and a documentation-only IP. |

  The score is a model output scaled to 100, not a calibrated probability. The `example.com` result demonstrates a limitation and should not be described as a confirmed phishing URL. Scan-history counters include experiments from older model versions; do not use them as current-model evaluation metrics.

## Security and privacy considerations

- The application never makes a network request to the submitted URL.
- Scan history is stored in a local SQLite database (`scan_history.db`).
- Users should avoid pasting URLs with private access tokens or personal query data because the raw URL is saved in local history.
- Suspicious URLs should not be opened as part of the demonstration.

## Limitations and future work

The training corpus can contain collection and labeling biases; high holdout scores do not guarantee performance on new campaigns. The character model's F1 of 0.8565 and the `example.com` false alarm show that the prototype needs further evaluation. Future work could add a separate, time-based dataset evaluation, calibrated thresholds, larger and independently sourced URL corpora, analyst-reviewed explanations, and optional reputation feeds with careful privacy controls.

## Run the project

Install dependencies and run `streamlit run app.py` as described in [README.md](README.md). To reproduce training with the UCI CSV, run:

```bash
python train_model.py dataset/phishing.csv --url-column URL --label-column label --phishing-label 0
```

