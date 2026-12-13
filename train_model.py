"""Train/evaluate a Random Forest from a CSV with columns URL and Label (0=safe, 1=phishing)."""
from __future__ import annotations

import argparse
from pathlib import Path
from urllib.parse import urlparse

import joblib
import numpy as np
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import SGDClassifier
from sklearn.metrics import accuracy_score, confusion_matrix, f1_score, precision_score, recall_score
from sklearn.model_selection import GroupShuffleSplit

from feature_extraction import FEATURE_NAMES, canonicalize_url, extract_features, normalize_url


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("csv", nargs="?", default="dataset/phishing.csv", help="CSV with URL and Label columns")
    parser.add_argument("--url-column", default="URL")
    parser.add_argument("--label-column", default="Label")
    parser.add_argument("--phishing-label", default="1",
                        help="Value in the CSV that means phishing (UCI PhiUSIIL uses 0; default is 1)")
    args = parser.parse_args()
    data = pd.read_csv(args.csv)
    if args.url_column not in data or args.label_column not in data:
        raise SystemExit(f"CSV must include columns {args.url_column!r} and {args.label_column!r}.")
    data = data[[args.url_column, args.label_column]].dropna()
    data[args.url_column] = data[args.url_column].astype(str).map(normalize_url)
    original_labels = pd.to_numeric(data[args.label_column], errors="coerce")
    data = data.assign(_source_label=original_labels).dropna(subset=["_source_label"])
    data = data.drop_duplicates(subset=[args.url_column])
    if set(data["_source_label"].unique()) != {0, 1}:
        raise SystemExit("CSV labels must contain numeric classes 0 and 1.")
    phishing_label = int(args.phishing_label)
    if phishing_label not in (0, 1):
        raise SystemExit("--phishing-label must be 0 or 1.")
    # Normalize all source datasets to our internal convention: 0=legitimate, 1=phishing.
    data[args.label_column] = (data["_source_label"] == phishing_label).astype(int)
    if data[args.label_column].value_counts().min() < 2:
        raise SystemExit("Need at least two distinct URLs in each class for a stratified split.")
    X = pd.DataFrame([extract_features(url) for url in data[args.url_column]], columns=FEATURE_NAMES)
    y = data[args.label_column]
    # Keep each exact hostname in only one split. A random URL-level split can
    # put near-identical URLs from the same site in both train and test sets.
    groups = data[args.url_column].map(lambda value: urlparse(value).hostname or value)
    splitter = GroupShuffleSplit(n_splits=30, test_size=0.2, random_state=42)
    split = next((indices for indices in splitter.split(X, y, groups)
                  if y.iloc[indices[0]].nunique() == 2 and y.iloc[indices[1]].nunique() == 2), None)
    if split is None:
        raise SystemExit("Could not create a hostname-separated split containing both classes; check the dataset.")
    train_idx, test_idx = split
    X_train, X_test = X.iloc[train_idx], X.iloc[test_idx]
    y_train, y_test = y.iloc[train_idx], y.iloc[test_idx]
    def evaluate(candidate, predicted):
        return {
            "split_strategy": "hostname-separated holdout",
            "test_rows": int(len(y_test)), "accuracy": round(accuracy_score(y_test, predicted), 4),
            "precision": round(precision_score(y_test, predicted, zero_division=0), 4),
            "recall": round(recall_score(y_test, predicted, zero_division=0), 4),
            "f1": round(f1_score(y_test, predicted, zero_division=0), 4),
            "confusion_matrix": confusion_matrix(y_test, predicted, labels=[0, 1]).tolist(),
        }

    candidates = []
    forest = RandomForestClassifier(n_estimators=300, class_weight="balanced", random_state=42, n_jobs=-1)
    forest.fit(X_train, y_train)
    forest_metrics = evaluate("random_forest", forest.predict(X_test))
    print(f"Random Forest: {forest_metrics}")
    candidates.append((forest_metrics["f1"], {"kind": "numeric", "model": forest,
                        "features": FEATURE_NAMES, "metrics": forest_metrics}))

    # Character n-grams learn URL spellings and patterns instead of relying only
    # on a few coarse counts such as HTTPS, length, and digit totals.
    urls = data[args.url_column].map(canonicalize_url).reset_index(drop=True)
    char_train_urls = urls.iloc[train_idx].tolist()
    char_test_urls = urls.iloc[test_idx].tolist()
    vectorizer = TfidfVectorizer(analyzer="char", ngram_range=(3, 5), min_df=3,
                                 max_features=40000, dtype=np.float32, sublinear_tf=True)
    X_char_train = vectorizer.fit_transform(char_train_urls)
    X_char_test = vectorizer.transform(char_test_urls)
    char_model = SGDClassifier(loss="log_loss", class_weight="balanced", max_iter=15,
                               tol=1e-3, random_state=42, n_jobs=-1)
    char_model.fit(X_char_train, y_train)
    char_metrics = evaluate("char_tfidf", char_model.predict(X_char_test))
    print(f"Character n-gram model: {char_metrics}")
    candidates.append((char_metrics["f1"], {"kind": "char_tfidf", "model": char_model,
                        "vectorizer": vectorizer, "metrics": char_metrics}))

    _, artifact = max(candidates, key=lambda item: item[0])
    output = Path(__file__).parent / "models" / "phishing_model.joblib"
    output.parent.mkdir(parents=True, exist_ok=True)
    joblib.dump(artifact, output)
    print(f"Saved model: {output}")
    print(f"Selected model: {artifact['kind']} with held-out F1={artifact['metrics']['f1']}")


if __name__ == "__main__":
    main()
