"""Separate benchmark on saved page structure, never mixed into URL-only metrics."""

import sys, json
import numpy as np
import pandas as pd
from sklearn.model_selection import GroupShuffleSplit
from sklearn.ensemble import HistGradientBoostingClassifier
from sklearn.metrics import (
    confusion_matrix,
    accuracy_score,
    recall_score,
    precision_score,
)
from feature_extraction import root
import joblib

cols = [
    "LineOfCode",
    "LargestLineLength",
    "HasTitle",
    "HasDescription",
    "NoOfiFrame",
    "HasHiddenFields",
    "HasPasswordField",
    "NoOfImage",
    "NoOfCSS",
    "NoOfJS",
    "HasCopyrightInfo",
    "HasSocialNet",
    "HasSubmitButton",
    "IsResponsive",
    "HasFavicon",
]
df = pd.read_csv(sys.argv[1], usecols=["Domain", "label"] + cols).dropna()
groups = df.Domain.str.lower().str.rstrip(".").map(root)
x = df[cols].to_numpy()
y = 1 - df.label.to_numpy()
train, test = next(
    GroupShuffleSplit(n_splits=1, test_size=0.20, random_state=83).split(
        x, groups=groups
    )
)
assert not set(groups.iloc[train]).intersection(groups.iloc[test])
model = HistGradientBoostingClassifier(
    max_iter=140, max_leaf_nodes=24, early_stopping=False, random_state=42
).fit(x[train], y[train])
z = model.predict(x[test])
report = dict(
    inputs=cols,
    train=len(train),
    test=len(test),
    matrix=confusion_matrix(y[test], z).tolist(),
    accuracy=accuracy_score(y[test], z),
    recall=recall_score(y[test], z),
    precision=precision_score(y[test], z),
)
print(report)
with open("snapshot_metrics.json", "w") as f:
    json.dump(report, f, indent=2)
joblib.dump(model, "models/snapshot.joblib", compress=3)
