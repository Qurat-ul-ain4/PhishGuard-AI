"""Rebuild both original test partitions, then evaluate only their intersection."""

import csv, json, sys
from urllib.parse import urlsplit
import numpy as np
from sklearn.metrics import (
    confusion_matrix,
    accuracy_score,
    recall_score,
    precision_score,
)
from sklearn.model_selection import GroupShuffleSplit
from feature_extraction import root, lexical, bounded_host
from detector import load
from page_model import page_model
from fusion import combine

cols = json.load(open("snapshot_metrics.json"))["inputs"]
labels = {}
g = []
rows = []
with open(sys.argv[1], encoding="utf-8-sig") as f:
    for row in csv.DictReader(f):
        try:
            h = (
                urlsplit(row["URL"])
                .hostname.encode("idna")
                .decode()
                .lower()
                .rstrip(".")
                .removeprefix("www.")
            )
        except (ValueError, AttributeError, UnicodeError):
            h = ""
        y = 1 - int(row["label"])
        if "." in h:
            labels.setdefault(h, set()).add(y)
        if row["Domain"] and all(row[c] for c in cols):
            g.append(root(row["Domain"].lower().rstrip(".")))
            rows.append((h, y, [float(row[c]) for c in cols]))


def split(groups, seed, size):
    return next(
        GroupShuffleSplit(n_splits=1, random_state=seed, test_size=size).split(
            groups, groups=groups
        )
    )


hosts = np.array([h for h, s in labels.items() if len(s) == 1])
hg = np.array([root(h) for h in hosts])
ht, he = split(hg, 42, 0.15)
pt, pe = split(g, 83, 0.20)
assert (len(he), len(pe), len(pt)) == (33430, 45604, 190191)
excluded = set(hg[ht]) | {g[i] for i in pt}
eligible = set(hosts[he])
seen = set()
paired = []
for i in sorted(pe):
    h, y, x = rows[i]
    if h in eligible and h not in seen and root(h) == g[i] and g[i] not in excluded:
        paired.append((h, y, x))
        seen.add(h)
h, y, x = map(np.asarray, zip(*paired))
v, models, blend, low, cut = load()
nums = np.asarray([lexical(a) for a in h])
chars = v.transform([bounded_host(a) for a in h])
s = np.column_stack(
    [m.predict_proba(nums if i else chars)[:, 1] for i, m in enumerate(models)]
)
hp = blend.predict_proba(s)[:, 1]
pp = page_model().predict_proba(x)[:, 1]


def metrics(z):
    return dict(
        accuracy=accuracy_score(y, z),
        recall=recall_score(y, z),
        precision=precision_score(y, z),
        matrix=confusion_matrix(y, z).tolist(),
    )


report = dict(
    paired_hosts=len(h),
    hostname=metrics(hp >= cut),
    page=metrics(pp >= 0.5),
    combined=metrics(combine(hp, pp) >= 0.5),
)
print(report)
with open("combined_metrics.json", "w") as f:
    json.dump(report, f, indent=2)
