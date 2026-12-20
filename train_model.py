import csv, json, joblib, numpy as np, sys
from urllib.parse import urlsplit
from sklearn.model_selection import GroupShuffleSplit
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import SGDClassifier, LogisticRegression
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import confusion_matrix, precision_recall_fscore_support
from xgboost import XGBClassifier
from feature_extraction import root, lexical

data = {}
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
            if "." in h:
                data.setdefault(h, set()).add(1 - int(row["label"]))
        except (ValueError, AttributeError, UnicodeError):
            continue
hosts = np.array([h for h, s in data.items() if len(s) == 1])
y = np.array([next(iter(data[h])) for h in hosts])
groups = np.array([root(h) for h in hosts])
X = np.array([lexical(h) for h in hosts])


def split(idx, size):
    a, b = next(
        GroupShuffleSplit(n_splits=1, test_size=size, random_state=42).split(
            idx, groups=groups[idx]
        )
    )
    return idx[a], idx[b]


a, test = split(np.arange(len(y)), 0.15)
a, val = split(a, 0.15 / 0.85)
train, cal = split(a, 0.1 / 0.7)
v = TfidfVectorizer(
    analyzer="char", ngram_range=(2, 5), min_df=5, max_features=30000, dtype=np.float32
)
m = [
    SGDClassifier(
        loss="log_loss", alpha=0.000003, max_iter=250, tol=1e-5, random_state=42
    ),
    RandomForestClassifier(
        n_estimators=48, max_depth=12, min_samples_leaf=12, n_jobs=2, random_state=42
    ),
    XGBClassifier(
        n_estimators=170, max_depth=6, learning_rate=0.12, n_jobs=2, random_state=42
    ),
]
m[0].fit(v.fit_transform(hosts[train]), y[train])
for model in m[1:]:
    model.fit(X[train], y[train])
m[1].n_jobs = 1


def scores(idx):
    return np.column_stack(
        [
            model.predict_proba(X[idx] if i else v.transform(hosts[idx]))[:, 1]
            for i, model in enumerate(m)
        ]
    )


blend = LogisticRegression().fit(scores(cal), y[cal])
p = blend.predict_proba(scores(val))[:, 1]
# Choose the most sensitive cutoff with <=1% false positives on validation.
cut = float(np.quantile(p[y[val] == 0], 0.99, method="higher"))
print("Validation upper threshold", cut, flush=True)
low = min(0.4, float(np.quantile(p[y[val] == 1], 0.1)))
s = scores(test)


def metrics(p, t):
    z = p >= t
    return dict(
        accuracy=float(np.mean(z == y[test])),
        false_positive_rate=float(z[y[test] == 0].mean()),
        matrix=confusion_matrix(y[test], z).tolist(),
        precision_recall_f1=precision_recall_fscore_support(
            y[test], z, average="binary"
        )[:3],
    )


report = dict(
    split_sizes=list(map(len, [train, cal, val, test])),
    low=low,
    high=cut,
    weights=blend.coef_.tolist(),
    ensemble=metrics(blend.predict_proba(s)[:, 1], cut),
    ensemble_at_previous_cutoff=metrics(
        blend.predict_proba(s)[:, 1], 0.7806299560886472
    ),
    individual_at_half=[metrics(col, 0.5) for col in s.T],
)
print(report)
open("metrics.json", "w").write(json.dumps(report, indent=2))
joblib.dump((v, m, blend, low, cut), "models/ensemble.joblib", compress=3)
