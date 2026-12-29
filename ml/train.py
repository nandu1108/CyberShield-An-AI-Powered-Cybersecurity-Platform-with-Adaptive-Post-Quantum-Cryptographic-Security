"""python -m ml.train ml/data/urls.csv --url-col url --label-col label --phishing-label 1"""
import argparse
from urllib.parse import urlsplit

import joblib
import pandas as pd
from sklearn.ensemble import HistGradientBoostingClassifier, RandomForestClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import accuracy_score, confusion_matrix, f1_score, precision_score, recall_score
from sklearn.model_selection import GroupShuffleSplit
from sklearn.pipeline import make_pipeline
from sklearn.preprocessing import StandardScaler

from backend.detector import MODEL_PATH
from backend.features import extract

ap = argparse.ArgumentParser()
ap.add_argument("csv")
ap.add_argument("--url-col", default="url")
ap.add_argument("--label-col", default="label")
ap.add_argument("--phishing-label", default="1", help="value that means phishing")
a = ap.parse_args()

df = pd.read_csv(a.csv).dropna(subset=[a.url_col, a.label_col]).drop_duplicates(a.url_col)
X = pd.DataFrame([extract(u) for u in df[a.url_col]])
y = (df[a.label_col].astype(str) == a.phishing_label).astype(int).to_numpy()
# split by host so the same site is never in both train and test
hosts = [urlsplit(u if "://" in u else "http://" + u).netloc for u in df[a.url_col]]
tr, te = next(GroupShuffleSplit(1, test_size=0.2, random_state=42).split(X, y, hosts))

models = {
    "logistic": make_pipeline(StandardScaler(), LogisticRegression(max_iter=1000)),
    "random_forest": RandomForestClassifier(100, min_samples_leaf=2, n_jobs=-1, random_state=42),
    "gradient_boosting": HistGradientBoostingClassifier(random_state=42),
}
best, best_f1 = None, -1
for name, m in models.items():
    pred = m.fit(X.iloc[tr], y[tr]).predict(X.iloc[te])
    tn, fp, fn, tp = confusion_matrix(y[te], pred, labels=[0, 1]).ravel()
    f1 = f1_score(y[te], pred)
    print(f"{name:18} acc={accuracy_score(y[te], pred):.4f} prec={precision_score(y[te], pred):.4f} "
          f"recall={recall_score(y[te], pred):.4f} f1={f1:.4f} fpr={fp / max(fp + tn, 1):.4f}")
    if f1 > best_f1:
        best, best_f1 = m, f1
joblib.dump(best, MODEL_PATH)
print("saved", MODEL_PATH)
