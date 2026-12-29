"""Risk score (0-100) plus reasons. Uses the trained model if present, else rules."""
from pathlib import Path

import joblib
import pandas as pd

from .features import NAMES, extract

MODEL_PATH = Path(__file__).resolve().parent.parent / "ml" / "model.joblib"
model = joblib.load(MODEL_PATH) if MODEL_PATH.exists() else None

RULES = [  # (test, points, reason)
    (lambda f: f["is_ip"], 45, "Uses a raw IP address instead of a domain name"),
    (lambda f: f["at_sign"], 35, "Contains '@', which can hide the real destination"),
    (lambda f: f["punycode"], 30, "Internationalised domain that may imitate another"),
    (lambda f: not f["https"], 20, "Connection is not HTTPS"),
    (lambda f: f["words"] >= 2, 25, "Several sensitive words such as 'login' or 'verify'"),
    (lambda f: f["subdomains"] >= 3, 20, "Unusually many subdomains"),
    (lambda f: f["hyphens"] >= 3, 15, "Many hyphens in the domain"),
    (lambda f: f["shortener"], 25, "Shortened link hides the destination"),
    (lambda f: f["url_len"] > 90, 10, "Very long URL"),
]


def analyze(url: str) -> dict:
    f = extract(url)
    hits = [(points, reason) for test, points, reason in RULES if test(f)]
    if model is not None:
        score = round(100 * float(model.predict_proba(pd.DataFrame([f])[NAMES])[0][1]))
        engine = "ml"
    else:
        score = min(sum(p for p, _ in hits), 100)
        engine = "rules"
    verdict = "phishing" if score >= 70 else "suspicious" if score >= 40 else "safe"
    return {"score": score, "verdict": verdict, "reasons": [r for _, r in hits], "engine": engine}
