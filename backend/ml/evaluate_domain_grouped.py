"""
Hostname-Disjoint Holdout Evaluation for PhishGuard URL 1D CNN

Measures:
1. Exact hostname overlap between train.csv and test.csv.
2. Performance on the strictly hostname-disjoint subset of test.csv (exact
   hostnames never seen in train.csv).
3. Saves results to backend/models/domain_grouped_metrics.json.

Limitation: Grouping uses exact hostnames from urllib.parse.urlparse rather
than registrable domains (eTLD+1), because no offline public-suffix dataset
is bundled in the environment. Related subdomains such as example.com and
www.example.com are therefore treated as distinct groups.
The independent test split is never used for model selection or threshold tuning.
"""

import json
import sys
from pathlib import Path
from urllib.parse import urlparse

import pandas as pd
import tensorflow as tf
from sklearn.metrics import (
    accuracy_score,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
    roc_auc_score,
)

ML_DIR = Path(__file__).resolve().parent
BACKEND_DIR = ML_DIR.parent
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from ml.preprocess import (
    MODELS_DIR,
    TEST_PATH,
    TRAIN_PATH,
    VECTORIZER_CONFIG_PATH,
    load_vectorizer,
    vectorize_urls,
)

MODEL_PATH = MODELS_DIR / "phishguard_cnn.keras"
OUT_PATH = MODELS_DIR / "domain_grouped_metrics.json"


def _hostname(url: str) -> str:
    return (urlparse(str(url)).hostname or "").lower()


def main() -> None:
    train_df = pd.read_csv(TRAIN_PATH)
    test_df = pd.read_csv(TEST_PATH)

    train_hostnames = set(train_df["url"].map(_hostname))
    test_df["hostname"] = test_df["url"].map(_hostname)
    disjoint_df = test_df[~test_df["hostname"].isin(train_hostnames)].copy()
    shared_count = int(len(test_df) - len(disjoint_df))

    vec = load_vectorizer(VECTORIZER_CONFIG_PATH)
    model = tf.keras.models.load_model(MODEL_PATH)

    def eval_df(df: pd.DataFrame) -> dict:
        X = vectorize_urls(vec, df["url"])
        y_true = df["label"].values.astype(int)
        y_prob = model.predict(X, batch_size=256, verbose=0).ravel()
        y_pred = (y_prob >= 0.5).astype(int)
        tn, fp, fn, tp = confusion_matrix(y_true, y_pred).ravel()
        return {
            "samples": int(len(y_true)),
            "accuracy": round(float(accuracy_score(y_true, y_pred)), 4),
            "precision": round(float(precision_score(y_true, y_pred, zero_division=0)), 4),
            "recall": round(float(recall_score(y_true, y_pred, zero_division=0)), 4),
            "f1_score": round(float(f1_score(y_true, y_pred, zero_division=0)), 4),
            "roc_auc": round(float(roc_auc_score(y_true, y_prob)), 4),
            "fpr": round(float(fp / (fp + tn)), 4),
            "fnr": round(float(fn / (fn + tp)), 4),
            "confusion_matrix": [[int(tn), int(fp)], [int(fn), int(tp)]],
        }

    report = {
        "grouping_method": "exact_hostname",
        "etld_plus_one_implemented": False,
        "limitation": (
            "Uses exact hostname matching (example.com and www.example.com are treated "
            "as separate groups) because no offline public-suffix dataset is bundled."
        ),
        "probability_calibrated": False,
        "train_unique_hostnames": int(len(train_hostnames)),
        "test_total_samples": int(len(test_df)),
        "test_shared_hostname_samples": shared_count,
        "test_hostname_disjoint_samples": int(len(disjoint_df)),
        "full_test_metrics": eval_df(test_df),
        "hostname_disjoint_test_metrics": eval_df(disjoint_df),
    }

    with open(OUT_PATH, "w", encoding="utf-8") as f:
        json.dump(report, f, indent=2)

    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
