"""
PhishGuard - Offline URL Prediction & Feature Inspection

Loads the saved Keras 1D CNN model and character-level TextVectorization
configuration to classify URLs locally without ever visiting them.
"""

import re
import sys
from pathlib import Path
from typing import Any, Dict, Optional
from urllib.parse import urlparse

import tensorflow as tf

ML_DIR = Path(__file__).resolve().parent
BACKEND_DIR = ML_DIR.parent
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from ml.preprocess import (
    MODELS_DIR,
    VECTORIZER_CONFIG_PATH,
    load_vectorizer,
    vectorize_urls,
)

MODEL_PATH = MODELS_DIR / "phishguard_cnn.keras"

_IPV4_RE = re.compile(r"^(?:\d{1,3}\.){3}\d{1,3}$")


def extract_url_characteristics(url: str) -> Dict[str, Any]:
    """
    Extract purely lexical/structural URL characteristics locally.
    Never makes any network request or DNS lookup.
    """
    parsed = urlparse(url)
    hostname = parsed.hostname or ""
    path = parsed.path or ""
    query = parsed.query or ""

    num_dots = url.count(".")
    num_hyphens = url.count("-")
    num_digits = sum(c.isdigit() for c in url)
    num_special_chars = sum(not c.isalnum() for c in url)
    has_ip = bool(_IPV4_RE.match(hostname))
    subdomain_count = max(0, len(hostname.split(".")) - 2) if hostname and not has_ip else 0

    return {
        "url_length": len(url),
        "domain": hostname,
        "uses_https": parsed.scheme.lower() == "https",
        "has_ip_address": has_ip,
        "subdomain_count": subdomain_count,
        "num_dots": num_dots,
        "num_hyphens": num_hyphens,
        "num_digits": num_digits,
        "num_special_chars": num_special_chars,
        "has_at_symbol": "@" in url,
        "path_length": len(path),
        "has_query": bool(query),
    }


class PhishGuardPredictor:
    """Singleton-style wrapper around the trained 1D CNN model and vectorizer."""

    def __init__(
        self,
        model_path: Path = MODEL_PATH,
        vectorizer_path: Path = VECTORIZER_CONFIG_PATH,
    ) -> None:
        self.model_path = model_path
        self.vectorizer_path = vectorizer_path
        self.model: Optional[tf.keras.Model] = None
        self.vectorizer: Optional[tf.keras.layers.TextVectorization] = None

    def load(self) -> None:
        """Load the saved .keras model and vectorizer config from disk."""
        if not self.model_path.exists():
            raise FileNotFoundError(f"Model file not found at {self.model_path}")
        if not self.vectorizer_path.exists():
            raise FileNotFoundError(
                f"Vectorizer config not found at {self.vectorizer_path}"
            )

        self.model = tf.keras.models.load_model(self.model_path)
        self.vectorizer = load_vectorizer(self.vectorizer_path)

    @property
    def is_loaded(self) -> bool:
        return self.model is not None and self.vectorizer is not None

    def predict(self, url: str) -> Dict[str, Any]:
        """Run offline 1D CNN inference on a single URL."""
        if not self.is_loaded:
            self.load()

        tokens = vectorize_urls(self.vectorizer, [url])
        prob = float(self.model.predict(tokens, verbose=0)[0][0])
        is_phishing = prob >= 0.5
        prediction = "Phishing" if is_phishing else "Legitimate"
        confidence = prob if is_phishing else (1.0 - prob)

        return {
            "url": url,
            "prediction": prediction,
            "score": round(prob, 6),
            "confidence": round(confidence, 6),
            "characteristics": extract_url_characteristics(url),
        }


_predictor = PhishGuardPredictor()


def get_predictor() -> PhishGuardPredictor:
    """Return the shared predictor instance, loading it if necessary."""
    if not _predictor.is_loaded:
        _predictor.load()
    return _predictor


def predict_url(url: str) -> Dict[str, Any]:
    """Convenience function to predict a single URL."""
    return get_predictor().predict(url)


if __name__ == "__main__":
    test_urls = [
        "https://www.google.com",
        "https://www.github.com/tensorflow/tensorflow",
        "http://192.168.1.1/paypal-login/verify-account.html",
        "http://secure-update-appleid.login-verify-session.top/auth",
    ]
    predictor = get_predictor()
    print("Model and vectorizer loaded successfully.\n")
    for test_url in test_urls:
        result = predictor.predict(test_url)
        print(
            f"URL: {result['url']}\n"
            f"  Prediction: {result['prediction']} | "
            f"Phishing Score: {result['score']:.4f} | "
            f"Confidence: {result['confidence']:.4f}\n"
        )
