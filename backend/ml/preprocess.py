"""
PhishGuard - Dataset Preparation & Character-Level Preprocessing

Handles:
1. Cleaning and normalizing the raw PhiUSIIL Phishing URL Dataset:
   - Removes missing values and duplicate URLs
   - Normalizes labels to 0 = Legitimate, 1 = Phishing
   - Splits into stratified train (70%), validation (15%), and test (15%) sets
2. Character-level TextVectorization for the 1D CNN model.
"""

import json
from pathlib import Path
from typing import Tuple

import numpy as np
import pandas as pd
import tensorflow as tf
from sklearn.model_selection import train_test_split

# Paths
ML_DIR = Path(__file__).resolve().parent
BACKEND_DIR = ML_DIR.parent
DATA_DIR = BACKEND_DIR / "data"
MODELS_DIR = BACKEND_DIR / "models"

RAW_DATA_PATH = DATA_DIR / "phiusiil_raw.csv"
WEBFRAUD_DATA_PATH = DATA_DIR / "webfraud_raw.csv"
TRAIN_PATH = DATA_DIR / "train.csv"
VAL_PATH = DATA_DIR / "val.csv"
TEST_PATH = DATA_DIR / "test.csv"
VECTORIZER_CONFIG_PATH = MODELS_DIR / "vectorizer_config.json"

# Model preprocessing configuration
MAX_SEQUENCE_LENGTH = 200


def prepare_dataset(
    raw_path: Path = RAW_DATA_PATH,
    webfraud_path: Path = WEBFRAUD_DATA_PATH,
    random_state: int = 42,
) -> Tuple[pd.DataFrame, pd.DataFrame, pd.DataFrame]:
    """
    Load, clean, normalize, combine, deduplicate, and split the URL dataset.
    Combines PhiUSIIL with DatasetWebFraudDetection so legitimate URLs include
    both root domains and real sub-paths / non-www domains.
    """
    if not raw_path.exists():
        raise FileNotFoundError(f"Raw dataset not found at {raw_path}")

    print(f"Loading PhiUSIIL dataset from {raw_path}...")
    phi_df = pd.read_csv(raw_path, usecols=["URL", "label"])
    phi_df = phi_df.rename(columns={"URL": "url"})
    phi_df = phi_df.dropna(subset=["url", "label"]).copy()
    phi_df["url"] = phi_df["url"].astype(str).str.strip()
    phi_df = phi_df[phi_df["url"] != ""]
    # In PhiUSIIL: 1 = Legitimate, 0 = Phishing -> normalize to 0 = Legitimate, 1 = Phishing
    phi_df["label"] = (phi_df["label"].astype(int) == 0).astype(int)

    # Sample balanced 10,000 legitimate + 10,000 phishing from PhiUSIIL if webfraud_raw.csv is present,
    # so PhiUSIIL's root-only legitimate URLs do not overwhelm diverse path URLs.
    if webfraud_path.exists():
        print(f"Loading DatasetWebFraudDetection from {webfraud_path}...")
        wf_df = pd.read_csv(webfraud_path, usecols=["url", "verdict"])
        wf_df = wf_df.rename(columns={"verdict": "label"})
        wf_df = wf_df.dropna(subset=["url", "label"]).copy()
        wf_df["url"] = wf_df["url"].astype(str).str.strip()
        wf_df = wf_df[wf_df["url"] != ""]
        wf_df["label"] = wf_df["label"].astype(int)

        phi_legit = phi_df[phi_df["label"] == 0].sample(
            n=min(10000, (phi_df["label"] == 0).sum()), random_state=random_state
        )
        phi_phish = phi_df[phi_df["label"] == 1].sample(
            n=min(10000, (phi_df["label"] == 1).sum()), random_state=random_state
        )
        df = pd.concat([phi_legit, phi_phish, wf_df], ignore_index=True)
    else:
        df = phi_df

    initial_count = len(df)

    # Remove duplicate URLs to prevent data leakage across splits
    before_dedup = len(df)
    df = df.drop_duplicates(subset=["url"], keep="first").reset_index(drop=True)
    duplicates_removed = before_dedup - len(df)

    print(f"Initial rows: {initial_count:,}")
    print(f"Duplicates removed: {duplicates_removed:,}")
    print(f"Clean unique URLs: {len(df):,}")
    print("Class distribution (0=Legitimate, 1=Phishing):")
    print(df["label"].value_counts().to_dict())

    # Stratified split: 70% train, 15% validation, 15% test
    train_df, temp_df = train_test_split(
        df,
        test_size=0.30,
        stratify=df["label"],
        random_state=random_state,
    )
    val_df, test_df = train_test_split(
        temp_df,
        test_size=0.50,
        stratify=temp_df["label"],
        random_state=random_state,
    )

    DATA_DIR.mkdir(parents=True, exist_ok=True)
    train_df.to_csv(TRAIN_PATH, index=False)
    val_df.to_csv(VAL_PATH, index=False)
    test_df.to_csv(TEST_PATH, index=False)

    print(f"\nSaved splits to {DATA_DIR}:")
    print(f"  Train: {len(train_df):,} rows ({train_df['label'].mean():.2%} phishing)")
    print(f"  Val:   {len(val_df):,} rows ({val_df['label'].mean():.2%} phishing)")
    print(f"  Test:  {len(test_df):,} rows ({test_df['label'].mean():.2%} phishing)")

    return train_df, val_df, test_df


def create_char_vectorizer(
    max_length: int = MAX_SEQUENCE_LENGTH,
) -> tf.keras.layers.TextVectorization:
    """
    Create a character-level TextVectorization layer.
    standardize=None preserves URL case and special characters (/, ., -, ?, =, etc.).
    """
    return tf.keras.layers.TextVectorization(
        standardize=None,
        split="character",
        output_mode="int",
        output_sequence_length=max_length,
    )


def save_vectorizer_config(
    vectorizer: tf.keras.layers.TextVectorization,
    config_path: Path = VECTORIZER_CONFIG_PATH,
) -> None:
    """Save the adapted vectorizer vocabulary and sequence length to JSON."""
    config_path.parent.mkdir(parents=True, exist_ok=True)
    config = {
        "max_sequence_length": int(vectorizer.get_config()["output_sequence_length"]),
        "vocabulary": vectorizer.get_vocabulary(),
    }
    with open(config_path, "w", encoding="utf-8") as f:
        json.dump(config, f, ensure_ascii=False, indent=2)
    print(f"Saved vectorizer config ({len(config['vocabulary'])} tokens) to {config_path}")


def load_vectorizer(
    config_path: Path = VECTORIZER_CONFIG_PATH,
) -> tf.keras.layers.TextVectorization:
    """Reconstruct the character-level TextVectorization layer from saved config."""
    with open(config_path, "r", encoding="utf-8") as f:
        config = json.load(f)

    vectorizer = create_char_vectorizer(max_length=config["max_sequence_length"])
    vectorizer.set_vocabulary(config["vocabulary"])
    return vectorizer


def vectorize_urls(
    vectorizer: tf.keras.layers.TextVectorization,
    urls: list[str] | pd.Series,
) -> np.ndarray:
    """Convert a list or Series of URLs into integer token sequences."""
    url_list = [str(u) for u in urls]
    return vectorizer(tf.constant(url_list)).numpy()


if __name__ == "__main__":
    train_df, _, _ = prepare_dataset()
    vec = create_char_vectorizer()
    # Adapt ONLY on training URLs to avoid data leakage
    vec.adapt(train_df["url"].values)
    sample = ["https://www.google.com/search?q=phishguard"]
    encoded = vectorize_urls(vec, sample)
    print(f"\nVocabulary size: {vec.vocabulary_size()}")
    print(f"Sample encoded shape: {encoded.shape}")
    print(f"First 25 tokens: {encoded[0][:25].tolist()}")
