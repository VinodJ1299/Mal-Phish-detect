"""
PhishGuard - 1D CNN Model Architecture, Training & Evaluation

Trains a character-level 1D Convolutional Neural Network on the cleaned
PhiUSIIL URL dataset, evaluates it on the unseen test split, and saves
the trained .keras model, vectorizer config, and evaluation metrics.
"""

import json
import sys
from pathlib import Path

import numpy as np
import pandas as pd
import tensorflow as tf
from sklearn.metrics import (
    accuracy_score,
    confusion_matrix,
    f1_score,
    precision_score,
    roc_auc_score,
    recall_score,
)

# Ensure project root / backend is importable when run as a script
ML_DIR = Path(__file__).resolve().parent
BACKEND_DIR = ML_DIR.parent
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from ml.preprocess import (
    MAX_SEQUENCE_LENGTH,
    MODELS_DIR,
    TEST_PATH,
    TRAIN_PATH,
    VAL_PATH,
    VECTORIZER_CONFIG_PATH,
    create_char_vectorizer,
    prepare_dataset,
    save_vectorizer_config,
    vectorize_urls,
)

MODEL_PATH = MODELS_DIR / "phishguard_cnn.keras"
METRICS_PATH = MODELS_DIR / "metrics.json"

# Initial model hyperparameters
EMBEDDING_DIM = 32
CNN_FILTERS = 64
KERNEL_SIZE = 3
BATCH_SIZE = 64
EPOCHS = 6
SEED = 42


def build_1d_cnn_model(
    vocab_size: int,
    max_length: int = MAX_SEQUENCE_LENGTH,
    embedding_dim: int = EMBEDDING_DIM,
    filters: int = CNN_FILTERS,
    kernel_size: int = KERNEL_SIZE,
) -> tf.keras.Model:
    """Build the character-level 1D CNN binary classifier."""
    model = tf.keras.Sequential(
        [
            tf.keras.layers.Input(shape=(max_length,), dtype="int32", name="url_tokens"),
            tf.keras.layers.Embedding(
                input_dim=vocab_size,
                output_dim=embedding_dim,
                name="char_embedding",
            ),
            tf.keras.layers.Conv1D(
                filters=filters,
                kernel_size=kernel_size,
                activation="relu",
                padding="same",
                name="conv1d_1",
            ),
            tf.keras.layers.MaxPooling1D(pool_size=2, name="maxpool_1"),
            tf.keras.layers.Conv1D(
                filters=filters,
                kernel_size=kernel_size,
                activation="relu",
                padding="same",
                name="conv1d_2",
            ),
            tf.keras.layers.GlobalMaxPooling1D(name="global_maxpool"),
            tf.keras.layers.Dense(64, activation="relu", name="dense_hidden"),
            tf.keras.layers.Dropout(0.3, name="dropout"),
            tf.keras.layers.Dense(1, activation="sigmoid", name="output"),
        ],
        name="phishguard_1d_cnn",
    )

    model.compile(
        optimizer=tf.keras.optimizers.Adam(),
        loss="binary_crossentropy",
        metrics=["accuracy"],
    )
    return model


def train_and_evaluate() -> None:
    """Run the full training, evaluation, and artifact-saving pipeline."""
    tf.keras.utils.set_random_seed(SEED)

    # Ensure dataset splits exist
    if not (TRAIN_PATH.exists() and VAL_PATH.exists() and TEST_PATH.exists()):
        prepare_dataset()

    print("Loading train, validation, and test splits...")
    train_df = pd.read_csv(TRAIN_PATH)
    val_df = pd.read_csv(VAL_PATH)
    test_df = pd.read_csv(TEST_PATH)

    # Adapt character vectorizer ONLY on training URLs (no data leakage)
    print("Adapting character-level TextVectorization on training URLs...")
    vectorizer = create_char_vectorizer(max_length=MAX_SEQUENCE_LENGTH)
    train_ds_text = tf.data.Dataset.from_tensor_slices(
        train_df["url"].astype(str).values
    ).batch(2048)
    vectorizer.adapt(train_ds_text)
    vocab_size = vectorizer.vocabulary_size()
    print(f"Vocabulary size: {vocab_size}")

    # Vectorize splits in batches
    print("Vectorizing URLs...")
    X_train = vectorize_urls(vectorizer, train_df["url"])
    y_train = train_df["label"].values.astype("float32")

    X_val = vectorize_urls(vectorizer, val_df["url"])
    y_val = val_df["label"].values.astype("float32")

    X_test = vectorize_urls(vectorizer, test_df["url"])
    y_test = test_df["label"].values.astype("int32")

    # Build model
    model = build_1d_cnn_model(vocab_size=vocab_size)
    model.summary()

    # Train model
    early_stop = tf.keras.callbacks.EarlyStopping(
        monitor="val_loss",
        patience=2,
        restore_best_weights=True,
        verbose=1,
    )

    print(f"\nStarting training for up to {EPOCHS} epochs (batch_size={BATCH_SIZE})...")
    history = model.fit(
        X_train,
        y_train,
        validation_data=(X_val, y_val),
        epochs=EPOCHS,
        batch_size=BATCH_SIZE,
        callbacks=[early_stop],
        verbose=1,
    )

    # Evaluate on unseen test set
    print("\nEvaluating on unseen test set...")
    y_prob = model.predict(X_test, batch_size=256, verbose=0).ravel()
    y_pred = (y_prob >= 0.5).astype(int)

    acc = float(accuracy_score(y_test, y_pred))
    prec = float(precision_score(y_test, y_pred))
    rec = float(recall_score(y_test, y_pred))
    f1 = float(f1_score(y_test, y_pred))
    roc_auc = float(roc_auc_score(y_test, y_prob))
    cm = confusion_matrix(y_test, y_pred).tolist()

    print("\n=== Unseen Test Set Results ===")
    print(f"Accuracy:  {acc:.4f}")
    print(f"Precision: {prec:.4f}")
    print(f"Recall:    {rec:.4f}")
    print(f"F1-Score:  {f1:.4f}")
    print(f"ROC-AUC:   {roc_auc:.4f}")
    print(f"Confusion Matrix (rows=actual [0,1], cols=pred [0,1]): {cm}")

    # Save model, vectorizer config, and metrics
    MODELS_DIR.mkdir(parents=True, exist_ok=True)
    model.save(MODEL_PATH)
    print(f"\nSaved trained model to {MODEL_PATH}")

    save_vectorizer_config(vectorizer, VECTORIZER_CONFIG_PATH)

    metrics_payload = {
        "dataset": "UCI PhiUSIIL Phishing URL Dataset (ID 967)",
        "train_samples": int(len(train_df)),
        "val_samples": int(len(val_df)),
        "test_samples": int(len(test_df)),
        "vocab_size": int(vocab_size),
        "max_sequence_length": MAX_SEQUENCE_LENGTH,
        "epochs_run": len(history.history["loss"]),
        "test_metrics": {
            "accuracy": round(acc, 4),
            "precision": round(prec, 4),
            "recall": round(rec, 4),
            "f1_score": round(f1, 4),
            "roc_auc": round(roc_auc, 4),
            "confusion_matrix": cm,
        },
    }
    with open(METRICS_PATH, "w", encoding="utf-8") as f:
        json.dump(metrics_payload, f, indent=2)
    print(f"Saved evaluation metrics to {METRICS_PATH}")


if __name__ == "__main__":
    train_and_evaluate()
