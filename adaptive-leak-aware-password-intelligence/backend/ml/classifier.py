"""
ML Risk Classifier
===================
Trains and uses a Logistic Regression model to classify password
risk into four categories: Weak, Moderate, Strong, Critical.

Features used:
  - length           (int)
  - shannon_entropy  (float, bits/char)
  - charset_entropy  (float, bits)
  - charset_diversity (int, 1-4 types)
  - pattern_score    (float, 0-10)
  - leak_presence    (bool → 0/1)

Label schema:
  0 → Weak
  1 → Moderate
  2 → Strong
  3 → Critical (paradoxically the worst bucket for UI display)

Note: "Critical" risk is defined as WORST. The model is deliberately
trained with a synthetic but plausible feature distribution.

Author: Adaptive LAPIS Research Team
"""

import json
import math
import os
import pickle
from pathlib import Path
from typing import Optional, Tuple

import numpy as np

# We dynamically import scikit-learn components to provide a graceful
# fallback when sklearn is not installed (e.g. in minimal environments).
try:
    from sklearn.linear_model import LogisticRegression
    from sklearn.preprocessing import StandardScaler
    from sklearn.pipeline import Pipeline
    from sklearn.model_selection import train_test_split
    from sklearn.metrics import classification_report, accuracy_score
    SKLEARN_AVAILABLE = True
except ImportError:
    SKLEARN_AVAILABLE = False
    print("[MLClassifier] Warning: scikit-learn not found. ML features will be disabled.")


# ─────────────────────────────────────────────
# Paths
# ─────────────────────────────────────────────

BASE_DIR   = Path(__file__).resolve().parent.parent.parent
MODEL_DIR  = BASE_DIR / "backend" / "ml"
MODEL_PATH = MODEL_DIR / "classifier.pkl"
META_PATH  = MODEL_DIR / "classifier_meta.json"


# ─────────────────────────────────────────────
# Label Definitions
# ─────────────────────────────────────────────

LABELS      = {0: "Weak", 1: "Moderate", 2: "Strong", 3: "Critical"}
LABEL_RISK  = {0: 3, 1: 2, 2: 1, 3: 4}   # risk level (4 = worst)


# ─────────────────────────────────────────────
# Feature Engineering
# ─────────────────────────────────────────────

def extract_features(
    length:            int,
    shannon_entropy:   float,
    charset_entropy:   float,
    charset_diversity: int,
    pattern_score:     float,   # 0-10, higher = more patterns detected
    leak_presence:     bool,
) -> list:
    """
    Convert raw password metrics into a feature vector for the classifier.
    All features are intentionally on interpretable scales — the pipeline
    StandardScaler handles normalisation internally.
    """
    return [
        float(length),
        float(shannon_entropy),
        float(charset_entropy),
        float(charset_diversity),
        float(pattern_score),
        1.0 if leak_presence else 0.0,
    ]


# ─────────────────────────────────────────────
# Synthetic Training Data Generator
# ─────────────────────────────────────────────

def _generate_training_data(n_samples: int = 5000) -> Tuple[np.ndarray, np.ndarray]:
    """
    Generate synthetic training data by simulating rule-based labelling.

    In production, this would be replaced/augmented with features extracted
    from a labelled password dataset (RockYou + manually categorised strong pwds).

    Label assignment logic mirrors real security research heuristics.
    """
    rng = np.random.default_rng(42)
    X, y = [], []

    def sample_password_features(label):
        if label == 0:   # Weak
            length     = int(rng.integers(4, 9))
            shannon    = rng.uniform(0.5, 1.8)
            charset_e  = rng.uniform(5, 30)
            diversity  = int(rng.integers(1, 3))
            patterns   = rng.uniform(3, 10)
            leaked     = rng.random() < 0.75
        elif label == 1: # Moderate
            length     = int(rng.integers(8, 12))
            shannon    = rng.uniform(1.5, 2.5)
            charset_e  = rng.uniform(30, 70)
            diversity  = int(rng.integers(2, 4))
            patterns   = rng.uniform(1, 4)
            leaked     = rng.random() < 0.25
        elif label == 2: # Strong
            length     = int(rng.integers(12, 20))
            shannon    = rng.uniform(2.5, 3.5)
            charset_e  = rng.uniform(70, 130)
            diversity  = int(rng.integers(3, 5))
            patterns   = rng.uniform(0, 2)
            leaked     = rng.random() < 0.02
        else:            # Critical (worst — compromised)
            length     = int(rng.integers(4, 10))
            shannon    = rng.uniform(0.2, 1.5)
            charset_e  = rng.uniform(3, 25)
            diversity  = int(rng.integers(1, 2))
            patterns   = rng.uniform(5, 10)
            leaked     = True  # always leaked
        return [
            float(length), float(shannon), float(charset_e),
            float(diversity), float(patterns), float(leaked),
        ]

    per_class = n_samples // 4
    for label in [0, 1, 2, 3]:
        for _ in range(per_class):
            X.append(sample_password_features(label))
            y.append(label)

    X = np.array(X, dtype=np.float64)
    y = np.array(y, dtype=np.int64)

    # Shuffle
    idx = rng.permutation(len(y))
    return X[idx], y[idx]


# ─────────────────────────────────────────────
# Model Training
# ─────────────────────────────────────────────

def train_model(n_samples: int = 6000, save: bool = True) -> Optional[object]:
    """
    Train a Logistic Regression classifier on synthetic password features.

    Returns the fitted Pipeline object (StandardScaler + LogisticRegression).
    """
    if not SKLEARN_AVAILABLE:
        print("[MLClassifier] Cannot train — scikit-learn not installed.")
        return None

    print("[MLClassifier] Generating training data...")
    X, y = _generate_training_data(n_samples)

    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=0.2, random_state=42, stratify=y
    )

    pipeline = Pipeline([
        ("scaler", StandardScaler()),
        ("clf",    LogisticRegression(
            max_iter=1000,
            C=1.0,
            class_weight="balanced",
            multi_class="auto",
            solver="lbfgs",
            random_state=42,
        )),
    ])

    print("[MLClassifier] Training Logistic Regression...")
    pipeline.fit(X_train, y_train)

    y_pred   = pipeline.predict(X_test)
    accuracy = accuracy_score(y_test, y_pred)
    report   = classification_report(y_test, y_pred, target_names=list(LABELS.values()))

    print(f"\n[MLClassifier] Test Accuracy: {accuracy:.2%}")
    print(report)

    if save:
        MODEL_DIR.mkdir(parents=True, exist_ok=True)
        with open(MODEL_PATH, "wb") as f:
            pickle.dump(pipeline, f)
        with open(META_PATH, "w") as f:
            json.dump({
                "accuracy":    round(accuracy, 4),
                "n_samples":   n_samples,
                "feature_names": [
                    "length", "shannon_entropy", "charset_entropy",
                    "charset_diversity", "pattern_score", "leak_presence",
                ],
                "labels": LABELS,
            }, f, indent=2)
        print(f"[MLClassifier] Model saved to {MODEL_PATH}")

    return pipeline


def load_model() -> Optional[object]:
    """Load pre-trained model from disk, or train a new one."""
    if not SKLEARN_AVAILABLE:
        return None

    if MODEL_PATH.exists():
        with open(MODEL_PATH, "rb") as f:
            return pickle.load(f)

    print("[MLClassifier] No saved model found — training now...")
    return train_model()


# ─────────────────────────────────────────────
# Classifier Interface
# ─────────────────────────────────────────────

class RiskClassifier:
    """
    Thin wrapper around the trained ML pipeline.
    """

    def __init__(self):
        self.model = load_model()
        self.available = self.model is not None

    def classify(
        self,
        length:            int,
        shannon_entropy:   float,
        charset_entropy:   float,
        charset_diversity: int,
        pattern_score:     float,
        leak_presence:     bool,
    ) -> dict:
        """
        Predict password risk class.

        Returns
        -------
        dict with:
          label        : str  (Weak / Moderate / Strong / Critical)
          label_id     : int  (0–3)
          probabilities: dict {label: prob}
          confidence   : float (max probability)
          available    : bool
        """
        if not self.available:
            return {
                "label": "Unknown",
                "label_id": -1,
                "probabilities": {},
                "confidence": 0.0,
                "available": False,
            }

        features = np.array([extract_features(
            length, shannon_entropy, charset_entropy,
            charset_diversity, pattern_score, leak_presence,
        )])

        pred_id   = int(self.model.predict(features)[0])
        proba     = self.model.predict_proba(features)[0]
        label_str = LABELS[pred_id]

        probs_dict = {LABELS[i]: round(float(p), 4) for i, p in enumerate(proba)}

        return {
            "label":         label_str,
            "label_id":      pred_id,
            "probabilities": probs_dict,
            "confidence":    round(float(proba[pred_id]), 4),
            "available":     True,
        }


# ─────────────────────────────────────────────
# Singleton accessor
# ─────────────────────────────────────────────

_classifier_instance: Optional[RiskClassifier] = None

def get_classifier() -> RiskClassifier:
    global _classifier_instance
    if _classifier_instance is None:
        _classifier_instance = RiskClassifier()
    return _classifier_instance


# ─────────────────────────────────────────────
# Standalone test
# ─────────────────────────────────────────────

if __name__ == "__main__":
    # Train fresh model
    train_model()

    clf = RiskClassifier()
    test_cases = [
        # (length, shannon, charset_entropy, diversity, pattern_score, leaked)
        (6,  1.2, 15,  1, 8.0, True),   # Critical
        (8,  1.8, 35,  2, 3.0, False),  # Weak/Moderate
        (12, 2.8, 80,  3, 1.0, False),  # Strong
        (16, 3.2, 130, 4, 0.0, False),  # Very Strong
        (7,  0.8, 12,  1, 9.0, True),   # Critical
    ]

    print("\nClassification results:")
    for args in test_cases:
        result = clf.classify(*args)
        print(f"  Features={args} → {result['label']} (conf={result['confidence']:.2%})")
