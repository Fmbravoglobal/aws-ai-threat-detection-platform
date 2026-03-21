"""
ML-based anomaly scoring for AWS threat detection.

Uses Isolation Forest (unsupervised) to detect outlier threat patterns
beyond rule-based thresholds. Trained on synthetic baseline GuardDuty
finding vectors and used to augment the rule-based risk score.
"""

from __future__ import annotations

import json
import os
from typing import List

import numpy as np

# sklearn is an optional dependency — fall back to rule-only scoring if absent
try:
    from sklearn.ensemble import IsolationForest
    from sklearn.preprocessing import MinMaxScaler
    _SKLEARN_AVAILABLE = True
except ImportError:
    _SKLEARN_AVAILABLE = False


# ---------------------------------------------------------------------------
# Feature extraction
# ---------------------------------------------------------------------------

KNOWN_RESOURCE_TYPES = [
    "s3bucket", "ec2instance", "iamuser", "iamaccesskey",
    "lambda", "ecs", "eks", "rds", "dynamodb", "ssm",
]

SENSITIVE_TITLE_KEYWORDS = [
    "credential", "unauthorized", "privilege", "escalation",
    "exfiltration", "bruteforce", "reconnaissance", "persistence",
]


def _resource_type_index(resource_type: str) -> int:
    rt = resource_type.lower().replace("_", "").replace(" ", "")
    for i, known in enumerate(KNOWN_RESOURCE_TYPES):
        if known in rt:
            return i
    return len(KNOWN_RESOURCE_TYPES)  # unknown = last bucket


def _title_sensitivity(title: str) -> int:
    t = title.lower()
    return sum(1 for kw in SENSITIVE_TITLE_KEYWORDS if kw in t)


def extract_features(findings: list[dict]) -> np.ndarray:
    """
    Convert a list of GuardDuty findings into a fixed-length numeric feature vector.

    Features (per findings list):
        0  max_severity         — highest severity score seen
        1  mean_severity        — average severity
        2  finding_count        — number of findings in batch
        3  credential_hits      — count of credential-related titles
        4  unauthorized_hits    — count of unauthorized-related titles
        5  iam_resource_hits    — count of IAM/AccessKey resource types
        6  title_sensitivity    — total sensitive keyword hits across titles
        7  resource_type_index  — numeric encoding of most common resource type
        8  multi_account        — 1 if findings span more than 1 account ID
    """
    if not findings:
        return np.zeros((1, 9))

    severities = [float(f.get("Severity", 0)) for f in findings]
    titles = [f.get("Title", "").lower() for f in findings]
    resource_types = [f.get("ResourceType", "").lower() for f in findings]
    accounts = set(f.get("AccountId", "") for f in findings if f.get("AccountId"))

    credential_hits = sum(1 for t in titles if "credential" in t)
    unauthorized_hits = sum(1 for t in titles if "unauthorized" in t)
    iam_hits = sum(1 for rt in resource_types if "iam" in rt or "accesskey" in rt)
    title_sens = sum(_title_sensitivity(t) for t in titles)

    # Most common resource type
    from collections import Counter
    rt_counter = Counter(resource_types)
    dominant_rt = rt_counter.most_common(1)[0][0] if rt_counter else ""
    rt_index = _resource_type_index(dominant_rt)

    vector = [
        max(severities),
        float(np.mean(severities)),
        len(findings),
        credential_hits,
        unauthorized_hits,
        iam_hits,
        title_sens,
        rt_index,
        1 if len(accounts) > 1 else 0,
    ]
    return np.array(vector).reshape(1, -1)


# ---------------------------------------------------------------------------
# Synthetic baseline training data
# ---------------------------------------------------------------------------

def _generate_baseline_samples(n: int = 300) -> np.ndarray:
    """
    Generate synthetic 'normal' GuardDuty event feature vectors for
    unsupervised baseline training. Real deployments should replace this
    with historical finding data from their environment.
    """
    rng = np.random.default_rng(42)

    # Normal: low severity (1-4), small batches, few IAM hits, no multi-account
    normal_samples = np.column_stack([
        rng.uniform(1.0, 4.0, n),        # max_severity
        rng.uniform(0.5, 3.5, n),        # mean_severity
        rng.integers(1, 4, n),            # finding_count
        rng.integers(0, 1, n),            # credential_hits
        rng.integers(0, 1, n),            # unauthorized_hits
        rng.integers(0, 1, n),            # iam_resource_hits
        rng.integers(0, 2, n),            # title_sensitivity
        rng.integers(0, 4, n),            # resource_type_index
        np.zeros(n),                      # multi_account
    ])
    return normal_samples


# ---------------------------------------------------------------------------
# Model singleton
# ---------------------------------------------------------------------------

class _AnomalyScorer:
    """Singleton wrapper around a trained IsolationForest model."""

    def __init__(self) -> None:
        self._model: IsolationForest | None = None
        self._scaler: MinMaxScaler | None = None

    def _ensure_trained(self) -> None:
        if self._model is not None:
            return
        X_train = _generate_baseline_samples(300)
        self._scaler = MinMaxScaler()
        X_scaled = self._scaler.fit_transform(X_train)
        self._model = IsolationForest(
            n_estimators=100,
            contamination=0.05,
            random_state=42,
        )
        self._model.fit(X_scaled)

    def score(self, findings: list[dict]) -> tuple[int, bool]:
        """
        Returns:
            anomaly_boost  — additional risk points (0–30) based on ML score
            is_anomaly     — True if the model classifies this as an outlier
        """
        if not _SKLEARN_AVAILABLE:
            return 0, False

        self._ensure_trained()

        features = extract_features(findings)
        features_scaled = self._scaler.transform(features)

        # IsolationForest: predict returns -1 (anomaly) or 1 (normal)
        prediction = self._model.predict(features_scaled)[0]
        # decision_function: more negative = more anomalous
        raw_score = self._model.decision_function(features_scaled)[0]

        is_anomaly = prediction == -1

        # Normalise decision_function to a 0–30 boost
        # Typical range is roughly [-0.5, 0.5]; clip and invert so anomalies give +boost
        anomaly_boost = int(max(0, min(30, (-raw_score + 0.1) * 60))) if is_anomaly else 0

        return anomaly_boost, is_anomaly


_scorer = _AnomalyScorer()


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------

def get_ml_risk_boost(findings: list[dict]) -> tuple[int, bool, str]:
    """
    Compute an ML-derived risk boost to add to the rule-based score.

    Args:
        findings: list of GuardDuty finding dicts

    Returns:
        boost       — integer risk points to add (0–30)
        is_anomaly  — True if classified as anomalous
        explanation — human-readable explanation string
    """
    if not _SKLEARN_AVAILABLE:
        return 0, False, "ML scoring unavailable (scikit-learn not installed)"

    boost, is_anomaly = _scorer.score(findings)

    if is_anomaly:
        explanation = (
            f"ML anomaly detected: finding pattern deviates from baseline "
            f"(+{boost} risk points added by Isolation Forest model)"
        )
    else:
        explanation = "ML model: finding pattern within normal baseline range"

    return boost, is_anomaly, explanation
