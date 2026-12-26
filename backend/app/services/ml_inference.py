import hashlib
from functools import lru_cache
from pathlib import Path

import joblib
import numpy as np
import pandas as pd

from app.schemas.ml_inference import (
    AuthenticationFeatures,
    AuthenticationScoreResponse,
)


BACKEND_DIR = Path(__file__).resolve().parents[2]

MODEL_DIR = BACKEND_DIR / "models" / "lanl_primary_tier1"

MODEL_NAMES = (
    "logistic_regression",
    "random_forest",
    "xgboost",
)

FEATURE_COLUMNS = (
    "user_auth_count_5m",
    "user_auth_count_1h",
    "user_failure_count_1h",
    "user_unique_destinations_1h",
    "source_auth_count_5m",
    "source_auth_count_1h",
    "source_failure_count_1h",
    "destination_auth_count_1h",
    "destination_unique_source_users_1h",
)

DECISION_THRESHOLD = 0.5


class ModelUnavailableError(RuntimeError):
    pass


@lru_cache(maxsize=3)
def load_model(model_name):

    if model_name not in MODEL_NAMES:
        raise ValueError("Unsupported model")

    path = MODEL_DIR / f"{model_name}.joblib"

    if not path.is_file():
        raise ModelUnavailableError(
            f"Model artifact unavailable: {model_name}"
        )

    try:
        artifact = path.read_bytes()

        fingerprint = hashlib.sha256(
            artifact
        ).hexdigest()

        # Load only trusted, locally generated artifacts.
        model = joblib.load(path)

        actual_features = tuple(
            getattr(model, "feature_names_in_", [])
        )

        if actual_features != FEATURE_COLUMNS:
            raise ValueError("Feature contract mismatch")

        classes = list(getattr(model, "classes_", []))

        if classes != [0, 1]:
            raise ValueError("Unexpected class contract")

        return model, fingerprint

    except Exception as exc:
        raise ModelUnavailableError(
            f"Unable to initialize {model_name}"
        ) from exc


def score_batch(model_name, feature_vectors):

    if not feature_vectors:
        return []

    model, fingerprint = load_model(model_name)

    validated = [
        AuthenticationFeatures.model_validate(item)
        for item in feature_vectors
    ]

    frame = pd.DataFrame(
        [item.model_dump() for item in validated],
        columns=list(FEATURE_COLUMNS),
        dtype=float,
    )

    scores = np.asarray(
        model.predict_proba(frame)[:, 1],
        dtype=float,
    )

    if not np.isfinite(scores).all():
        raise ModelUnavailableError(
            "Model returned non-finite scores"
        )

    if ((scores < 0) | (scores > 1)).any():
        raise ModelUnavailableError(
            "Model returned invalid scores"
        )

    return [
        AuthenticationScoreResponse(
            model=model_name,
            model_version=f"sha256:{fingerprint}",
            feature_count=len(FEATURE_COLUMNS),
            risk_score=float(score),
            decision_threshold=DECISION_THRESHOLD,
            flagged=bool(score >= DECISION_THRESHOLD),
        )
        for score in scores
    ]


def score_authentication(model_name, features):

    return score_batch(
        model_name,
        [features],
    )[0]


def get_model_registry():

    registry = []

    for name in MODEL_NAMES:

        try:
            _, fingerprint = load_model(name)

            registry.append({
                "model": name,
                "available": True,
                "model_version": f"sha256:{fingerprint}",
                "training_cohort": "lanl_primary_tier1",
                "validation_status": "preliminary",
                "feature_columns": list(FEATURE_COLUMNS),
                "decision_threshold": DECISION_THRESHOLD,
            })

        except ModelUnavailableError:
            registry.append({
                "model": name,
                "available": False,
            })

    return registry
