import json

import pytest

from fastapi.testclient import TestClient
from pydantic import ValidationError

from app.main import app

from app.schemas.ml_inference import (
    AuthenticationFeatures,
)

from app.services.ml_inference import (
    FEATURE_COLUMNS,
    MODEL_NAMES,
    score_authentication,
    load_model,
)

from app.services.authentication_replay import (
    load_replay_events,
    replay_authentication,
)


client = TestClient(app)


@pytest.fixture(autouse=True)
def authenticated_client(monkeypatch):
    from app.auth import dependencies
    from jose import jwt
    monkeypatch.setattr(dependencies, "SECRET_KEY", "test-only")
    monkeypatch.setattr(dependencies, "ALGORITHM", "HS256")
    token = jwt.encode({"user_id": 1, "sub": "test", "exp": 4102444800},
                       "test-only", algorithm="HS256")
    monkeypatch.setitem(client.headers, "Authorization", "Bearer " + token)



def sample_features():

    return {
        name: 0
        for name in FEATURE_COLUMNS
    }


@pytest.mark.parametrize("model_name", MODEL_NAMES)
def test_model_contract(model_name):

    model, fingerprint = load_model(model_name)

    assert tuple(
        model.feature_names_in_
    ) == FEATURE_COLUMNS

    assert list(model.classes_) == [0, 1]

    assert len(fingerprint) == 64


@pytest.mark.parametrize("model_name", MODEL_NAMES)
def test_model_inference(model_name):

    result = score_authentication(
        model_name,
        sample_features(),
    )

    assert 0 <= result.risk_score <= 1

    assert result.flagged == (
        result.risk_score >= 0.5
    )

    assert result.feature_count == 9
    assert result.calibrated_probability is False
    assert result.maliciousness_confirmed is False


def test_negative_features_rejected():

    features = sample_features()

    features["user_auth_count_5m"] = -1

    with pytest.raises(ValidationError):
        AuthenticationFeatures(**features)


def test_missing_features_rejected():

    features = sample_features()

    del features["user_auth_count_5m"]

    with pytest.raises(ValidationError):
        AuthenticationFeatures(**features)


def test_ground_truth_input_rejected():

    features = sample_features()

    features["ground_truth_label"] = "redteam_exact"

    with pytest.raises(ValidationError):
        AuthenticationFeatures(**features)


def test_non_integer_features_rejected():

    features = sample_features()

    features["user_auth_count_5m"] = 1.5

    with pytest.raises(ValidationError):
        AuthenticationFeatures(**features)


def test_replay_dataset_integrity():

    events = load_replay_events()

    assert len(events) == 434

    assert len({
        event["event_id"] for event in events
    }) == 434

    timestamps = [
        event["dataset_timestamp"]
        for event in events
    ]

    assert timestamps == sorted(timestamps)


def test_replay_excludes_ground_truth():

    result = replay_authentication(
        "xgboost",
        limit=434,
    )

    serialized = json.dumps(result)

    forbidden = [
        "ground_truth_label",
        "redteam_exact",
        "redteam_reference_key",
        "label_confidence",
        "matching_method",
        "matching_tier",
        "unlabelled_control",
    ]

    for field in forbidden:
        assert field not in serialized


@pytest.mark.parametrize(
    "model_name,expected_flagged",
    [
        ("logistic_regression", 231),
        ("random_forest", 214),
        ("xgboost", 205),
    ],
)
def test_replay_matches_original_predictions(
    model_name,
    expected_flagged,
):

    result = replay_authentication(
        model_name,
        limit=434,
    )

    assert result["events_scored"] == 434
    assert result["events_flagged"] == expected_flagged

    scores = [
        item["assessment"]["risk_score"]
        for item in result["candidates"]
    ]

    assert scores == sorted(scores, reverse=True)


def test_model_registry_endpoint():

    response = client.get("/ml/models")

    assert response.status_code == 200

    models = response.json()["models"]

    assert len(models) == 3

    assert all(
        model["available"] for model in models
    )


def test_score_endpoint():

    response = client.post(
        "/ml/score",
        json={
            "model": "xgboost",
            "features": sample_features(),
        },
    )

    assert response.status_code == 200

    assert 0 <= response.json()["risk_score"] <= 1


def test_invalid_model_rejected():

    response = client.post(
        "/ml/score",
        json={
            "model": "unknown",
            "features": sample_features(),
        },
    )

    assert response.status_code == 422


def test_replay_endpoint():

    response = client.get(
        "/ml/replay?model=xgboost&limit=5"
    )

    assert response.status_code == 200

    result = response.json()

    assert result["events_scored"] == 434
    assert len(result["candidates"]) == 5


def test_flagged_only_endpoint():

    response = client.get(
        "/ml/replay?flagged_only=true&limit=434"
    )

    assert response.status_code == 200

    candidates = response.json()["candidates"]

    assert len(candidates) == 205

    assert all(
        item["assessment"]["flagged"]
        for item in candidates
    )


def test_invalid_replay_limit():

    response = client.get("/ml/replay?limit=435")

    assert response.status_code == 422
