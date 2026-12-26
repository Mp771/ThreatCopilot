from app.services.authentication_evidence import build_authentication_evidence
from app.services.authentication_replay import replay_authentication


def valid_candidate_id():
    return replay_authentication("xgboost", limit=1)["candidates"][0]["candidate_id"]


def test_valid_authentication_candidate():
    candidate_id = valid_candidate_id()
    package = build_authentication_evidence(candidate_id)
    assert package.candidate_id == candidate_id
    assert package.evidence_modality == "authentication"


def test_unknown_authentication_candidate():
    package = build_authentication_evidence("xgboost:lanl-auth:999999")
    assert package.retrieval_status == "candidate_not_found"
    assert package.evidence_facts == []


def test_authentication_timestamp_is_dataset_relative():
    candidate = build_authentication_evidence(
        next(
            candidate["candidate_id"]
            for candidate in __import__(
                "app.services.authentication_replay",
                fromlist=["replay_authentication"],
            ).replay_authentication("xgboost", limit=434)["candidates"]
        )
    )
    timestamp = next(
        fact for fact in candidate.evidence_facts
        if fact.field == "dataset_relative_timestamp"
    )
    assert timestamp.unit == "LANL relative seconds"
    assert "not Unix" in timestamp.temporal_scope


def test_ground_truth_and_historical_provenance():
    package = build_authentication_evidence(valid_candidate_id())
    serialized = package.model_dump_json()
    for forbidden in ("ground_truth_label", "target", "redteam_reference_key", "label_confidence"):
        assert forbidden not in serialized
    feature = next(
        fact for fact in package.evidence_facts
        if fact.field == "source_auth_count_5m"
    )
    assert feature.derivation_method == "precomputed_historical_aggregation"


def test_risk_score_wording_is_not_calibrated_probability():
    package = build_authentication_evidence(valid_candidate_id())
    score = next(fact for fact in package.evidence_facts if fact.field == "experimental_risk_score")
    assert score.unit == "experimental uncalibrated risk score"
