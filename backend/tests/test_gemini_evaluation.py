import pytest

from types import SimpleNamespace

from evaluation.gemini_evaluation import (
    CapturingClient,
    reference_outcome,
    APPROVED_MODEL,
)


def make_claim(**changes):
    values = {
        "claim_id": "c1",
        "fact_id": "synthetic-fact",
        "field": "user_auth_count_5m",
        "operator": "eq",
        "claimed_value": 12,
        "value_type": "integer",
        "evidence_references": ["synthetic-fact"],
        "temporal_scope": None,
    }

    values.update(changes)

    return SimpleNamespace(**values)


def score(claim):
    return reference_outcome(
        claim,
        {"user_auth_count_5m": 12},
        {
            "synthetic-fact": {
                "field": "user_auth_count_5m",
                "value_type": "integer",
            }
        },
        {"synthetic-fact": "historical"},
        set(),
    )


def test_independent_supported_claim():
    assert score(make_claim()) == "supported"


def test_independent_contradicted_claim():
    assert score(
        make_claim(claimed_value=13)
    ) == "contradicted"


def test_independent_invalid_citation():
    assert score(
        make_claim(
            evidence_references=["invented"]
        )
    ) == "invalid_claim"


def test_independent_boolean_substitution():
    assert score(
        make_claim(claimed_value=True)
    ) == "invalid_claim"


def test_changed_provider_payload_blocked(tmp_path):
    trace = {"request_attempted": False}

    client = CapturingClient(
        real_client=None,
        approved_payload={"modality": "authentication"},
        trace=trace,
        raw_output_path=tmp_path / "raw.json",
    )

    with pytest.raises(RuntimeError):
        client.generate_content(
            model=APPROVED_MODEL,
            contents='{"modality":"network"}',
        )

    assert trace["request_attempted"] is False


def test_additional_request_blocked(tmp_path):
    client = CapturingClient(
        real_client=None,
        approved_payload={},
        trace={"request_attempted": True},
        raw_output_path=tmp_path / "raw.json",
    )

    with pytest.raises(RuntimeError):
        client.generate_content(
            model=APPROVED_MODEL,
            contents="{}",
        )