import pytest

from pydantic import ValidationError

from app.schemas.grounded_investigation import Hypothesis

from app.services.grounded_llm import (
    SYSTEM,
    PROMPT_VERSION,
    _provider_schema,
)


def test_generated_uncertainty_narrative_rejected():
    with pytest.raises(ValidationError):
        Hypothesis.model_validate({
            "kind": "possible_routine_authentication",
            "uncertainty": (
                "Successful network authentication using "
                "NTLM with standard user activity."
            ),
            "evidence_references": ["synthetic-fact"],
        })


def test_valid_uncertainty_literal_accepted():
    hypothesis = Hypothesis.model_validate({
        "kind": "possible_routine_authentication",
        "uncertainty": "unconfirmed",
        "evidence_references": ["synthetic-fact"],
    })

    assert hypothesis.uncertainty == "unconfirmed"


def test_provider_uncertainty_enum():
    schema = _provider_schema()

    uncertainty = schema["$defs"]["Hypothesis"][
        "properties"
    ]["uncertainty"]

    assert uncertainty["type"] == "string"
    assert uncertainty["enum"] == ["unconfirmed"]


def test_updated_prompt_contract():
    assert PROMPT_VERSION == "grounded-investigation-v3"

    assert '"unconfirmed"' in SYSTEM
    assert "Never place narrative text" in SYSTEM