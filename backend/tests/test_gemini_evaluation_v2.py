import pytest

from evaluation.gemini_evaluation_v2 import (
    MODEL,
    remaining_case_ids,
    model_matches,
)


ORIGINAL_ORDER = [
    "authentication-02",
    "authentication-01",
    "authentication-03",
    "authentication-00",
]


def test_excludes_previous_case():
    remaining = remaining_case_ids(
        ORIGINAL_ORDER,
        ["authentication-02"],
        1,
    )

    assert len(remaining) == 3

    assert "authentication-02" not in remaining


def test_previous_request_count_mismatch():
    with pytest.raises(RuntimeError):
        remaining_case_ids(
            ORIGINAL_ORDER,
            ["authentication-02"],
            2,
        )


def test_invalid_previous_case_rejected():
    with pytest.raises(RuntimeError):
        remaining_case_ids(
            ORIGINAL_ORDER,
            ["unknown-case"],
            1,
        )


def test_model_version_matches():
    assert model_matches(MODEL)


def test_unexpected_model_rejected():
    assert not model_matches("gemini-2.5-flash")


def test_missing_model_version_rejected():
    assert not model_matches(None)