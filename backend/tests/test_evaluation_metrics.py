import pytest

from evaluation.metrics import (
    ClaimAssessment,
    calculate_metrics,
    safe_divide,
)


def assessment(case_id, expected, actual):
    return ClaimAssessment(
        case_id=case_id,
        claim_id=f"claim-{case_id}",
        reference_outcome=expected,
        verifier_outcome=actual,
    )


def test_safe_divide_zero_denominator():
    assert safe_divide(0, 0) is None
    assert safe_divide(5, 0) is None


def test_perfect_verification():
    rows = [
        assessment("1", "supported", "supported"),
        assessment("2", "contradicted", "contradicted"),
        assessment("3", "invalid_claim", "invalid_claim"),
        assessment(
            "4",
            "insufficient_evidence",
            "insufficient_evidence",
        ),
    ]

    result = calculate_metrics(rows)

    assert result["total_claims"] == 4
    assert result["true_acceptance"] == 1
    assert result["true_rejection"] == 3
    assert result["false_acceptance"] == 0
    assert result["false_rejection"] == 0
    assert result["exact_outcome_accuracy"] == 1.0
    assert result["unsupported_acceptance_rate"] == 0.0
    assert result["supported_retention_rate"] == 1.0
    assert result["verification_coverage"] == 0.5


def test_false_acceptance():
    rows = [
        assessment("1", "supported", "supported"),
        assessment("2", "contradicted", "supported"),
    ]

    result = calculate_metrics(rows)

    assert result["false_acceptance"] == 1
    assert result["unsupported_acceptance_rate"] == 1.0
    assert result["retained_claim_support_rate"] == 0.5


def test_false_rejection():
    rows = [
        assessment("1", "supported", "invalid_claim"),
        assessment("2", "supported", "supported"),
    ]

    result = calculate_metrics(rows)

    assert result["false_rejection"] == 1
    assert result["supported_rejection_rate"] == 0.5
    assert result["supported_retention_rate"] == 0.5


def test_binary_and_exact_accuracy_are_distinct():
    rows = [
        assessment(
            "1",
            "contradicted",
            "invalid_claim",
        ),
    ]

    result = calculate_metrics(rows)

    assert result["binary_verification_accuracy"] == 1.0
    assert result["exact_outcome_accuracy"] == 0.0


def test_empty_evaluation():
    result = calculate_metrics([])

    assert result["total_claims"] == 0
    assert result["zero_claims"] is True
    assert result["verification_coverage"] is None
    assert result["unsupported_acceptance_rate"] is None
    assert result["exact_outcome_accuracy"] is None


def test_invalid_reference_outcome():
    with pytest.raises(ValueError):
        assessment("1", "unknown", "supported")


def test_invalid_verifier_outcome():
    with pytest.raises(ValueError):
        assessment("1", "supported", "unknown")


def test_duplicate_case_ids():
    rows = [
        assessment("1", "supported", "supported"),
        assessment("1", "contradicted", "contradicted"),
    ]

    with pytest.raises(ValueError):
        calculate_metrics(rows)


def test_confusion_matrix():
    rows = [
        assessment("1", "supported", "supported"),
        assessment("2", "supported", "contradicted"),
        assessment("3", "invalid_claim", "supported"),
    ]

    result = calculate_metrics(rows)
    matrix = result["confusion_matrix"]

    assert matrix["supported"]["supported"] == 1
    assert matrix["supported"]["contradicted"] == 1
    assert matrix["invalid_claim"]["supported"] == 1