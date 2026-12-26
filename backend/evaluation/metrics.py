from collections import Counter
from dataclasses import dataclass
from typing import Iterable


VALID_OUTCOMES = {
    "supported",
    "contradicted",
    "invalid_claim",
    "insufficient_evidence",
}


@dataclass(frozen=True)
class ClaimAssessment:
    case_id: str
    claim_id: str
    reference_outcome: str
    verifier_outcome: str

    def __post_init__(self):
        if not isinstance(self.case_id, str) or not self.case_id.strip():
            raise ValueError("case_id is required")

        if not isinstance(self.claim_id, str) or not self.claim_id.strip():
            raise ValueError("claim_id is required")

        if self.reference_outcome not in VALID_OUTCOMES:
            raise ValueError("Invalid reference outcome")

        if self.verifier_outcome not in VALID_OUTCOMES:
            raise ValueError("Invalid verifier outcome")


def safe_divide(numerator: int, denominator: int):
    if denominator == 0:
        return None

    return numerator / denominator


def calculate_metrics(
    assessments: Iterable[ClaimAssessment],
) -> dict:

    rows = list(assessments)

    case_ids = [row.case_id for row in rows]

    if len(case_ids) != len(set(case_ids)):
        raise ValueError("Duplicate evaluation case IDs")

    total = len(rows)

    reference_counts = Counter(
        row.reference_outcome for row in rows
    )

    verifier_counts = Counter(
        row.verifier_outcome for row in rows
    )

    true_acceptance = sum(
        row.reference_outcome == "supported"
        and row.verifier_outcome == "supported"
        for row in rows
    )

    false_acceptance = sum(
        row.reference_outcome != "supported"
        and row.verifier_outcome == "supported"
        for row in rows
    )

    true_rejection = sum(
        row.reference_outcome != "supported"
        and row.verifier_outcome != "supported"
        for row in rows
    )

    false_rejection = sum(
        row.reference_outcome == "supported"
        and row.verifier_outcome != "supported"
        for row in rows
    )

    reference_supported = reference_counts["supported"]
    reference_unsupported = total - reference_supported

    supported = verifier_counts["supported"]
    contradicted = verifier_counts["contradicted"]
    invalid = verifier_counts["invalid_claim"]
    insufficient = verifier_counts["insufficient_evidence"]

    exact_outcome_matches = sum(
        row.reference_outcome == row.verifier_outcome
        for row in rows
    )

    confusion_matrix = {
        expected: {
            actual: sum(
                row.reference_outcome == expected
                and row.verifier_outcome == actual
                for row in rows
            )
            for actual in sorted(VALID_OUTCOMES)
        }
        for expected in sorted(VALID_OUTCOMES)
    }

    assert supported + contradicted + invalid + insufficient == total

    assert (
        true_acceptance
        + false_acceptance
        + true_rejection
        + false_rejection
        == total
    )

    return {
        "total_claims": total,

        "reference_outcomes": {
            outcome: reference_counts[outcome]
            for outcome in sorted(VALID_OUTCOMES)
        },

        "verifier_outcomes": {
            outcome: verifier_counts[outcome]
            for outcome in sorted(VALID_OUTCOMES)
        },

        "true_acceptance": true_acceptance,
        "false_acceptance": false_acceptance,
        "true_rejection": true_rejection,
        "false_rejection": false_rejection,

        "verification_coverage": safe_divide(
            supported + contradicted,
            total,
        ),

        "conditional_evidence_support_rate": safe_divide(
            supported,
            supported + contradicted,
        ),

        "unconditional_support_rate": safe_divide(
            supported,
            total,
        ),

        "pre_verification_support_rate": safe_divide(
            reference_supported,
            total,
        ),

        "retained_claim_support_rate": safe_divide(
            true_acceptance,
            supported,
        ),

        "unsupported_acceptance_rate": safe_divide(
            false_acceptance,
            reference_unsupported,
        ),

        "supported_rejection_rate": safe_divide(
            false_rejection,
            reference_supported,
        ),

        "supported_retention_rate": safe_divide(
            true_acceptance,
            reference_supported,
        ),

        "unsupported_rejection_rate": safe_divide(
            true_rejection,
            reference_unsupported,
        ),

        "exact_outcome_accuracy": safe_divide(
            exact_outcome_matches,
            total,
        ),

        "binary_verification_accuracy": safe_divide(
            true_acceptance + true_rejection,
            total,
        ),

        "zero_claims": total == 0,

        "confusion_matrix": confusion_matrix,
    }