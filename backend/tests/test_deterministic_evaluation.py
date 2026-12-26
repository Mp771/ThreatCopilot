from collections import Counter

from evaluation.deterministic_evaluation import (
    authentication_cases,
    network_cases,
    evaluate_case,
    run_evaluation,
    NETWORK_CONDITIONS,
)


def test_authentication_fixture_count():
    cases = list(authentication_cases())

    assert len(cases) == 12

    for case in cases:
        assert len(case["expected"]) == 23


def test_network_fixture_count():
    cases = list(network_cases())

    assert len(cases) == 35

    counts = Counter(
        case["condition"] for case in cases
    )

    assert counts == {
        condition: 5
        for condition in NETWORK_CONDITIONS
    }


def test_individual_case_accounting():
    case = next(authentication_cases())
    result = evaluate_case(case)

    assert result["generated_claim_count"] == len(
        result["claim_results"]
    )

    assert result["reference_value_matches"] <= (
        result["generated_claim_count"]
    )

    assert result["generation_ms"] >= 0
    assert result["verification_ms"] >= 0


def test_complete_evaluation_accounting():
    result = run_evaluation()

    assert result["case_count"] == 47
    assert result["authentication_cases"] == 12
    assert result["network_cases"] == 35
    assert result["provider_calls"] == 0

    assert result["total_claims"] == sum(
        case["generated_claim_count"]
        for case in result["results"]
    )