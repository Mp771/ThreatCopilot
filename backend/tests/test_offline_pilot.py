import json

import pytest

from evaluation.offline_pilot import (
    build_fixtures,
    build_reference_cases,
    run_pilot,
    write_results,
)


def test_fixture_count_and_hash_integrity():
    fixtures = build_fixtures()

    assert len(fixtures) == 6

    for fixture in fixtures.values():
        package = fixture.package

        assert package.provenance["synthetic"] is True
        assert package.evidence_package_hash == package.canonical_hash()


def test_reference_case_integrity():
    cases = build_reference_cases()

    assert len(cases) == 33
    assert len({case.case_id for case in cases}) == 33

    assert {case.expected_outcome for case in cases} == {
        "supported",
        "contradicted",
        "invalid_claim",
        "insufficient_evidence",
    }


def test_pilot_result_accounting():
    result = run_pilot()

    assert result["provider_calls"] == 0
    assert result["case_count"] == 33
    assert len(result["case_results"]) == 33
    assert result["metrics"]["total_claims"] == 33

    matched = sum(
        item["matched"]
        for item in result["case_results"]
    )

    assert matched + len(result["mismatches"]) == 33


def test_pilot_output_files(tmp_path):
    result = run_pilot()
    destination = tmp_path / "pilot"

    write_results(result, destination)

    assert (destination / "pilot_results.json").exists()
    assert (destination / "claim_results.csv").exists()

    saved = json.loads(
        (destination / "pilot_results.json").read_text(
            encoding="utf-8"
        )
    )

    assert saved["case_count"] == 33


def test_pilot_refuses_to_overwrite_results(tmp_path):
    destination = tmp_path / "existing"
    destination.mkdir()

    with pytest.raises(FileExistsError):
        write_results(run_pilot(), destination)