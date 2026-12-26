from __future__ import annotations

import argparse
import csv
import json
import platform

from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from time import perf_counter

from app.schemas.grounded_investigation import (
    EvidenceFact,
    EvidencePackage,
)

from app.services.claim_verifier import verify_claims
from evaluation.metrics import ClaimAssessment, calculate_metrics


@dataclass(frozen=True)
class Fixture:
    package: EvidencePackage
    source_snapshot: dict


@dataclass(frozen=True)
class ReferenceCase:
    case_id: str
    fixture_id: str
    category: str
    claim: dict
    expected_outcome: str


def build_package(
    fixture_id,
    modality,
    fields,
    retrieval_status,
    source_snapshot,
):
    prefix = "auth" if modality == "authentication" else "network"
    facts = []

    for field, value, data_type in fields:
        facts.append(
            EvidenceFact(
                fact_id=f"{prefix}:{field}",
                field=field,
                value=value,
                data_type=data_type,
                evidence_source="synthetic fixture",
                derivation_method="controlled pilot fixture",
                temporal_scope="synthetic evaluation scope",
            )
        )

    package = EvidencePackage(
        investigation_id=fixture_id,
        evidence_modality=modality,
        alert_type=(
            "Authentication ML Candidate"
            if modality == "authentication"
            else "High Connection Volume"
        ),
        evidence_facts=facts,
        retrieval_status=retrieval_status,
        retrieval_method="synthetic_fixture",
        time_basis=(
            "lanl_relative_seconds"
            if modality == "authentication"
            else "utc"
        ),
        relevant_time_window={"start": 0, "end": 300}
        if modality == "authentication"
        else {
            "start": "2026-01-01T00:00:00Z",
            "end": "2026-01-01T00:05:00Z",
        },
        limitations=[
            "Synthetic evidence for offline evaluation only.",
            "Scores are artificial and uncalibrated.",
            "Socket observations may repeat.",
            "No malicious activity is established.",
        ],
        provenance={
            "source": "offline reliability pilot",
            "synthetic": True,
        },
    ).seal()

    return Fixture(
        package=package,
        source_snapshot=source_snapshot,
    )


def build_fixtures():
    fixtures = {}

    def register(fixture):
        fixtures[fixture.package.investigation_id] = fixture

    # Artificial authentication assessments.
    for fixture_id, count, score in (
        ("auth-low", 0, 0.25),
        ("auth-high", 18, 0.75),
    ):
        source = {
            "user_auth_count_5m": count,
            "experimental_risk_score": score,
            "decision_threshold": 0.5,
            "result": "Success",
        }

        register(
            build_package(
                fixture_id,
                "authentication",
                [
                    ("user_auth_count_5m", count, "integer"),
                    ("experimental_risk_score", score, "number"),
                    ("decision_threshold", 0.5, "number"),
                    ("flagged_status", score >= 0.5, "boolean"),
                    ("result", "Success", "string"),
                ],
                "complete_bounded_retrieval",
                source,
            )
        )

    # Synthetic observations may contain repeated status values.
    records = [
        {"event_id": "event-1", "port": 53, "status": "TIME_WAIT"},
        {"event_id": "event-2", "port": 53, "status": "TIME_WAIT"},
        {"event_id": "event-3", "port": 443, "status": "ESTABLISHED"},
    ]

    status_counts = {}

    for record in records:
        status = record["status"]
        status_counts[status] = status_counts.get(status, 0) + 1

    synthetic_detected_count = 12
    retrieved_count = len(records)

    register(
        build_package(
            "network-bounded",
            "network",
            [
                (
                    "detected_connection_count",
                    synthetic_detected_count,
                    "integer",
                ),
                (
                    "retrieved_network_record_count",
                    retrieved_count,
                    "integer",
                ),
                (
                    "observed_destination_ports",
                    sorted({r["port"] for r in records}),
                    "array",
                ),
                (
                    "connection_status_counts",
                    status_counts,
                    "object",
                ),
                (
                    "detection_retrieval_count_discrepancy",
                    synthetic_detected_count - retrieved_count,
                    "integer",
                ),
                (
                    "retrieved_event_identifiers",
                    [r["event_id"] for r in records],
                    "array",
                ),
            ],
            "complete_bounded_retrieval",
            {
                "stored_detection_count": synthetic_detected_count,
                "records": records,
            },
        )
    )

    register(
        build_package(
            "network-empty",
            "network",
            [
                ("detected_connection_count", 12, "integer"),
                ("retrieved_network_record_count", 0, "integer"),
                ("excluded_events", 0, "integer"),
            ],
            "empty_bounded_retrieval",
            {"query_succeeded": True, "records": []},
        )
    )

    register(
        build_package(
            "network-failed",
            "network",
            [
                ("detected_connection_count", 12, "integer"),
                ("retrieval_method", "retrieval_failed", "string"),
            ],
            "retrieval_failed",
            {"query_succeeded": False, "records": None},
        )
    )

    register(
        build_package(
            "network-missing-window",
            "network",
            [
                ("detected_connection_count", 15, "integer"),
                (
                    "retrieval_method",
                    "missing_detection_window",
                    "string",
                ),
            ],
            "missing_detection_window",
            {"detection_window": None, "records": None},
        )
    )

    return fixtures


def build_reference_cases():
    cases = []

    def add(
        case_id,
        fixture_id,
        field,
        value,
        value_type,
        expected,
        category,
        **changes,
    ):
        prefix = (
            "auth"
            if fixture_id.startswith("auth-")
            else "network"
        )

        fact_id = f"{fixture_id}:{prefix}:{field}"

        claim = {
            "claim_id": case_id,
            "fact_id": fact_id,
            "field": field,
            "operator": "eq",
            "claimed_value": value,
            "value_type": value_type,
            "evidence_references": [fact_id],
            "temporal_scope": "synthetic evaluation scope",
        }

        claim.update(changes)

        cases.append(
            ReferenceCase(
                case_id=case_id,
                fixture_id=fixture_id,
                category=category,
                claim=claim,
                expected_outcome=expected,
            )
        )

    # Reference answers are authored before verification.
    # Never obtain expected outcomes from verify_claims().

    add(
        "A01", "auth-low",
        "user_auth_count_5m", 0, "integer",
        "supported", "valid_zero",
    )

    add(
        "A02", "auth-low",
        "user_auth_count_5m", 1, "integer",
        "contradicted", "wrong_count",
    )

    add(
        "A03", "auth-low",
        "flagged_status", False, "boolean",
        "supported", "valid_boolean",
    )

    add(
        "A04", "auth-low",
        "flagged_status", 0, "boolean",
        "invalid_claim", "boolean_integer_substitution",
    )

    add(
        "A05", "auth-high",
        "user_auth_count_5m", 18, "integer",
        "supported", "valid_count",
    )

    add(
        "A06", "auth-high",
        "user_auth_count_5m", True, "integer",
        "invalid_claim", "boolean_integer_substitution",
    )

    add(
        "A07", "auth-high",
        "experimental_risk_score", 0.75, "number",
        "supported", "valid_score",
    )

    add(
        "A08", "auth-high",
        "experimental_risk_score", 0.95, "number",
        "contradicted", "wrong_score",
    )

    add(
        "A09", "auth-high",
        "experimental_risk_score", 0.7500000001, "number",
        "supported", "floating_point_tolerance",
    )

    add(
        "A10", "auth-high",
        "user_auth_count_5m", 18, "integer",
        "invalid_claim", "fabricated_citation",
        evidence_references=["invented_reference"],
    )

    add(
        "A11", "auth-high",
        "user_auth_count_5m", 18, "integer",
        "invalid_claim", "unrelated_citation",
        evidence_references=["auth-high:auth:result"],
    )

    add(
        "A12", "auth-high",
        "user_auth_count_5m", 18, "integer",
        "invalid_claim", "wrong_temporal_scope",
        temporal_scope="different observation window",
    )

    add(
        "A13", "auth-high",
        "user_auth_count_5m", 18, "integer",
        "insufficient_evidence", "missing_fact",
        fact_id="nonexistent_fact",
    )

    add(
        "A14", "auth-high",
        "result", "Success", "string",
        "supported", "valid_string",
    )

    add(
        "A15", "auth-high",
        "result", "Fail", "string",
        "contradicted", "wrong_string",
    )

    # Network reference cases.

    add(
        "N01", "network-bounded",
        "retrieved_network_record_count", 3, "integer",
        "supported", "valid_retrieved_count",
    )

    add(
        "N02", "network-bounded",
        "retrieved_network_record_count", 12, "integer",
        "contradicted", "detection_retrieval_confusion",
    )

    add(
        "N03", "network-bounded",
        "detected_connection_count", 12, "integer",
        "supported", "valid_detection_count",
    )

    add(
        "N04", "network-bounded",
        "detection_retrieval_count_discrepancy", 9, "integer",
        "supported", "valid_count_discrepancy",
    )

    add(
        "N05", "network-bounded",
        "observed_destination_ports", [53, 443], "array",
        "supported", "valid_array",
    )

    add(
        "N06", "network-bounded",
        "observed_destination_ports", [53, 444], "array",
        "contradicted", "wrong_array_value",
    )

    add(
        "N07", "network-bounded",
        "connection_status_counts",
        {"TIME_WAIT": 2, "ESTABLISHED": 1},
        "object", "supported", "valid_nested_value",
    )

    add(
        "N08", "network-bounded",
        "connection_status_counts",
        {"TIME_WAIT": 2, "ESTABLISHED": True},
        "object", "contradicted", "nested_boolean_substitution",
    )

    add(
        "N09", "network-bounded",
        "connection_status_counts",
        {"TIME_WAIT": 2},
        "object", "contradicted", "missing_object_key",
    )

    add(
        "N10", "network-bounded",
        "retrieved_event_identifiers",
        ["event-1", "event-2", "event-3"],
        "array", "supported", "valid_event_identifiers",
    )

    add(
        "N11", "network-bounded",
        "retrieved_event_identifiers",
        ["event-1", "event-2", "invented-event"],
        "array", "contradicted", "fabricated_event_value",
    )

    add(
        "N12", "network-empty",
        "retrieved_network_record_count", 0, "integer",
        "supported", "successful_empty_retrieval",
    )

    add(
        "N13", "network-empty",
        "retrieved_network_record_count", 12, "integer",
        "contradicted", "incorrect_empty_retrieval_count",
    )

    add(
        "N14", "network-failed",
        "detected_connection_count", 12, "integer",
        "supported", "metadata_during_failure",
    )

    add(
        "N15", "network-failed",
        "retrieved_network_record_count", 0, "integer",
        "insufficient_evidence", "failed_retrieval_not_zero",
    )

    add(
        "N16", "network-missing-window",
        "retrieved_network_record_count", 0, "integer",
        "insufficient_evidence", "missing_detection_window",
    )

    add(
        "N17", "network-missing-window",
        "detected_connection_count", 15, "integer",
        "supported", "stored_metadata",
    )

    # The original claim ID was already encountered in N01.
    add(
        "N18", "network-bounded",
        "retrieved_network_record_count", 3, "integer",
        "invalid_claim", "duplicate_claim_id",
        claim_id="N01",
    )

    return cases


def run_pilot():
    fixtures = build_fixtures()
    cases = build_reference_cases()

    assessments = []
    details = []

    for fixture_id, fixture in fixtures.items():
        package = fixture.package

        matching_cases = [
            case
            for case in cases
            if case.fixture_id == fixture_id
        ]

        original_hash = package.evidence_package_hash

        if original_hash != package.canonical_hash():
            raise RuntimeError("Evidence hash mismatch before verification")

        started = perf_counter()

        outcomes = verify_claims(
            package,
            [case.claim for case in matching_cases],
        )

        duration_ms = (perf_counter() - started) * 1000

        if len(outcomes) != len(matching_cases):
            raise RuntimeError("Verification result count mismatch")

        if original_hash != package.canonical_hash():
            raise RuntimeError("Evidence changed during verification")

        for case, outcome in zip(matching_cases, outcomes):
            if outcome.claim_id != case.claim["claim_id"]:
                raise RuntimeError("Claim identity mismatch")

            assessment = ClaimAssessment(
                case_id=case.case_id,
                claim_id=case.claim["claim_id"],
                reference_outcome=case.expected_outcome,
                verifier_outcome=outcome.outcome,
            )

            assessments.append(assessment)

            details.append({
                "case_id": case.case_id,
                "fixture_id": fixture_id,
                "modality": package.evidence_modality,
                "category": case.category,
                "expected_outcome": case.expected_outcome,
                "actual_outcome": outcome.outcome,
                "matched": case.expected_outcome == outcome.outcome,
                "reason": outcome.reason,
                "claim": case.claim,
                "evidence_package_hash": original_hash,
                "fixture_verification_ms": round(duration_ms, 6),
            })

    metrics = calculate_metrics(assessments)

    modality_metrics = {}

    for modality in ("authentication", "network"):
        ids = {
            item["case_id"]
            for item in details
            if item["modality"] == modality
        }

        modality_metrics[modality] = calculate_metrics(
            assessment
            for assessment in assessments
            if assessment.case_id in ids
        )

    return {
        "experiment": "D",
        "study_type": "synthetic_offline_development_pilot",
        "created_at": datetime.now(timezone.utc).isoformat(),
        "python_version": platform.python_version(),
        "provider_calls": 0,
        "fixture_count": len(fixtures),
        "case_count": len(cases),
        "metrics": metrics,
        "modality_metrics": modality_metrics,
        "mismatches": [
            item for item in details if not item["matched"]
        ],
        "case_results": details,
        "fixtures": {
            fixture_id: {
                "source_snapshot": fixture.source_snapshot,
                "package": fixture.package.model_dump(),
            }
            for fixture_id, fixture in fixtures.items()
        },
    }


def write_results(result, output_dir):
    output_dir = Path(output_dir)

    # Refuse to overwrite earlier experiment results.
    output_dir.mkdir(parents=True, exist_ok=False)

    with (output_dir / "pilot_results.json").open(
        "w", encoding="utf-8"
    ) as file:
        json.dump(result, file, indent=2, allow_nan=False)

    columns = [
        "case_id",
        "fixture_id",
        "modality",
        "category",
        "expected_outcome",
        "actual_outcome",
        "matched",
        "reason",
        "evidence_package_hash",
        "fixture_verification_ms",
    ]

    with (output_dir / "claim_results.csv").open(
        "w", newline="", encoding="utf-8"
    ) as file:
        writer = csv.DictWriter(
            file,
            fieldnames=columns,
            extrasaction="ignore",
        )

        writer.writeheader()
        writer.writerows(result["case_results"])


def main():
    parser = argparse.ArgumentParser(
        description="Run ThreatCopilot's offline reliability pilot"
    )

    parser.add_argument("--output", required=True)
    args = parser.parse_args()

    result = run_pilot()
    write_results(result, args.output)

    print(json.dumps({
        "fixture_count": result["fixture_count"],
        "case_count": result["case_count"],
        "provider_calls": result["provider_calls"],
        "metrics": result["metrics"],
        "mismatches": result["mismatches"],
        "output_directory": args.output,
    }, indent=2))


if __name__ == "__main__":
    main()