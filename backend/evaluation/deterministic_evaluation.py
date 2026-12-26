from __future__ import annotations

import argparse
import json

from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from time import perf_counter
from unittest.mock import patch

from app.services.authentication_evidence import (
    build_authentication_evidence,
)

from app.services.network_evidence import (
    build_network_evidence,
)

from app.services.grounded_llm import (
    generate_deterministic_draft,
)

from app.services.claim_verifier import verify_claims


NETWORK_CONDITIONS = (
    "bounded",
    "empty",
    "failed",
    "missing_window",
    "repeated_observations",
    "count_disagreement",
    "simulated_detection_cap",
)

FEATURE_NAMES = (
    "user_auth_count_5m",
    "user_auth_count_1h",
    "user_failure_count_1h",
    "user_unique_destinations_1h",
    "source_auth_count_5m",
    "source_auth_count_1h",
    "source_failure_count_1h",
    "destination_auth_count_1h",
    "destination_unique_source_users_1h",
)


def authentication_cases():
    for index in range(12):
        score = (0.1, 0.3, 0.7, 0.9)[index % 4]

        features = {
            name: index * (position + 1)
            for position, name in enumerate(FEATURE_NAMES)
        }

        event = {
            "event_id": f"synthetic-auth-event-{index}",
            "source_user": f"synthetic-user-{index}",
            "destination_user": f"synthetic-user-{index}",
            "source_computer": f"synthetic-host-{index % 3}",
            "destination_computer": "synthetic-destination",
            "authentication_type": "NTLM",
            "logon_type": "Network",
            "orientation": "LogOn",
            "result": "Success",
            "dataset_timestamp": 1000 + index * 60,
            "features": features,
        }

        assessment = {
            "model": "logistic_regression",
            "model_version": "synthetic-assessment-v1",
            "risk_score": score,
            "decision_threshold": 0.5,
            "flagged": score >= 0.5,
        }

        candidate = {
            "event": event,
            "assessment": assessment,
            "alert_type": "Authentication ML Candidate",
        }

        candidate_id = f"logistic_regression:synthetic-{index}"

        # Reference worksheet derived directly from the synthetic source.
        expected = {
            field: event[field]
            for field in (
                "source_user",
                "destination_user",
                "source_computer",
                "destination_computer",
                "authentication_type",
                "logon_type",
                "orientation",
                "result",
            )
        }

        expected.update(features)

        expected.update({
            "dataset_relative_timestamp": 1000 + index * 60,
            "model_name": "logistic_regression",
            "model_version": "synthetic-assessment-v1",
            "experimental_risk_score": score,
            "decision_threshold": 0.5,
            "flagged_status": score >= 0.5,
        })

        with patch(
            "app.services.authentication_evidence._find_candidate",
            return_value=candidate,
        ):
            package = build_authentication_evidence(candidate_id)

        yield {
            "case_id": f"authentication-{index:02d}",
            "condition": "synthetic_authentication",
            "package": package,
            "expected": expected,
            "source_snapshot": candidate,
        }


def network_cases():
    for condition_index, condition in enumerate(NETWORK_CONDITIONS):
        for example in range(5):
            alert_id = 10000 + condition_index * 100 + example

            detected = 12 + example
            retrieved = detected

            if condition == "empty":
                retrieved = 0

            elif condition == "count_disagreement":
                retrieved = detected - 3

            elif condition == "simulated_detection_cap":
                detected = 500
                retrieved = 501 + example

            elif condition in ("failed", "missing_window"):
                retrieved = 0

            alert = {
                "id": alert_id,
                "alert_type": "High Connection Volume",
                "source_ip": "192.0.2.10",
                "destination_ip": "198.51.100.20",
                "connection_count": detected,
                "window_start": "2026-01-01T00:00:00Z",
                "window_end": "2026-01-01T00:05:00Z",
            }

            if condition == "missing_window":
                alert["window_start"] = None
                alert["window_end"] = None

            records = []

            for index in range(retrieved):
                port = (
                    53
                    if condition == "repeated_observations"
                    else (53, 443)[index % 2]
                )

                status = (
                    "TIME_WAIT"
                    if index % 2 == 0
                    else "ESTABLISHED"
                )

                records.append({
                    "event_id": f"synthetic-{alert_id}-{index:04d}",
                    "timestamp": "2026-01-01T00:01:00Z",
                    "index": "synthetic-network",
                    "source_ip": alert["source_ip"],
                    "destination_ip": alert["destination_ip"],
                    "destination_port": port,
                    "status": status,
                })

            evidence = {
                "retrieval_method": "elasticsearch_scan_time_bounded",
                "connection_count": retrieved,
                "excluded_events": 0,
                "events": records,
                "status_counts": dict(
                    Counter(record["status"] for record in records)
                ),
            }

            expected = {
                "detected_connection_count": detected,
                "source_ip": "192.0.2.10",
                "destination_ip": "198.51.100.20",
            }

            if condition == "failed":
                expected["retrieval_method"] = "retrieval_failed"

            elif condition == "missing_window":
                expected["retrieval_method"] = "missing_detection_window"

            else:
                expected.update({
                    "retrieval_method": "elasticsearch_scan_time_bounded",
                    "retrieved_network_record_count": len(records),
                    "excluded_events": 0,
                })

                if detected != len(records):
                    expected[
                        "detection_retrieval_count_discrepancy"
                    ] = detected - len(records)

                if records:
                    expected.update({
                        "unique_observed_destinations": 1,
                        "observed_destination_ports": (
                            [53]
                            if condition == "repeated_observations"
                            else [53, 443]
                        ),
                        "connection_status_counts": {
                            "TIME_WAIT": (retrieved + 1) // 2,
                            "ESTABLISHED": retrieved // 2,
                        },
                        "retrieved_event_identifiers": [
                            record["event_id"] for record in records
                        ],
                    })

            with patch(
                "app.services.network_evidence.get_alert_by_id",
                return_value=alert,
            ):
                with patch(
                    "app.services.network_evidence.collect_evidence",
                    return_value=evidence,
                ) as collector:

                    if condition == "failed":
                        collector.side_effect = RuntimeError(
                            "Synthetic retrieval failure"
                        )

                    package = build_network_evidence(alert_id)

                    if condition == "missing_window":
                        collector.assert_not_called()
                    else:
                        collector.assert_called_once()

            yield {
                "case_id": f"network-{alert_id}",
                "condition": condition,
                "package": package,
                "expected": expected,
                "source_snapshot": {
                    "alert": alert,
                    "records": records,
                    "condition": condition,
                },
            }


def equal_value(left, right):
    # Type-aware JSON comparison, independent of the verifier.
    return json.dumps(
        left,
        sort_keys=True,
        allow_nan=False,
    ) == json.dumps(
        right,
        sort_keys=True,
        allow_nan=False,
    )


def evaluate_case(case):
    package = case["package"]
    expected = case["expected"]

    original_hash = package.canonical_hash()

    if package.evidence_package_hash != original_hash:
        raise RuntimeError("Evidence package was not correctly sealed")

    started = perf_counter()

    draft = generate_deterministic_draft(package)

    generation_ms = (perf_counter() - started) * 1000

    started = perf_counter()

    checks = verify_claims(package, draft.claims)

    verification_ms = (perf_counter() - started) * 1000

    if len(checks) != len(draft.claims):
        raise RuntimeError("Claim/result count mismatch")

    if original_hash != package.canonical_hash():
        raise RuntimeError("Evidence changed during evaluation")

    facts = {
        fact.field: fact.value
        for fact in package.evidence_facts
    }

    observed_fields = [
        claim.field for claim in draft.claims
    ]

    missing_fields = sorted(
        set(expected) - set(observed_fields)
    )

    unexpected_fields = sorted(
        set(observed_fields) - set(expected)
    )

    adapter_mismatches = []

    for field, expected_value in expected.items():
        if field not in facts or not equal_value(
            facts[field], expected_value
        ):
            adapter_mismatches.append(field)

    claim_results = []

    for claim, check in zip(draft.claims, checks):
        if claim.claim_id != check.claim_id:
            raise RuntimeError("Claim identity mismatch")

        reference_supported = (
            claim.field in expected
            and equal_value(
                claim.claimed_value,
                expected[claim.field],
            )
        )

        claim_results.append({
            "claim_id": claim.claim_id,
            "field": claim.field,
            "reference_value_matches": reference_supported,
            "verifier_outcome": check.outcome,
            "retained": check.outcome == "supported",
        })

    return {
        "case_id": case["case_id"],
        "modality": package.evidence_modality,
        "condition": case["condition"],
        "retrieval_status": package.retrieval_status,
        "evidence_hash": original_hash,
        "expected_fact_count": len(expected),
        "generated_claim_count": len(draft.claims),
        "reference_value_matches": sum(
            row["reference_value_matches"]
            for row in claim_results
        ),
        "retained_claims": sum(
            row["retained"]
            for row in claim_results
        ),
        "missing_fields": missing_fields,
        "unexpected_fields": unexpected_fields,
        "adapter_mismatches": adapter_mismatches,
        "generation_ms": generation_ms,
        "verification_ms": verification_ms,
        "claim_results": claim_results,
        "expected": expected,
        "source_snapshot": case["source_snapshot"],
    }


def run_evaluation():
    cases = [
        *authentication_cases(),
        *network_cases(),
    ]

    results = [
        evaluate_case(case)
        for case in cases
    ]

    total_claims = sum(
        row["generated_claim_count"]
        for row in results
    )

    matched_claims = sum(
        row["reference_value_matches"]
        for row in results
    )

    return {
        "experiment": "A",
        "study_type": "synthetic_deterministic_consistency",
        "created_at": datetime.now(timezone.utc).isoformat(),
        "provider_calls": 0,
        "case_count": len(results),
        "authentication_cases": sum(
            row["modality"] == "authentication"
            for row in results
        ),
        "network_cases": sum(
            row["modality"] == "network"
            for row in results
        ),
        "total_claims": total_claims,
        "reference_value_matches": matched_claims,
        "reference_value_consistency": (
            matched_claims / total_claims
            if total_claims
            else None
        ),
        "retained_claims": sum(
            row["retained_claims"]
            for row in results
        ),
        "missing_fields": sum(
            len(row["missing_fields"])
            for row in results
        ),
        "unexpected_fields": sum(
            len(row["unexpected_fields"])
            for row in results
        ),
        "adapter_mismatches": sum(
            len(row["adapter_mismatches"])
            for row in results
        ),
        "results": results,
    }


def main():
    parser = argparse.ArgumentParser()

    parser.add_argument("--output", required=True)
    args = parser.parse_args()

    output = Path(args.output)

    # Never overwrite a previous evaluation.
    output.mkdir(parents=True, exist_ok=False)

    result = run_evaluation()

    with (output / "deterministic_results.json").open(
        "w", encoding="utf-8"
    ) as file:
        json.dump(result, file, indent=2, allow_nan=False)

    print(json.dumps({
        key: value
        for key, value in result.items()
        if key != "results"
    }, indent=2))


if __name__ == "__main__":
    main()