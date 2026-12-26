import json

from app.services.grounded_llm import (
    _safe_evidence_payload,
    PROMPT_VERSION,
)

from evaluation.deterministic_evaluation import (
    authentication_cases,
    FEATURE_NAMES,
)


APPROVED_FIELDS = {
    "source_user",
    "destination_user",
    "source_computer",
    "destination_computer",
    "authentication_type",
    "logon_type",
    "orientation",
    "result",
    "dataset_relative_timestamp",
    "model_name",
    "experimental_risk_score",
    "decision_threshold",
    "flagged_status",
    *FEATURE_NAMES,
}


def run_preflight():
    cases = list(authentication_cases())[:4]

    results = []

    for case in cases:
        package = case["package"]

        if package.evidence_modality != "authentication":
            raise RuntimeError("Unexpected evidence modality")

        original_hash = package.canonical_hash()

        if package.evidence_package_hash != original_hash:
            raise RuntimeError("Evidence hash mismatch")

        payload = _safe_evidence_payload(package)

        if set(payload) != {
            "modality",
            "retrieval_status",
            "facts",
        }:
            raise RuntimeError("Unexpected payload fields")

        if payload["modality"] != "authentication":
            raise RuntimeError("Unexpected payload modality")

        sent_fields = [
            fact["field"] for fact in payload["facts"]
        ]

        if len(sent_fields) != len(set(sent_fields)):
            raise RuntimeError("Duplicate outbound fact fields")

        if set(sent_fields) != APPROVED_FIELDS:
            raise RuntimeError(
                "Outbound field allowlist mismatch"
            )

        for fact in payload["facts"]:
            if set(fact) != {
                "fact_id",
                "field",
                "value",
                "value_type",
            }:
                raise RuntimeError("Unexpected nested fields")

            field = fact["field"]
            value = fact["value"]

            if type(value) not in (str, int, float, bool):
                raise RuntimeError("Unexpected nested value")

            expected = case["expected"][field]

            if type(value) is not type(expected) or value != expected:
                raise RuntimeError("Outbound value mismatch")

            if field in {
                "source_user",
                "destination_user",
                "source_computer",
                "destination_computer",
            }:
                if not value.startswith("synthetic-"):
                    raise RuntimeError(
                        "Non-synthetic identifier detected"
                    )

        if original_hash != package.canonical_hash():
            raise RuntimeError("Evidence changed during preflight")

        serialized = json.dumps(
            payload,
            sort_keys=True,
            allow_nan=False,
        )

        results.append({
            "case_id": case["case_id"],
            "evidence_hash": original_hash,
            "fact_count": len(payload["facts"]),
            "payload_bytes": len(serialized.encode("utf-8")),
            "synthetic_only": True,
            "payload": payload,
        })

    return {
        "prompt_version": PROMPT_VERSION,
        "preflight_status": "passed",
        "planned_requests": len(results),
        "actual_provider_calls": 0,
        "network_packages": 0,
        "cases": results,
    }


if __name__ == "__main__":
    print(json.dumps(
        run_preflight(),
        indent=2,
        allow_nan=False,
    ))