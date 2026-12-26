from __future__ import annotations

import argparse
import hashlib
import json
import os
import time

from datetime import datetime, timezone
from pathlib import Path
from unittest.mock import patch

from app.services import grounded_llm

from evaluation import gemini_evaluation as pilot

from evaluation.deterministic_evaluation import (
    authentication_cases,
)

from evaluation.gemini_preflight import run_preflight

from evaluation.metrics import (
    ClaimAssessment,
    calculate_metrics,
)


MODEL = "gemini-3.5-flash-lite"
MAX_REMAINING_REQUESTS = 3

PREVIOUS_DIR = Path(
    "evaluation/results/gemini_pilot_v1"
)

OUTPUT_DIR = Path(
    "evaluation/results/gemini_pilot_v2"
)


def read_json(path):
    return json.loads(
        Path(path).read_text(encoding="utf-8")
    )


def remaining_case_ids(
    previous_order,
    processed_ids,
    previous_attempts,
):
    if len(previous_order) != 4:
        raise RuntimeError(
            "Unexpected original pilot size"
        )

    if len(set(previous_order)) != 4:
        raise RuntimeError(
            "Duplicate original case identifiers"
        )

    if previous_attempts != 1:
        raise RuntimeError(
            "Original attempted request count differs"
        )

    if len(processed_ids) != 1:
        raise RuntimeError(
            "Unexpected processed case count"
        )

    if not set(processed_ids) <= set(previous_order):
        raise RuntimeError(
            "Unknown previously processed case"
        )

    remaining = [
        case_id
        for case_id in previous_order
        if case_id not in processed_ids
    ]

    if len(remaining) != MAX_REMAINING_REQUESTS:
        raise RuntimeError(
            "Remaining request limit mismatch"
        )

    return remaining


def prepare_continuation():
    previous_summary = read_json(
        PREVIOUS_DIR / "pilot_summary.json"
    )

    previous_manifest = read_json(
        PREVIOUS_DIR / "run_manifest.json"
    )

    processed_ids = []

    for path in PREVIOUS_DIR.glob("*_request.json"):
        request = read_json(path)
        processed_ids.append(request["case_id"])

    remaining = remaining_case_ids(
        previous_manifest["request_order"],
        processed_ids,
        previous_summary["provider_requests_attempted"],
    )

    for case_id in processed_ids:
        previous_result = read_json(
            PREVIOUS_DIR / f"{case_id}_result.json"
        )

        if not previous_result[
            "provider_trace"
        ]["request_attempted"]:
            raise RuntimeError(
                "Previous request accounting mismatch"
            )

    preflight = run_preflight()

    original_payloads = {
        case["case_id"]: case
        for case in previous_manifest["preflight"]["cases"]
    }

    current_payloads = {
        case["case_id"]: case
        for case in preflight["cases"]
    }

    if set(original_payloads) != set(current_payloads):
        raise RuntimeError("Pilot cohort has changed")

    for case_id in original_payloads:
        old = original_payloads[case_id]
        new = current_payloads[case_id]

        if old["evidence_hash"] != new["evidence_hash"]:
            raise RuntimeError("Evidence hash has changed")

        if old["payload"] != new["payload"]:
            raise RuntimeError("Approved payload has changed")

    cases = {
        case["case_id"]: case
        for case in list(authentication_cases())[:4]
    }

    if set(cases) != set(current_payloads):
        raise RuntimeError(
            "Synthetic case cohort mismatch"
        )

    if grounded_llm.PROMPT_VERSION != (
        "grounded-investigation-v3"
    ):
        raise RuntimeError("Unexpected prompt version")

    return {
        "remaining_ids": remaining,
        "cases": cases,
        "approved_payloads": current_payloads,
        "previous_attempts": 1,
        "maximum_additional_requests": 3,
        "model": MODEL,
        "prompt_version": grounded_llm.PROMPT_VERSION,
    }


def model_matches(reported_model):
    # Fail closed if the provider reports a different
    # or missing model version.
    return reported_model == MODEL


def run_live():
    prepared = prepare_continuation()

    # The model override applies only to this Python process.
    # It does not modify the existing .env file.
    with patch.dict(
        os.environ,
        {"GEMINI_INVESTIGATION_MODEL": MODEL},
    ):
        with patch.object(
            pilot,
            "APPROVED_MODEL",
            MODEL,
        ):
            pilot.check_configuration()

            # Refuse to repeat or overwrite this experiment.
            OUTPUT_DIR.mkdir(
                parents=True,
                exist_ok=False,
            )

            pilot.write_json(
                OUTPUT_DIR / "run_manifest.json",
                {
                    "created_at": datetime.now(
                        timezone.utc
                    ).isoformat(),

                    "requested_model": MODEL,

                    "prompt_version": (
                        grounded_llm.PROMPT_VERSION
                    ),

                    "prompt_sha256": hashlib.sha256(
                        grounded_llm.SYSTEM.encode("utf-8")
                    ).hexdigest(),

                    "provider_schema_sha256": (
                        hashlib.sha256(
                            json.dumps(
                                grounded_llm._provider_schema(),
                                sort_keys=True,
                            ).encode("utf-8")
                        ).hexdigest()
                    ),

                    "previous_pilot": str(PREVIOUS_DIR),

                    "previous_requests": 1,

                    "maximum_additional_requests": 3,

                    "request_order": prepared["remaining_ids"],

                    "approval_scope": (
                        "Free-tier synthetic authentication only"
                    ),
                },
            )

            results = []
            eligible_results = []
            stop_reason = None

            for index, case_id in enumerate(
                prepared["remaining_ids"]
            ):
                print(
                    f"Running case {index + 1}/3: {case_id}",
                    flush=True,
                )

                result = pilot.run_case(
                    prepared["cases"][case_id],

                    prepared["approved_payloads"][case_id],

                    OUTPUT_DIR,
                )

                raw_path = (
                    OUTPUT_DIR / f"{case_id}_raw.json"
                )

                reported_model = None

                if raw_path.exists():
                    raw = read_json(raw_path)

                    reported_model = raw.get(
                        "model_version"
                    )

                matched = model_matches(reported_model)

                results.append({
                    "case_id": case_id,
                    "requested_model": MODEL,
                    "reported_model": reported_model,
                    "model_matches": matched,
                    "result": result,
                })

                if result["fallback"]:
                    stop_reason = (
                        result["generation_metadata"]
                        .get("fallback_reason")
                    )
                    break

                if not matched:
                    stop_reason = "provider_model_mismatch"
                    break

                eligible_results.append(result)

                if index < MAX_REMAINING_REQUESTS - 1:
                    time.sleep(
                        pilot.REQUEST_INTERVAL_SECONDS
                    )

            assessments = [
                ClaimAssessment(**assessment)

                for result in eligible_results

                for assessment
                in result["claim_assessments"]
            ]

            attempted = sum(
                item["result"]["provider_trace"][
                    "request_attempted"
                ]
                for item in results
            )

            summary = {
                "study_type": (
                    "gemini_v3_feasibility_pilot"
                ),

                "requested_model": MODEL,

                "prompt_version": (
                    grounded_llm.PROMPT_VERSION
                ),

                "previous_requests_attempted": 1,

                "additional_requests_attempted": attempted,

                "total_requests_across_both_pilots": (
                    1 + attempted
                ),

                "provider_responses": sum(
                    item["result"]["provider_trace"][
                        "provider_responded"
                    ]
                    for item in results
                ),

                "valid_paired_drafts": len(
                    eligible_results
                ),

                "fallbacks": sum(
                    item["result"]["fallback"]
                    for item in results
                ),

                "unprocessed_cases": (
                    MAX_REMAINING_REQUESTS - len(results)
                ),

                "stop_reason": stop_reason,

                "metrics": calculate_metrics(assessments),

                "cases": [
                    {
                        "case_id": item["case_id"],

                        "requested_model": (
                            item["requested_model"]
                        ),

                        "reported_model": (
                            item["reported_model"]
                        ),

                        "model_matches": item["model_matches"],

                        "fallback": item["result"]["fallback"],

                        "generation_ms": (
                            item["result"]["generation_ms"]
                        ),

                        "token_usage": (
                            item["result"]["provider_trace"]
                            ["token_usage"]
                        ),
                    }

                    for item in results
                ],
            }

            if summary[
                "total_requests_across_both_pilots"
            ] > 4:
                raise RuntimeError(
                    "Approved total request limit exceeded"
                )

            pilot.write_json(
                OUTPUT_DIR / "pilot_summary.json",
                summary,
            )

            return summary


def main():
    parser = argparse.ArgumentParser()

    parser.add_argument(
        "--live",
        action="store_true",
    )

    args = parser.parse_args()

    if args.live:
        print(json.dumps(run_live(), indent=2))

    else:
        prepared = prepare_continuation()

        print(json.dumps({
            "mode": "offline_preflight",
            "model": prepared["model"],
            "prompt_version": prepared["prompt_version"],
            "remaining_cases": prepared["remaining_ids"],
            "previous_requests": 1,
            "maximum_additional_requests": 3,
            "actual_provider_calls": 0,
        }, indent=2))


if __name__ == "__main__":
    main()