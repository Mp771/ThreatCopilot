from __future__ import annotations

import argparse
import json
import math
import os
import random
import time

from datetime import datetime, timezone
from pathlib import Path
from unittest.mock import patch

from dotenv import load_dotenv

from app.services import grounded_llm
from app.services.claim_verifier import verify_claims

from evaluation.deterministic_evaluation import (
    authentication_cases,
)

from evaluation.gemini_preflight import run_preflight

from evaluation.metrics import (
    ClaimAssessment,
    calculate_metrics,
)


APPROVED_MODEL = "gemini-2.5-flash"
MAX_REQUESTS = 4
TIMEOUT_SECONDS = 30
REQUEST_INTERVAL_SECONDS = 15

OUTPUT_DIRECTORY = Path(
    "evaluation/results/gemini_pilot_v1"
)


def write_json(path, data):
    # Never silently overwrite experimental records.
    with Path(path).open("x", encoding="utf-8") as file:
        json.dump(
            data,
            file,
            indent=2,
            ensure_ascii=False,
            allow_nan=False,
        )


def check_configuration():
    load_dotenv(
        dotenv_path=Path.cwd() / ".env",
        override=False,
    )

    if not os.getenv("GEMINI_API_KEY"):
        raise RuntimeError("Gemini API key is missing")

    if os.getenv("USE_GEMINI", "false").lower() != "true":
        raise RuntimeError("Gemini is disabled")

    if os.getenv(
        "GEMINI_ALLOW_LIVE_NETWORK_TELEMETRY",
        "false",
    ).lower() == "true":
        raise RuntimeError(
            "Live network telemetry must remain disabled"
        )

    configured_model = os.getenv(
        "GEMINI_INVESTIGATION_MODEL",
        APPROVED_MODEL,
    )

    if configured_model != APPROVED_MODEL:
        raise RuntimeError(
            "Configured model does not match approved model"
        )


class CapturingClient:
    """
    Evaluation-only wrapper around the actual Gemini SDK client.

    No production source changes are required.
    """

    def __init__(
        self,
        real_client,
        approved_payload,
        trace,
        raw_output_path,
    ):
        self.real_client = real_client
        self.approved_payload = approved_payload
        self.trace = trace
        self.raw_output_path = raw_output_path
        self.active_client = None

    def __enter__(self):
        self.active_client = self.real_client.__enter__()
        return self

    def __exit__(self, *args):
        return self.real_client.__exit__(*args)

    @property
    def models(self):
        return self

    def generate_content(self, **kwargs):
        if self.trace["request_attempted"]:
            raise RuntimeError(
                "A second request for this case is prohibited"
            )

        if kwargs.get("model") != APPROVED_MODEL:
            raise RuntimeError("Unexpected provider model")

        contents = kwargs.get("contents")

        if not isinstance(contents, str):
            raise RuntimeError("Unexpected request format")

        actual_payload = json.loads(contents)

        if actual_payload != self.approved_payload:
            raise RuntimeError(
                "Outbound payload differs from approved payload"
            )

        if actual_payload.get("modality") != "authentication":
            raise RuntimeError("Only authentication is approved")

        self.trace["request_attempted"] = True

        started = time.perf_counter()

        try:
            response = self.active_client.models.generate_content(
                **kwargs
            )

        except Exception as exc:
            self.trace["provider_error"] = type(exc).__name__

            code = getattr(exc, "code", None)

            if isinstance(code, (str, int)):
                self.trace["provider_error_code"] = code

            raise

        finally:
            self.trace["transport_elapsed_ms"] = round(
                (time.perf_counter() - started) * 1000,
                3,
            )

        self.trace["provider_responded"] = True

        raw_text = response.text

        usage = getattr(response, "usage_metadata", None)

        token_usage = None

        if usage is not None:
            token_usage = {
                key: getattr(usage, key, None)
                for key in (
                    "prompt_token_count",
                    "candidates_token_count",
                    "thoughts_token_count",
                    "total_token_count",
                    "cached_content_token_count",
                )
            }

        raw_record = {
            "raw_response": raw_text,
            "token_usage": token_usage,
            "model_version": getattr(
                response,
                "model_version",
                None,
            ),
        }

        # Preserve the provider response before production parsing.
        write_json(self.raw_output_path, raw_record)

        self.trace["raw_response_saved"] = True
        self.trace["token_usage"] = token_usage

        return response


def reference_outcome(
    claim,
    expected_values,
    approved_facts,
    fact_scopes,
    seen_claim_ids,
):
    """
    Preliminary independent scoring rubric for scalar claims.

    Uses the synthetic reference worksheet, not verifier outcomes.
    """

    if claim.claim_id in seen_claim_ids:
        return "invalid_claim"

    seen_claim_ids.add(claim.claim_id)

    if claim.operator not in {"eq", "equals", "equal", "=="}:
        return "invalid_claim"

    fact = approved_facts.get(claim.fact_id)

    if fact is None:
        return "insufficient_evidence"

    if claim.field != fact["field"]:
        return "invalid_claim"

    if claim.field not in expected_values:
        return "insufficient_evidence"

    if claim.value_type != fact["value_type"]:
        return "invalid_claim"

    if not claim.evidence_references:
        return "invalid_claim"

    if any(
        reference != claim.fact_id
        for reference in claim.evidence_references
    ):
        return "invalid_claim"

    if (
        claim.temporal_scope is not None
        and claim.temporal_scope != fact_scopes[claim.fact_id]
    ):
        return "invalid_claim"

    expected = expected_values[claim.field]
    actual = claim.claimed_value

    if claim.value_type == "number":
        if type(actual) not in (int, float):
            return "invalid_claim"

        if not math.isfinite(actual):
            return "invalid_claim"

        return (
            "supported"
            if math.isclose(
                expected,
                actual,
                rel_tol=0,
                abs_tol=1e-9,
            )
            else "contradicted"
        )

    if type(actual) is not type(expected):
        return "invalid_claim"

    return (
        "supported"
        if actual == expected
        else "contradicted"
    )


def run_case(case, approved, output_dir):
    package = case["package"]
    case_id = case["case_id"]

    expected_values = case["expected"]

    original_hash = package.canonical_hash()

    if original_hash != approved["evidence_hash"]:
        raise RuntimeError("Evidence differs from preflight")

    if original_hash != package.evidence_package_hash:
        raise RuntimeError("Invalid package hash")

    approved_payload = approved["payload"]

    if (
        grounded_llm._safe_evidence_payload(package)
        != approved_payload
    ):
        raise RuntimeError("Payload changed after preflight")

    trace = {
        "request_attempted": False,
        "provider_responded": False,
        "raw_response_saved": False,
        "provider_error": None,
        "provider_error_code": None,
        "transport_elapsed_ms": None,
        "token_usage": None,
    }

    write_json(
        output_dir / f"{case_id}_request.json",
        {
            "case_id": case_id,
            "model": APPROVED_MODEL,
            "evidence_hash": original_hash,
            "prompt_version": grounded_llm.PROMPT_VERSION,
            "payload": approved_payload,
            "state": "reserved",
        },
    )

    real_client_class = grounded_llm.genai.Client

    def capture_factory(*args, **kwargs):
        options = kwargs.get("http_options")

        retry_options = getattr(
            options,
            "retry_options",
            None,
        )

        if getattr(retry_options, "attempts", None) != 1:
            raise RuntimeError(
                "Provider retry configuration is not approved"
            )

        return CapturingClient(
            real_client_class(*args, **kwargs),
            approved_payload,
            trace,
            output_dir / f"{case_id}_raw.json",
        )

    started = time.perf_counter()

    with patch(
        "app.services.grounded_llm.genai.Client",
        side_effect=capture_factory,
    ):
        draft, metadata = grounded_llm.generate_gemini_draft(
            package,
            timeout_seconds=TIMEOUT_SECONDS,
        )

    generation_ms = round(
        (time.perf_counter() - started) * 1000,
        3,
    )

    if package.canonical_hash() != original_hash:
        raise RuntimeError("Evidence changed during generation")

    result = {
        "case_id": case_id,
        "evidence_hash": original_hash,
        "generation_metadata": metadata,
        "generation_ms": generation_ms,
        "provider_trace": trace,
        "fallback": metadata.get("fallback", False),
        "experiment_b": None,
        "experiment_c": None,
        "claim_assessments": [],
    }

    # A deterministic fallback is not a Gemini experiment.
    if result["fallback"]:
        result["paired_evaluation_available"] = False

        result["fallback_draft"] = draft.model_dump()

        write_json(
            output_dir / f"{case_id}_result.json",
            result,
        )

        return result

    if (
        not trace["provider_responded"]
        or not trace["raw_response_saved"]
    ):
        raise RuntimeError("Uncaptured provider generation")

    # Experiment B: preserve the draft before claim verification.
    result["experiment_b"] = draft.model_dump()

    approved_facts = {
        fact["fact_id"]: fact
        for fact in approved_payload["facts"]
    }

    fact_scopes = {
        fact.fact_id: fact.temporal_scope
        for fact in package.evidence_facts
    }

    # Score reference outcomes before obtaining verifier results.
    seen_claim_ids = set()

    reference_labels = [
        reference_outcome(
            claim,
            expected_values,
            approved_facts,
            fact_scopes,
            seen_claim_ids,
        )
        for claim in draft.claims
    ]

    started = time.perf_counter()

    checks = verify_claims(
        package,
        draft.claims,
    )

    verification_ms = round(
        (time.perf_counter() - started) * 1000,
        3,
    )

    if len(checks) != len(draft.claims):
        raise RuntimeError("Verification result count mismatch")

    if package.canonical_hash() != original_hash:
        raise RuntimeError("Evidence changed during verification")

    assessments = []

    for index, (claim, expected, check) in enumerate(
        zip(draft.claims, reference_labels, checks)
    ):
        if claim.claim_id != check.claim_id:
            raise RuntimeError("Claim identifier mismatch")

        assessments.append(
            ClaimAssessment(
                case_id=f"{case_id}:{index}",
                claim_id=claim.claim_id,
                reference_outcome=expected,
                verifier_outcome=check.outcome,
            )
        )

    # Experiment C: same draft, no additional model request.
    result["experiment_c"] = {
        "verification_ms": verification_ms,

        "verification_results": [
            check.model_dump()
            for check in checks
        ],

        "retained_claims": [
            claim.model_dump()
            for claim, check in zip(draft.claims, checks)
            if check.outcome == "supported"
        ],

        "verified_observations": [
            check.rendered_statement
            for check in checks
            if check.outcome == "supported"
        ],
    }

    result["paired_evaluation_available"] = True

    result["claim_assessments"] = [
        {
            "case_id": item.case_id,
            "claim_id": item.claim_id,
            "reference_outcome": item.reference_outcome,
            "verifier_outcome": item.verifier_outcome,
        }
        for item in assessments
    ]

    result["metrics"] = calculate_metrics(assessments)

    write_json(
        output_dir / f"{case_id}_result.json",
        result,
    )

    return result


def run_live():
    check_configuration()

    preflight = run_preflight()

    cases = list(authentication_cases())[:MAX_REQUESTS]

    approved = {
        item["case_id"]: item
        for item in preflight["cases"]
    }

    if len(cases) != MAX_REQUESTS:
        raise RuntimeError("Unexpected pilot case count")

    # Fixed seed for reproducible request ordering.
    random.Random(42).shuffle(cases)

    # Fixed directory prevents accidental repeat execution.
    OUTPUT_DIRECTORY.mkdir(
        parents=True,
        exist_ok=False,
    )

    write_json(
        OUTPUT_DIRECTORY / "run_manifest.json",
        {
            "approved_model": APPROVED_MODEL,
            "maximum_requests": MAX_REQUESTS,
            "approval_scope": (
                "Free-tier synthetic authentication only"
            ),
            "seed": 42,
            "request_order": [
                case["case_id"] for case in cases
            ],
            "started_at": datetime.now(
                timezone.utc
            ).isoformat(),
            "preflight": preflight,
        },
    )

    results = []
    stop_reason = None

    for index, case in enumerate(cases):
        print(
            f"Running approved case {index + 1}/{MAX_REQUESTS}",
            flush=True,
        )

        result = run_case(
            case,
            approved[case["case_id"]],
            OUTPUT_DIRECTORY,
        )

        results.append(result)

        if result["fallback"]:
            stop_reason = (
                result["generation_metadata"]
                .get("fallback_reason")
            )

            print(
                "Stopping pilot after unsuccessful generation:",
                stop_reason,
                flush=True,
            )

            # Do not spend additional quota after a provider failure.
            break

        if index < len(cases) - 1:
            time.sleep(REQUEST_INTERVAL_SECONDS)

    assessments = [
        ClaimAssessment(**item)
        for result in results
        for item in result["claim_assessments"]
    ]

    summary = {
        "study_type": "gemini_feasibility_pilot",
        "planned_requests": MAX_REQUESTS,

        "provider_requests_attempted": sum(
            result["provider_trace"]["request_attempted"]
            for result in results
        ),

        "provider_responses": sum(
            result["provider_trace"]["provider_responded"]
            for result in results
        ),

        "valid_paired_drafts": sum(
            result["paired_evaluation_available"]
            for result in results
        ),

        "fallbacks": sum(
            result["fallback"]
            for result in results
        ),

        "unprocessed_cases": MAX_REQUESTS - len(results),

        "stop_reason": stop_reason,

        "metrics": calculate_metrics(assessments),

        "reference_scope": (
            "Preliminary automated scalar claim reference rubric"
        ),
    }

    write_json(
        OUTPUT_DIRECTORY / "pilot_summary.json",
        summary,
    )

    return summary


def main():
    parser = argparse.ArgumentParser()

    parser.add_argument(
        "--live",
        action="store_true",
        help="Execute the explicitly approved free-tier pilot",
    )

    args = parser.parse_args()

    if not args.live:
        print(json.dumps(run_preflight(), indent=2))
        return

    print(json.dumps(run_live(), indent=2))


if __name__ == "__main__":
    main()