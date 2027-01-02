from __future__ import annotations

import math
import json
from typing import Iterable

from app.schemas.grounded_investigation import (
    ClaimVerification,
    EvidencePackage,
    StructuredClaim,
)


ALLOWED_OPERATORS = {"eq", "equals", "equal", "=="}
FLOAT_ABSOLUTE_TOLERANCE = 1e-9


ALLOWED_FIELDS = {
    "source_user", "destination_user", "source_computer", "destination_computer",
    "authentication_type", "logon_type", "orientation", "authentication_result",
    "result", "dataset_relative_timestamp",
    "model_name", "model_version", "experimental_risk_score",
    "decision_threshold", "flagged_status",
    "detected_connection_count", "retrieved_network_record_count",
    "source_ip", "destination_ip", "unique_observed_destinations",
    "observed_destination_ports", "connection_status_counts",
    "retrieved_event_identifiers", "excluded_events",
    "retrieval_method", "detection_retrieval_count_discrepancy",
    "user_auth_count_5m", "user_auth_count_1h", "user_failure_count_1h",
      "user_unique_destinations_1h", "source_auth_count_5m", "source_auth_count_1h",
      "source_failure_count_1h", "destination_auth_count_1h",
      "destination_unique_source_users_1h",
}


def valid_json(value):
    if type(value) is float:
        return math.isfinite(value)
    if type(value) is list:
        return all(valid_json(v) for v in value)
    if type(value) is dict:
        return all(type(k) is str and valid_json(v) for k, v in value.items())
    return value is None or type(value) in (int, bool, str)


def equivalent(left, right):
    if type(left) is not type(right):
        return False
    if type(left) is dict:
        return left.keys() == right.keys() and all(
            equivalent(left[k], right[k]) for k in left
        )
    if type(left) is list:
        return len(left) == len(right) and all(
            equivalent(a, b) for a, b in zip(left, right)
        )
    if type(left) is float:
        return math.isclose(left, right, rel_tol=0, abs_tol=FLOAT_ABSOLUTE_TOLERANCE)
    return left == right


def _as_dict(model):
    if hasattr(model, "model_dump"):
        return model.model_dump()
    if isinstance(model, dict):
        return model
    return {}


def _actual_type(value) -> str:
    if value is None:
        return "null"
    if isinstance(value, bool):
        return "boolean"
    if isinstance(value, int):
        return "integer"
    if isinstance(value, float):
        return "number"
    if isinstance(value, str):
        return "string"
    if isinstance(value, list):
        return "array"
    if isinstance(value, dict):
        return "object"
    return "invalid"


def _valid_type_claim(claimed, value_type: str) -> bool:
    actual = _actual_type(claimed)
    if value_type in ("integer", "number"):
        if actual not in ("integer", "number"):
            return False
        if isinstance(claimed, bool):
            return False
        if value_type == "integer" and actual != "integer":
            return False
        return True
    return actual == value_type


def _render(field: str, value) -> str:
    if isinstance(value, bool):
        return f"{field} is {'true' if value else 'false'}"
    if field == "detected_connection_count":
        return f"Stored detection count is {value} socket observations"
    return f"{field} is {json.dumps(value, ensure_ascii=False, sort_keys=True)}"


def _available(status, field):
    if status == "candidate_not_found":
        return False
    if field in {"detected_connection_count", "source_ip", "destination_ip", "retrieval_method"}:
        return True
    if status == "empty_bounded_retrieval":
        return field in {"retrieved_network_record_count", "excluded_events",
                         "detection_retrieval_count_discrepancy"}
    return status == "complete_bounded_retrieval"


def verify_claims(
    evidence_package: EvidencePackage,
    claims: Iterable[StructuredClaim | dict],
) -> list[ClaimVerification]:
    claims = list(claims)
    results: list[ClaimVerification] = []
    seen_claim_ids: set[str] = set()
    facts = {fact.fact_id: fact for fact in evidence_package.evidence_facts}

    for claim in claims:
        data = _as_dict(claim)
        claim_id = data.get("claim_id")
        fact_id = data.get("fact_id")
        field = data.get("field")
        operator = data.get("operator")
        claimed_value = data.get("claimed_value")
        value_type = data.get("value_type")
        references = data.get("evidence_references")
        temporal_scope = data.get("temporal_scope")

        if not isinstance(claim_id, str) or not claim_id:
            results.append(ClaimVerification(
                claim_id=str(claim_id or "invalid_claim"),
                outcome="invalid_claim",
                reason="Malformed claim: claim_id must be a non-empty string.",
            ))
            continue

        if claim_id in seen_claim_ids:
            results.append(ClaimVerification(
                claim_id=claim_id,
                outcome="invalid_claim",
                reason="Duplicate claim_id.",
            ))
            continue
        seen_claim_ids.add(claim_id)

        if not isinstance(fact_id, str) or not isinstance(field, str):
            results.append(ClaimVerification(claim_id=claim_id, outcome="invalid_claim", reason="Malformed claim: fact_id and field must be strings."))
            continue
        if not isinstance(references, list) or not references:
            results.append(ClaimVerification(claim_id=claim_id, outcome="invalid_claim", reason="Malformed claim: evidence_references must be a non-empty list."))
            continue
        if not isinstance(operator, str) or operator not in ALLOWED_OPERATORS:
            results.append(ClaimVerification(claim_id=claim_id, outcome="invalid_claim", reason="Unsupported operator."))
            continue

        fact = facts.get(fact_id)
        if fact is None:
            results.append(ClaimVerification(claim_id=claim_id, outcome="insufficient_evidence", reason=f"No evidence fact exists for fact_id {fact_id!r}."))
            continue

        if fact.field != field:
            results.append(ClaimVerification(claim_id=claim_id, outcome="invalid_claim", reason="Claim field does not match the referenced fact field."))
            continue
        if temporal_scope is not None and temporal_scope != fact.temporal_scope:
            results.append(ClaimVerification(claim_id=claim_id, outcome="invalid_claim", reason="Claim temporal scope does not match the evidence fact scope."))
            continue

        batch_type = {"event_id": "string", "event_timestamp": "integer"}.get(field)
        batch_field = (
            batch_type is not None
            and evidence_package.evidence_modality == "authentication"
            and evidence_package.retrieval_method == "owner_scoped_saved_batch_evidence"
            and fact.data_type == batch_type
        )
        if field not in ALLOWED_FIELDS and not batch_field:
            results.append(ClaimVerification(claim_id=claim_id, outcome="invalid_claim", reason=f"Unsupported evidence field: {field!r}."))
            continue

        if fact.data_type != value_type:
            results.append(ClaimVerification(claim_id=claim_id, outcome="invalid_claim", reason="Claim value type mismatches the evidence fact type."))
            continue

        if not (valid_json(claimed_value) and valid_json(fact.value)
                and _valid_type_claim(claimed_value, value_type)
                and _valid_type_claim(fact.value, value_type)):
            results.append(ClaimVerification(claim_id=claim_id, outcome="invalid_claim", reason=f"Claimed value is not type {value_type}."))
            continue

        valid_reference_ids = {fact_id}
        valid_reference_ids.update(
            ref.reference_id
            for ref in fact.source_event_references
        )
        if not all(isinstance(ref, str) for ref in references):
            results.append(ClaimVerification(claim_id=claim_id, outcome="invalid_claim", reason="Invalid reference type."))
            continue
        if any(ref not in valid_reference_ids for ref in references):
            results.append(ClaimVerification(claim_id=claim_id, outcome="invalid_claim", reason="Evidence reference is invented or unrelated to the fact."))
            continue

        if not _available(evidence_package.retrieval_status, field):
            results.append(ClaimVerification(claim_id=claim_id, outcome="insufficient_evidence", reason="The server-side evidence retrieval is unavailable or incomplete."))
            continue

        actual = fact.value
        if value_type == "number":
            if not isinstance(actual, (int, float)) or isinstance(actual, bool):
                matched = False
            else:
                matched = actual == claimed_value
                if not matched and (type(actual) is float or type(claimed_value) is float):
                    try:
                        matched = abs(actual - claimed_value) <= FLOAT_ABSOLUTE_TOLERANCE
                    except OverflowError:
                        matched = False
        else:
            matched = equivalent(actual, claimed_value)

        if matched:
            results.append(ClaimVerification(
                claim_id=claim_id,
                outcome="supported",
                reason="The claim exactly matches the server-generated authoritative fact and valid evidence reference.",
                rendered_statement=_render(field, actual),
            ))
        else:
            results.append(ClaimVerification(
                claim_id=claim_id,
                outcome="contradicted",
                reason=f"The available fact contradicts the claimed value for {field}.",
                rendered_statement=None,
            ))

    return results
