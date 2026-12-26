import hashlib

from app.services.authentication_replay import replay_authentication
from app.services.ml_inference import (
    DECISION_THRESHOLD,
    FEATURE_COLUMNS,
    MODEL_NAMES,
)
from app.schemas.grounded_investigation import (
    EvidenceFact,
    EvidencePackage,
    EvidenceReference,
)


FORBIDDEN_LABEL_FIELDS = {
    "ground_truth_label",
    "label_confidence",
    "target",
    "redteam_exact",
    "redteam_reference_key",
    "matching_method",
    "matching_tier",
}


def _find_candidate(candidate_id: str) -> dict | None:
    if ":" not in candidate_id:
        return None

    model_name = candidate_id.split(":", 1)[0]
    if model_name not in MODEL_NAMES:
        return None

    replay = replay_authentication(model_name, limit=434, flagged_only=False)
    for candidate in replay.get("candidates", []):
        if candidate["candidate_id"] == candidate_id:
            return candidate
    return None


def build_authentication_evidence(candidate_id: str) -> EvidencePackage:
    candidate = _find_candidate(candidate_id)
    investigation_id = hashlib.sha256(
        f"authentication:{candidate_id}".encode("utf-8")
    ).hexdigest()[:24]

    if candidate is None:
        package = EvidencePackage(
            investigation_id=investigation_id,
            candidate_id=candidate_id,
            evidence_modality="authentication",
            alert_type="Authentication ML Candidate",
            evidence_facts=[],
            retrieval_status="candidate_not_found",
            retrieval_method="server_side_lanl_replay_lookup",
            time_basis="lanl_relative_seconds",
            relevant_time_window={"dataset_relative_start": None, "dataset_relative_end": None},
            limitations=[
                "The requested candidate could not be retrieved from the server-side replay.",
                "Absence of a candidate does not establish absence of authentication activity.",
            ],
            provenance={
                "dataset": "LANL-2015",
                "source": "precomputed LANL replay",
                "label_data_transmitted": False,
            },
        )
        return package.seal()

    event = candidate["event"]
    assessment = candidate["assessment"]
    event_ref = EvidenceReference(
        reference_type="dataset_event",
        reference_id=event["event_id"],
        scope="dataset_relative",
        source="LANL-2015 precomputed replay",
    )

    allowed_strings = (
        ("source_user", "Source user"),
        ("destination_user", "Destination user"),
        ("source_computer", "Source computer"),
        ("destination_computer", "Destination computer"),
        ("authentication_type", "Authentication type"),
        ("logon_type", "Logon type"),
        ("orientation", "Orientation"),
        ("result", "Authentication result"),
    )
    facts: list[EvidenceFact] = []

    for field, label in allowed_strings:
        facts.append(EvidenceFact(
            fact_id=f"auth:{field}",
            field=field,
            value=event[field],
            data_type="string",
            evidence_source="LANL-2015 replay event fields",
            source_event_references=[event_ref],
            derivation_method="direct_allowlisted_field",
            temporal_scope=f"dataset-relative event at {event['dataset_timestamp']} seconds",
        ))

    facts.append(EvidenceFact(
        fact_id="auth:dataset_timestamp",
        field="dataset_relative_timestamp",
        value=event["dataset_timestamp"],
        data_type="integer",
        unit="LANL relative seconds",
        evidence_source="LANL-2015 replay event",
        source_event_references=[event_ref],
        derivation_method="direct_allowlisted_field",
        temporal_scope="LANL dataset-relative seconds; not Unix time",
    ))

    for feature in FEATURE_COLUMNS:
        facts.append(EvidenceFact(
            fact_id=f"auth:{feature}",
            field=feature,
            value=event["features"][feature],
            data_type="integer",
            evidence_source="Precomputed LANL historical feature",
            source_event_references=[event_ref],
            derivation_method="precomputed_historical_aggregation",
            temporal_scope=f"historical observation used for dataset-relative event {event['dataset_timestamp']}",
        ))

    model_facts = (
        ("model_name", assessment["model"], "string", None),
        ("model_version", assessment["model_version"], "string", None),
        ("experimental_risk_score", assessment["risk_score"], "number", "experimental uncalibrated risk score"),
        ("decision_threshold", assessment["decision_threshold"], "number", None),
        ("flagged_status", assessment["flagged"], "boolean", None),
    )
    for field, value, data_type, unit in model_facts:
        facts.append(EvidenceFact(
            fact_id=f"auth:{field}",
            field=field,
            value=value,
            data_type=data_type,
            unit=unit,
            evidence_source="Local ML inference assessment",
            source_event_references=[event_ref],
            derivation_method="precomputed_model_assessment",
            temporal_scope="model assessment for replay candidate",
        ))

    package = EvidencePackage(
        investigation_id=investigation_id,
        candidate_id=candidate_id,
        evidence_modality="authentication",
        alert_type=candidate["alert_type"],
        evidence_facts=facts,
        retrieval_status="complete_bounded_retrieval",
        retrieval_method="server_side_lanl_replay_lookup",
        time_basis="lanl_relative_seconds",
        relevant_time_window={
            "dataset_relative_start": event["dataset_timestamp"],
            "dataset_relative_end": event["dataset_timestamp"],
        },
        limitations=[
            "LANL timestamps are dataset-relative seconds and are not Unix timestamps.",
            "Historical features are precomputed aggregated observations, not retrieved raw historical log records.",
            "The model score is experimental and uncalibrated; it is not a probability of maliciousness.",
            "A successful NTLM authentication does not establish credential theft, lateral movement or malicious intent.",
            "This package establishes evidence consistency only, not absolute incident truth.",
        ],
        provenance={
            "dataset": "LANL-2015",
            "source": "precomputed LANL replay",
            "model": assessment["model"],
            "model_version": assessment["model_version"],
            "decision_threshold": DECISION_THRESHOLD,
            "historical_features": "precomputed LANL features",
            "ground_truth_excluded": True,
        },
    )
    return package.seal()
