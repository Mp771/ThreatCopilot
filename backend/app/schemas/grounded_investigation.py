from __future__ import annotations

import hashlib
import json
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, model_validator


class EvidenceReference(BaseModel):
    model_config = ConfigDict(extra="forbid")

    reference_type: str
    reference_id: str
    scope: str
    source: str | None = None
    timestamp: str | None = None
    index: str | None = None


class EvidenceFact(BaseModel):
    model_config = ConfigDict(extra="forbid")

    fact_id: str
    field: str
    value: Any
    data_type: Literal["string", "integer", "number", "boolean", "array", "object", "null"]
    unit: str | None = None
    evidence_source: str
    source_event_references: list[EvidenceReference] = Field(default_factory=list)
    derivation_method: str
    temporal_scope: str


class EvidencePackage(BaseModel):
    model_config = ConfigDict(extra="forbid")

    investigation_id: str
    alert_id: int | None = None
    candidate_id: str | None = None
    evidence_modality: Literal["authentication", "network"]
    alert_type: str
    evidence_facts: list[EvidenceFact]
    retrieval_status: Literal[
        "complete_bounded_retrieval",
        "empty_bounded_retrieval",
        "missing_detection_window",
        "retrieval_failed",
        "candidate_not_found",
    ]
    retrieval_method: str
    time_basis: str
    relevant_time_window: dict[str, Any]
    limitations: list[str] = Field(default_factory=list)
    provenance: dict[str, Any]
    schema_version: str = "2.0"
    evidence_package_hash: str = ""

    def seal(self):
        # Scope otherwise reusable fact IDs to the server-selected investigation.
        for fact in self.evidence_facts:
            fact.fact_id = f"{self.investigation_id}:{fact.fact_id}"
        self.evidence_package_hash = self.canonical_hash()
        return self

    def canonical_hash(self) -> str:
        payload = self.model_dump(
            exclude={"evidence_package_hash"},
            exclude_none=False,
        )
        canonical = json.dumps(
            payload,
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=False,
        )
        return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


class StructuredClaim(BaseModel):
    model_config = ConfigDict(extra="forbid")

    claim_id: str
    fact_id: str
    field: str
    operator: str
    claimed_value: Any
    value_type: Literal["string", "integer", "number", "boolean", "array", "object", "null"]
    evidence_references: list[str]
    temporal_scope: str | None = None


class ClaimVerification(BaseModel):
    model_config = ConfigDict(extra="forbid")

    claim_id: str
    outcome: Literal[
        "supported",
        "contradicted",
        "insufficient_evidence",
        "invalid_claim",
    ]
    reason: str
    rendered_statement: str | None = None


Action = Literal["review", "correlate", "check_window", "review_score"]
ACTION_TEXT = {
    "review": "Review the evidence and retrieval limitations before taking action.",
    "correlate": "Correlate with independently authorized telemetry.",
    "check_window": "Check socket observations within the recorded detection window.",
    "review_score": "Treat the experimental, uncalibrated score as an indicator for review.",
}


class Hypothesis(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    kind: Literal["possible_repeat_observation", "possible_routine_authentication"]
    uncertainty: Literal["unconfirmed"]
    evidence_references: list[str] = Field(min_length=1)


class InvestigationDraft(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    disposition: Literal["observations", "abstain", "insufficient_evidence"]
    claims: list[StructuredClaim]
    hypotheses: list[Hypothesis]
    recommendations: list[Action]

    @model_validator(mode="after")
    def consistent(self):
        if (self.disposition == "observations") != bool(self.claims):
            raise ValueError("Observation drafts alone require claims")
        if not self.claims and self.hypotheses:
            raise ValueError("An abstention cannot include hypotheses")
        return self


class GroundedInvestigationResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    investigation_id: str
    evidence_package: EvidencePackage
    verified_observations: list[str]
    unverified_hypotheses: list[Hypothesis]
    rejected_claims: list[ClaimVerification]
    insufficient_evidence_claims: list[ClaimVerification]
    claim_verification_results: list[ClaimVerification]
    evidence_limitations: list[str]
    recommended_analyst_actions: list[str]
    model_metadata: dict[str, Any]
    generation_status: Literal[
        "deterministic",
        "gemini_generated",
        "gemini_fallback",
        "gemini_unavailable",
    ]
    mitre_mapping_status: str
    analyst_review_required: bool = True
    total_claims: int
    supported_claims: int
    contradicted_claims: int
    insufficient_claims: int
    invalid_claims: int
    verification_coverage: float
    evidence_support_rate: float
    conditional_evidence_support_rate: float
    supported_fraction: float
    post_verification_claims: int
    discarded_hypotheses: int
    zero_claims: bool
    fallback: bool
    disposition: str
    evidence_package_hash: str
    action_ids: list[Action]


class InvestigationRequest(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)

    mode: Literal["deterministic", "gemini"] = "deterministic"


class InvestigationVerifyRequest(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)

    investigation_id: str = Field(min_length=1)
    expected_evidence_hash: str = Field(pattern=r"^[a-f0-9]{64}$")
    alert_id: int | None = None
    candidate_id: str | None = Field(default=None, min_length=1)
    claims: list[StructuredClaim]
