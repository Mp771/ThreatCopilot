from app.schemas.grounded_investigation import ACTION_TEXT, GroundedInvestigationResponse
from app.services.authentication_evidence import build_authentication_evidence
from app.services.network_evidence import build_network_evidence
from app.services.grounded_llm import (
    generate_deterministic_draft,
    generate_gemini_draft,
)
from app.services.claim_verifier import verify_claims


def _investigate(package, mode: str) -> GroundedInvestigationResponse:
    package.evidence_package_hash = package.canonical_hash()
    if mode == "gemini":
        draft, model_metadata = generate_gemini_draft(package)
        if model_metadata.get("fallback"):
            generation_status = "gemini_fallback"
        else:
            generation_status = "gemini_generated"
    else:
        draft = generate_deterministic_draft(package)
        model_metadata = {
            "model": "deterministic",
            "prompt_version": "none",
            "generation_mode": "deterministic",
            "generation_outcome": "generated",
            "provider_status": "not_requested",
            "fallback": False,
            "fallback_reason": None,
            "provider_latency_ms": 0,
        }
        generation_status = "deterministic"

    verifications = verify_claims(package, draft.claims)
    supported = [item for item in verifications if item.outcome == "supported"]
    contradicted = [item for item in verifications if item.outcome == "contradicted"]
    insufficient = [item for item in verifications if item.outcome == "insufficient_evidence"]
    invalid = [item for item in verifications if item.outcome == "invalid_claim"]

    total = len(verifications)
    supported_count = len(supported)
    contradicted_count = len(contradicted)
    insufficient_count = len(insufficient)
    invalid_count = len(invalid)
    coverage_denominator = total
    support_denominator = len(supported) + len(contradicted)
    verification_coverage = (
        (supported_count + contradicted_count) / coverage_denominator
        if coverage_denominator
        else 0.0
    )
    evidence_support_rate = (
        supported_count / support_denominator
        if support_denominator
        else 0.0
    )

    if package.evidence_modality == "network" and package.alert_type == "High Connection Volume":
        mitre_status = "Unknown - retained because no independent evidence supports a specific MITRE ATT&CK technique"
    else:
        mitre_status = "Not applied"

    supported_ids = {
        claim.fact_id for claim, check in zip(draft.claims, verifications)
        if check.outcome == "supported"
    }
    hypotheses = [
        h for h in draft.hypotheses if set(h.evidence_references) <= supported_ids
    ]
    return GroundedInvestigationResponse(
        evidence_package_hash=package.evidence_package_hash,
        disposition=draft.disposition,
        action_ids=draft.recommendations,
        zero_claims=not total,
        fallback=model_metadata.get("fallback", False),
        conditional_evidence_support_rate=evidence_support_rate,
        post_verification_claims=supported_count,
        discarded_hypotheses=len(draft.hypotheses) - len(hypotheses),
        supported_fraction=supported_count / total if total else 0.0,
        investigation_id=package.investigation_id,
        evidence_package=package,
        verified_observations=[
            item.rendered_statement
            for item in supported
            if item.rendered_statement
        ],
        unverified_hypotheses=hypotheses,
        rejected_claims=contradicted + invalid,
        insufficient_evidence_claims=insufficient,
        claim_verification_results=verifications,
        evidence_limitations=package.limitations,
        recommended_analyst_actions=[ACTION_TEXT[key] for key in draft.recommendations],
        model_metadata=model_metadata,
        generation_status=generation_status,
        mitre_mapping_status=mitre_status,
        analyst_review_required=True,
        total_claims=total,
        supported_claims=supported_count,
        contradicted_claims=contradicted_count,
        insufficient_claims=insufficient_count,
        invalid_claims=invalid_count,
        verification_coverage=verification_coverage,
        evidence_support_rate=evidence_support_rate,
    )


def investigate_authentication(candidate_id: str, mode: str = "deterministic") -> GroundedInvestigationResponse:
    package = build_authentication_evidence(candidate_id)
    return _investigate(package, mode)


def investigate_network(alert_id: int, mode: str = "deterministic") -> GroundedInvestigationResponse:
    package = build_network_evidence(alert_id)
    return _investigate(package, mode)
