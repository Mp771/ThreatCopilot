from app.services.grounded_investigator import _investigate
from app.schemas.grounded_investigation import EvidenceFact, EvidencePackage


def package_with_fact():
    return EvidencePackage(
        investigation_id="test",
        evidence_modality="network",
        alert_type="High Connection Volume",
        evidence_facts=[
            EvidenceFact(
                fact_id="network:count", field="retrieved_network_record_count",
                value=12, data_type="integer", evidence_source="test",
                source_event_references=[], derivation_method="test",
                temporal_scope="bounded",
            )
        ],
        retrieval_status="complete_bounded_retrieval",
        retrieval_method="test",
        time_basis="utc",
        relevant_time_window={"start": "2026", "end": "2026"},
        provenance={"source": "test"},
    )


def test_zero_claim_statistics():
    package = package_with_fact()
    package.evidence_facts = []
    result = _investigate(package, "deterministic")
    assert result.total_claims == 0
    assert result.verification_coverage == 0.0
    assert result.evidence_support_rate == 0.0
    assert result.analyst_review_required is True


def test_supported_claim_is_verified_observation():
    result = _investigate(package_with_fact(), "deterministic")
    assert result.supported_claims >= 1
    assert all("retrieved_network_record_count" in item for item in result.verified_observations)
