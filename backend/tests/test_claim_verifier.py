from app.schemas.grounded_investigation import EvidenceFact, EvidencePackage, StructuredClaim
from app.services.claim_verifier import verify_claims


def make_package(facts=None, status="complete_bounded_retrieval"):
    return EvidencePackage(
        investigation_id="test",
        evidence_modality="network",
        alert_type="High Connection Volume",
        evidence_facts=facts or [],
        retrieval_status=status,
        retrieval_method="test",
        time_basis="utc",
        relevant_time_window={"start": "2026-01-01T00:00:00Z", "end": "2026-01-01T00:01:00Z"},
        provenance={"source": "test"},
    )


def count_fact():
    return EvidenceFact(
        fact_id="network:count", field="retrieved_network_record_count",
        value=12, data_type="integer", evidence_source="test",
        source_event_references=[], derivation_method="test",
        temporal_scope="bounded",
    )


def claim(claim_id="c1", fact_id="network:count", field="retrieved_network_record_count",
          operator="eq", value=12, value_type="integer", refs=None):
    return StructuredClaim(
        claim_id=claim_id, fact_id=fact_id, field=field, operator=operator,
        claimed_value=value, value_type=value_type,
        evidence_references=refs or ["network:count"], temporal_scope="bounded",
    )


def test_correct_and_incorrect_number():
    package = make_package([count_fact()])
    results = verify_claims(package, [claim(value=12), claim("c2", value=13)])
    assert results[0].outcome == "supported"
    assert results[1].outcome == "contradicted"


def test_invented_and_unrelated_reference():
    package = make_package([count_fact()])
    results = verify_claims(package, [
        claim(refs=["network:invented"]),
        claim("c2", refs=["network:other"]),
    ])
    assert all(result.outcome == "invalid_claim" for result in results)


def test_missing_fact_and_invalid_claims():
    package = make_package([count_fact()])
    results = verify_claims(package, [
        claim(fact_id="network:missing"),
        claim("c2", operator="gt"),
        claim("c3", value=True, value_type="boolean"),
        claim("c4", value=True, value_type="integer"),
        claim("c4", value=12),
    ])
    assert results[0].outcome == "insufficient_evidence"
    assert results[1].outcome == "invalid_claim"
    assert results[2].outcome == "invalid_claim"
    assert results[3].outcome == "invalid_claim"
    assert results[4].outcome == "invalid_claim"
