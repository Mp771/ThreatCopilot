import json

from app.services import grounded_llm
from app.schemas.grounded_investigation import EvidencePackage, EvidenceFact


def package():
    return EvidencePackage(
        investigation_id="test",
        evidence_modality="authentication",
        alert_type="Authentication ML Candidate",
        evidence_facts=[EvidenceFact(
            fact_id="auth:result", field="result", value="Success", data_type="string",
            evidence_source="fixture", derivation_method="direct", temporal_scope="event"
        )],
        retrieval_status="complete_bounded_retrieval",
        retrieval_method="complete_bounded_retrieval",
        time_basis="utc",
        relevant_time_window={"start": None, "end": None},
        provenance={"source": "test"},
    )


def test_missing_key_fallback(monkeypatch):
    monkeypatch.setenv("GEMINI_API_KEY", "")
    empty = package()
    empty.evidence_facts = []
    draft, metadata = grounded_llm.generate_gemini_draft(empty)
    assert metadata["generation_outcome"] == "missing_credentials"
    assert draft.claims == []


def test_valid_json_and_schema(monkeypatch):
    monkeypatch.setenv("GEMINI_API_KEY", "test")

    monkeypatch.setenv("USE_GEMINI", "true")

    class Client:
        def __enter__(self):
            return self

        def __exit__(self, *args):
            pass

        def __init__(self, api_key=None, http_options=None):
            self.models = self

        def generate_content(self, **kwargs):
            class Response:
                text = json.dumps({
                    "disposition": "observations",
                    "claims": [dict(claim_id="c1", fact_id="auth:result", field="result",
                                    operator="eq", claimed_value="Success", value_type="string",
                                    evidence_references=["auth:result"])],
                    "hypotheses": [dict(kind="possible_routine_authentication",
                                        uncertainty="unconfirmed", evidence_references=["auth:result"])],
                    "recommendations": ["review"]})
            return Response()

    monkeypatch.setattr(grounded_llm.genai, "Client", Client)
    draft, metadata = grounded_llm.generate_gemini_draft(package())
    assert draft.hypotheses[0].uncertainty == "unconfirmed"
    assert draft.hypotheses[0].evidence_references == ["auth:result"]
    assert metadata["generation_outcome"] == "generated"


def test_malformed_json_fallback(monkeypatch):
    monkeypatch.setenv("GEMINI_API_KEY", "test")

    monkeypatch.setenv("USE_GEMINI", "true")

    class Client:
        def __enter__(self):
            return self

        def __exit__(self, *args):
            pass

        def __init__(self, api_key=None, http_options=None):
            self.models = self

        def generate_content(self, **kwargs):
            class Response:
                text = "{not-json"
            return Response()

    monkeypatch.setattr(grounded_llm.genai, "Client", Client)
    draft, metadata = grounded_llm.generate_gemini_draft(package())
    assert metadata["generation_outcome"] == "invalid_json"
    assert metadata["fallback"] is True
