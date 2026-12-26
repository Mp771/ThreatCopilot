from fastapi import APIRouter, Depends, HTTPException

from app.auth.dependencies import get_current_user
from app.schemas.grounded_investigation import (
    GroundedInvestigationResponse,
    InvestigationRequest,
    InvestigationVerifyRequest,
)
from app.services.authentication_evidence import build_authentication_evidence
from app.services.network_evidence import build_network_evidence
from app.services.grounded_investigator import _investigate
from app.services.claim_verifier import verify_claims
from app.services.ml_inference import ModelUnavailableError
from psycopg2 import Error as DatabaseError

router = APIRouter(prefix="/investigation", tags=["Grounded Investigation"],
                   dependencies=[Depends(get_current_user)])


def _package(candidate_id=None, alert_id=None):
    if (candidate_id is None) == (alert_id is None):
        raise HTTPException(422, "Select exactly one candidate or alert")
    try:
        package = (build_authentication_evidence(candidate_id) if candidate_id is not None
                   else build_network_evidence(alert_id))
    except (DatabaseError, ModelUnavailableError, OSError) as exc:
        raise HTTPException(503, "Evidence source unavailable") from exc
    if package.retrieval_status == "candidate_not_found":
        raise HTTPException(404, "Authentication candidate or network alert not found")
    return package


@router.get("/authentication/{candidate_id}/evidence")
def authentication_evidence(candidate_id: str):
    return _package(candidate_id=candidate_id)


@router.get("/network/{alert_id}/evidence")
def network_evidence(alert_id: int):
    return _package(alert_id=alert_id)


@router.post("/authentication/{candidate_id}", response_model=GroundedInvestigationResponse)
def investigate_authentication_endpoint(candidate_id: str, payload: InvestigationRequest):
    return _investigate(_package(candidate_id=candidate_id), payload.mode)


@router.post("/network/{alert_id}", response_model=GroundedInvestigationResponse)
def investigate_network_endpoint(alert_id: int, payload: InvestigationRequest):
    return _investigate(_package(alert_id=alert_id), payload.mode)


@router.post("/verify")
def verify_claim_endpoint(payload: InvestigationVerifyRequest):
    package = _package(payload.candidate_id, payload.alert_id)
    if (package.investigation_id != payload.investigation_id
            or package.canonical_hash() != payload.expected_evidence_hash):
        raise HTTPException(409, "Evidence changed or belongs to another investigation")
    return {
        "evidence_package": package,
        "evidence_package_hash": package.evidence_package_hash,
        "claim_verification_results": verify_claims(package, payload.claims),
    }
