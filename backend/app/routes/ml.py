from fastapi import APIRouter, HTTPException, Query

from app.schemas.ml_inference import (
    ModelName,
    AuthenticationScoreRequest,
    AuthenticationScoreResponse,
)

from app.services.ml_inference import (
    ModelUnavailableError,
    get_model_registry,
    score_authentication,
)

from app.services.authentication_replay import (
    replay_authentication,
)


router = APIRouter(
    prefix="/ml",
    tags=["Authentication ML"],
)


@router.get("/models")
def list_models():

    return {
        "models": get_model_registry(),
        "default_model": "xgboost",
        "validation_status": "preliminary",
    }


@router.post(
    "/score",
    response_model=AuthenticationScoreResponse,
)
def score_event(payload: AuthenticationScoreRequest):

    try:
        return score_authentication(
            payload.model,
            payload.features,
        )

    except ModelUnavailableError as exc:
        raise HTTPException(
            status_code=503,
            detail=str(exc),
        ) from exc


@router.get("/replay")
def replay_events(
    model: ModelName = "xgboost",
    limit: int = Query(default=50, ge=1, le=434),
    flagged_only: bool = False,
):

    try:
        return replay_authentication(
            model,
            limit,
            flagged_only,
        )

    except (ModelUnavailableError, FileNotFoundError) as exc:
        raise HTTPException(
            status_code=503,
            detail="Replay resources unavailable",
        ) from exc


from app.schemas.authentication_batch import AuthenticationBatchRequest, AuthenticationBatchResponse
from app.services.authentication_batch import score_submitted_batch


@router.post("/score-batch", response_model=AuthenticationBatchResponse)
def score_authentication_batch(payload: AuthenticationBatchRequest):
    try:
        return score_submitted_batch(payload)
    except ModelUnavailableError as exc:
        raise HTTPException(status_code=503, detail="Batch scoring unavailable") from exc


from fastapi import Depends
from app.auth.dependencies import get_current_user
from app.services.batch_evidence import SaveBatchCandidateRequest, save_candidate
from psycopg2 import Error as DatabaseError


@router.post("/save-batch-candidate")
def save_batch_candidate(payload: SaveBatchCandidateRequest, current_user=Depends(get_current_user)):
    try:
        return save_candidate(current_user["user_id"],payload)
    except (DatabaseError, ModelUnavailableError) as exc:
        raise HTTPException(503,"Submitted candidate evidence unavailable") from exc
