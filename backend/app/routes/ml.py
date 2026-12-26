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
