from fastapi import Depends, HTTPException
from app.auth.dependencies import get_current_user
from fastapi import APIRouter
from app.services.history_service import (
    get_investigations,
    get_investigation_by_id
)

router = APIRouter()


@router.get("/history")
def get_history(
    current_user=Depends(get_current_user)
):

    investigations = get_investigations(current_user["user_id"])

    return {
        "history": investigations
    }


@router.get("/history/{investigation_id}")
def investigation_detail(investigation_id: int, current_user=Depends(get_current_user)):

    investigation = get_investigation_by_id(investigation_id, current_user["user_id"])

    if not investigation:
        raise HTTPException(404, "Investigation not found")

    return investigation