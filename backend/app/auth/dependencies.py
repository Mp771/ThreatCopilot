from fastapi import Depends, HTTPException
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials
from jose import jwt, JWTError
import os
from dotenv import load_dotenv

load_dotenv()

security = HTTPBearer()
optional_security = HTTPBearer(auto_error=False)

SECRET_KEY = os.getenv("JWT_SECRET_KEY")
ALGORITHM = os.getenv("JWT_ALGORITHM")

def get_current_user(
    credentials: HTTPAuthorizationCredentials = Depends(security)
):
    token = credentials.credentials

    if not SECRET_KEY or not ALGORITHM:
        raise HTTPException(503, "Authentication unavailable")

    try:
        payload = jwt.decode(
            token,
            SECRET_KEY,
            algorithms=[ALGORITHM]
        )

        if type(payload.get("user_id")) is not int or not payload.get("sub") or "exp" not in payload:
            raise HTTPException(401, "Invalid identity")
        return {
            "user_id": payload.get("user_id"),
            "username": payload.get("sub")
        }

    except JWTError:
        raise HTTPException(
            status_code=401,
            detail="Invalid token"
        )


def optional_user(credentials=Depends(optional_security)):
    return get_current_user(credentials) if credentials else None
