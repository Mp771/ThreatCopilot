from pydantic import BaseModel, EmailStr, field_validator

class RegisterRequest(BaseModel):
    username: str
    email: EmailStr
    password: str

    @field_validator("password")
    @classmethod
    def bcrypt_length(cls, value: str) -> str:
        if not 1 <= len(value.encode("utf-8")) <= 72:
            raise ValueError("Use 1 to 72 UTF-8 bytes")
        return value


class LoginRequest(BaseModel):
    username: str
    password: str
    