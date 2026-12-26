from typing import Literal

from pydantic import BaseModel, ConfigDict, Field


ModelName = Literal[
    "logistic_regression",
    "random_forest",
    "xgboost",
]


class AuthenticationFeatures(BaseModel):

    model_config = ConfigDict(
        extra="forbid",
        strict=True,
        allow_inf_nan=False,
    )

    user_auth_count_5m: int = Field(ge=0)
    user_auth_count_1h: int = Field(ge=0)
    user_failure_count_1h: int = Field(ge=0)
    user_unique_destinations_1h: int = Field(ge=0)

    source_auth_count_5m: int = Field(ge=0)
    source_auth_count_1h: int = Field(ge=0)
    source_failure_count_1h: int = Field(ge=0)

    destination_auth_count_1h: int = Field(ge=0)
    destination_unique_source_users_1h: int = Field(ge=0)


class AuthenticationScoreRequest(BaseModel):

    model_config = ConfigDict(extra="forbid")

    model: ModelName = "xgboost"
    features: AuthenticationFeatures


class AuthenticationScoreResponse(BaseModel):

    model: ModelName
    model_version: str
    feature_count: int
    risk_score: float = Field(ge=0, le=1)
    decision_threshold: float
    flagged: bool

    score_type: str = "experimental_ml_risk_score"
    calibrated_probability: bool = False
    validation_status: str = "preliminary"
    maliciousness_confirmed: bool = False
