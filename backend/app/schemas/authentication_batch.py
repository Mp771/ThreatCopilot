"""Bounded, caller-supplied authentication observations; no labels or feature input."""
from typing import Literal
from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator
from app.schemas.ml_inference import ModelName, AuthenticationFeatures, AuthenticationScoreResponse

FEATURE_CONTRACT = "lanl-strict-prior-v1"
MAX_EVENTS = 2000

class BatchAuthenticationEvent(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    event_id: str = Field(min_length=1, max_length=80)
    timestamp: int = Field(ge=0, le=253402300799)
    source_user: str = Field(min_length=1, max_length=256)
    destination_user: str = Field(min_length=1, max_length=256)
    source_computer: str = Field(min_length=1, max_length=256)
    destination_computer: str = Field(min_length=1, max_length=256)
    authentication_type: str = Field(min_length=1, max_length=80)
    logon_type: str = Field(min_length=1, max_length=80)
    orientation: str = Field(min_length=1, max_length=80)
    result: str = Field(min_length=1, max_length=80)

    @field_validator("*", mode="after")
    @classmethod
    def validate_text(cls, value):
        if isinstance(value, str) and (not value.strip() or value != value.strip() or any(ord(c) < 32 or ord(c) == 127 for c in value)):
            raise ValueError("Text must be nonblank and contain no leading/trailing whitespace or control characters")
        return value


class AuthenticationBatchRequest(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    model: ModelName = "xgboost"
    dataset: str = Field(min_length=1, max_length=80)
    time_basis: Literal["dataset_relative_seconds", "unix_seconds"]
    events: list[BatchAuthenticationEvent] = Field(min_length=1, max_length=MAX_EVENTS)

    @field_validator("dataset")
    @classmethod
    def valid_dataset(cls, value):
        if not value.strip() or value != value.strip() or any(ord(c) < 32 or ord(c) == 127 for c in value):
            raise ValueError("Invalid dataset name")
        return value

    @model_validator(mode="after")
    def chronological_unique(self):
        if len({e.event_id for e in self.events}) != len(self.events):
            raise ValueError("Duplicate event_id")
        if any(a.timestamp > b.timestamp for a,b in zip(self.events,self.events[1:])):
            raise ValueError("Events must be in nondecreasing timestamp order")
        return self


class BatchCandidate(BaseModel):
    candidate_id: str
    event: BatchAuthenticationEvent
    features: AuthenticationFeatures
    assessment: AuthenticationScoreResponse


class AuthenticationBatchResponse(BaseModel):
    mode: Literal["submitted_authentication_batch"] = "submitted_authentication_batch"
    feature_contract: Literal["lanl-strict-prior-v1"] = FEATURE_CONTRACT
    dataset: str
    time_basis: Literal["dataset_relative_seconds", "unix_seconds"]
    batch_sha256: str
    model: ModelName
    events_received: int
    first_timestamp: int
    last_timestamp: int
    earliest_scoring_timestamp: int
    skipped_warmup: int
    skipped_profile: int
    events_scored: int
    events_flagged: int
    independent_evaluation: Literal[False] = False
    limitations: list[str]
    candidates: list[BatchCandidate]
