"""Owner-scoped immutable evidence from a server-scored submitted batch."""
import hashlib
import re
from fastapi import HTTPException
from pydantic import BaseModel, ConfigDict, Field
from app.schemas.authentication_batch import AuthenticationBatchRequest
from app.schemas.grounded_investigation import EvidenceFact, EvidencePackage, EvidenceReference
from app.services.authentication_batch import score_submitted_batch
from app.db.postgres import get_connection
from psycopg2.extras import Json

BATCH_CID = r"batch:[a-f0-9]{64}:(?:xgboost|random_forest|logistic_regression):[1-9]\d{0,3}"
MODEL_VERSION = r"sha256:[a-f0-9]{64}"


class SaveBatchCandidateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    batch: AuthenticationBatchRequest
    candidate_id: str = Field(pattern="^"+BATCH_CID+"$", max_length=110)
    expected_model_version: str = Field(pattern="^"+MODEL_VERSION+"$")


def build_package(owner, payload, result, candidate):
    event = candidate.event
    assessment = candidate.assessment
    target = candidate.candidate_id
    inv = hashlib.sha256(f"submitted:{owner}:{target}:{assessment.model_version}".encode()).hexdigest()[:24]
    start = event.timestamp - 3600
    history = [e for e in payload.events if start <= e.timestamp < event.timestamp and
               (e.source_user == event.source_user or e.source_computer == event.source_computer or
                e.destination_computer == event.destination_computer)]
    uid = f"submitted:{result.batch_sha256}:"
    def ref(e):
        return EvidenceReference(reference_type="submitted_authentication_event", reference_id=uid+"event:"+hashlib.sha256(e.event_id.encode("utf-8")).hexdigest(),
            scope=payload.time_basis, source="Caller-supplied batch observation", timestamp=str(e.timestamp))
    event_ref = ref(event)
    window_ref = EvidenceReference(reference_type="submitted_batch_feature_window",
        reference_id=uid+"window:"+hashlib.sha256(event.event_id.encode("utf-8")).hexdigest()+":prior-3600", scope=payload.time_basis,
        source="Relevant prior observations retained in evidence provenance")
    facts = []
    def add(field, value, datatype, source, method, scope, refs, unit=None):
        facts.append(EvidenceFact(fact_id="batch:"+field, field=field, value=value, data_type=datatype,
            unit=unit, evidence_source=source, derivation_method=method,
            temporal_scope=scope, source_event_references=refs))
    direct = f"{payload.time_basis} at {event.timestamp} seconds"
    for field in ("event_id","source_user","destination_user","source_computer","destination_computer",
                  "authentication_type","logon_type","orientation","result"):
        add(field,getattr(event,field),"string","Submitted authentication observation",
            "direct_allowlisted_field",direct,[event_ref])
    add("event_timestamp",event.timestamp,"integer","Submitted authentication observation",
        "direct_allowlisted_field",direct,[event_ref],"seconds")
    user = [e for e in history if e.source_user == event.source_user]
    source = [e for e in history if e.source_computer == event.source_computer]
    dest = [e for e in history if e.destination_computer == event.destination_computer]
    failed = lambda e: e.result.lower() in ("fail","failure")
    criteria = {
        "user_auth_count_5m": ([e for e in user if e.timestamp >= event.timestamp-300],None,300),
        "user_auth_count_1h": (user,None,3600),
        "user_failure_count_1h": ([e for e in user if failed(e)],None,3600),
        "user_unique_destinations_1h": (user,"destination_computer",3600),
        "source_auth_count_5m": ([e for e in source if e.timestamp >= event.timestamp-300],None,300),
        "source_auth_count_1h": (source,None,3600),
        "source_failure_count_1h": ([e for e in source if failed(e)],None,3600),
        "destination_auth_count_1h": (dest,None,3600),
        "destination_unique_source_users_1h": (dest,"source_user",3600),
    }
    for field,(rows,distinct,seconds) in criteria.items():
        value = len({getattr(e,distinct) for e in rows}) if distinct else len(rows)
        if value != getattr(candidate.features,field):
            raise RuntimeError("Independent feature verification failed")
        add(field,value,"integer","Calculated prior submitted observations",
            "strict_prior_distinct_count" if distinct else "strict_prior_count",
            f"{payload.time_basis} [{event.timestamp-seconds}, {event.timestamp})",
            [window_ref]+[ref(e) for e in rows])
    for field,value,datatype in (
        ("model_name",assessment.model,"string"),("model_version",assessment.model_version,"string"),
        ("experimental_risk_score",assessment.risk_score,"number"),
        ("decision_threshold",assessment.decision_threshold,"number"),("flagged_status",assessment.flagged,"boolean"),
    ):
        add(field,value,datatype,"Server-side frozen model inference","server_recomputed_model_assessment",direct,[event_ref,window_ref])
    return EvidencePackage(investigation_id=inv,candidate_id=target,evidence_modality="authentication",
        alert_type="Submitted Authentication ML Candidate",evidence_facts=facts,
        retrieval_status="complete_bounded_retrieval",retrieval_method="owner_scoped_saved_batch_evidence",
        time_basis=payload.time_basis,relevant_time_window={"start_inclusive":start,"end_exclusive":event.timestamp,
                                                          "selected_timestamp":event.timestamp},
        limitations=[
            "All observations were supplied by the caller; telemetry authenticity and coverage are not independently established.",
            "Complete bounded retrieval refers to the retained evidence package only, not complete network or authentication visibility.",
            "Only relevant prior observations within the preceding hour are retained; the complete submitted batch is not retained.",
            "Historical counts were computed from supplied observations; equal-timestamp records are excluded.",
            "Scores are experimental and uncalibrated; a flag or successful authentication does not establish malicious intent.",
            "No ground truth labels, feature contributions, or independent evaluation are available.",
            "This package is processed deterministically; no submitted authentication observations are sent to an LLM.",
        ],
        provenance={"dataset":payload.dataset,"batch_sha256":result.batch_sha256,
                    "feature_contract":result.feature_contract,"model_version":assessment.model_version,
                    "event_reference_derivation":"submitted:<batch-sha256>:event:<SHA-256 of UTF-8 event_id>",
                    "complete_input_retained":False,"submitted_events_received":result.events_received,
                    "selected_observation":event.model_dump(mode="json"),
                    "relevant_prior_observations":[e.model_dump(mode="json") for e in history],
                    "ground_truth_excluded":True,"scope":"private_owner_submitted_batch"}).seal()


def save_candidate(owner, request):
    # Recompute instead of trusting any user-provided assessment or features.
    result=score_submitted_batch(request.batch)
    candidate=next((c for c in result.candidates if c.candidate_id==request.candidate_id),None)
    if candidate is None:
        raise HTTPException(409,"Selected candidate does not match this submission")
    if candidate.assessment.model_version!=request.expected_model_version:
        raise HTTPException(409,"Model version changed; score the batch again")
    package=build_package(owner,request.batch,result,candidate)
    conn=get_connection()
    try:
        with conn,conn.cursor() as cur:
            cur.execute("""INSERT INTO submitted_authentication_evidence(user_id,candidate_id,evidence)
                           VALUES (%s,%s,%s) ON CONFLICT (user_id,candidate_id) DO NOTHING""",
                        (owner,package.candidate_id,Json(package.model_dump(mode="json"))))
            cur.execute("""SELECT evidence FROM submitted_authentication_evidence
                           WHERE user_id=%s AND candidate_id=%s""",(owner,package.candidate_id))
            row=cur.fetchone()
            if row is None:
                raise RuntimeError("Saved evidence not found")
            stored=EvidencePackage.model_validate(row[0])
            if stored.canonical_hash()!=stored.evidence_package_hash or stored.evidence_package_hash!=package.evidence_package_hash:
                raise HTTPException(409,"Existing evidence differs; original evidence retained")
    finally:
        conn.close()
    return {"candidate_id":package.candidate_id,"evidence_package_hash":package.evidence_package_hash}


def load_package(owner,candidate_id):
    # No lookup without an authenticated owner. Unknown IDs and other owners' IDs
    # are deliberately indistinguishable.
    if type(owner) is not int or not re.fullmatch(BATCH_CID,candidate_id):
        raise HTTPException(404,"Submitted candidate not found")
    conn=get_connection()
    try:
        with conn,conn.cursor() as cur:
            cur.execute("""SELECT evidence FROM submitted_authentication_evidence
                           WHERE user_id=%s AND candidate_id=%s""",(owner,candidate_id))
            row=cur.fetchone()
    finally:
        conn.close()
    if row is None:
        raise HTTPException(404,"Submitted candidate not found")
    p=EvidencePackage.model_validate(row[0])
    if (p.candidate_id!=candidate_id or p.retrieval_method!="owner_scoped_saved_batch_evidence" or
            p.canonical_hash()!=p.evidence_package_hash):
        raise HTTPException(409,"Saved evidence integrity check failed")
    return p


def investigate_saved_batch(owner,candidate_id):
    from app.services.grounded_investigator import _investigate
    # Do not use Gemini for potentially private caller-supplied authentication data.
    return _investigate(load_package(owner,candidate_id),"deterministic")
