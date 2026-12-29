from uuid import uuid4
from fastapi import APIRouter, Query, Depends, HTTPException
from app.auth.dependencies import optional_user
from app.schemas.nlp_schema import NLPQuery
from app.services.nlp_service import is_chat_query, parse_query, remember_context
from app.services.elastic_service import search_events, get_top_attackers, SearchUnavailable, SEARCH_LIMIT, BUCKET_LIMIT

router = APIRouter()

def describe_filters(parsed):
    parts = [f"Event: {parsed.get('event') or 'All categories'}",
             f"Protocol: {parsed.get('protocol') or 'All protocols'}"]
    window = parsed.get("time_range")
    if isinstance(window,dict):
        parts.append(f"Time window (UTC): {window['gte']} to {window['lt']} (exclusive)")
    else:
        parts.append("Time window: All stored dates")
    return "\n".join(parts)

def generate_summary(results):
    if not results:
        return "No matching events were retrieved. This does not establish the absence of suspicious activity."
    ips = {r.get("source_ip") for r in results if r.get("source_ip")}
    return f"{len(results)} matching records returned involving {len(ips)} unique source IP(s). Up to {SEARCH_LIMIT} records are returned."

def run_investigation(parsed):
    """Reusable retrieval, with no history/session writes."""
    intent = parsed.get("intent")
    if intent in {"chat","unsupported"}:
        return {"intent":intent,"summary":parsed["message"],"events":[],"timeline":[],"retrieval_status":"not_attempted"}
    filters = dict(protocol=parsed.get("protocol"),user=parsed.get("user"),time_range=parsed.get("time_range"))
    threshold = parsed.get("threshold")
    try:
        if threshold is not None:
            buckets = get_top_attackers(int(threshold),**filters)
            return {"intent":"threshold","parsed_intent":parsed,"attackers":buckets,
                    "summary":f"Returned {len(buckets)} source buckets with more than {threshold} failure events. Up to {BUCKET_LIMIT} buckets examined; results are non-exhaustive and do not establish malicious activity.\n\nApplied filters:\n"+describe_filters(parsed),
                    "retrieval_status":"success"}
        results = search_events(event=parsed.get("event"),**filters)
    except SearchUnavailable as exc:
        raise HTTPException(503,"Event retrieval failed. No conclusion can be established.") from exc
    except ValueError as exc:
        raise HTTPException(422,"Invalid investigation filters") from exc
    timeline = [{"time":e["timestamp"],"event":e.get("event"),"ip":e.get("source_ip")}
                for e in results if e.get("timestamp")]
    timeline.sort(key=lambda e:str(e["time"]))
    return {"intent":"investigation","parsed_intent":parsed,
            "summary":generate_summary(results)+"\n\nApplied filters:\n"+describe_filters(parsed),
            "total_results":len(results),"events":results,"timeline":timeline,"retrieval_status":"success"}

@router.get("/welcome")
def welcome_message():
    return {"message":"Welcome to ThreatCopilot. Try 'show failed VPN logins' or 'show SSH failures yesterday'."}

@router.post("/nlp")
def nlp_search(payload:NLPQuery,session_id:str|None=Query(None,max_length=128),user=Depends(optional_user)):
    if not user and not is_chat_query(payload.query):
        raise HTTPException(401,"Authentication required for log queries")
    owner = user["user_id"] if user else None
    scoped_session = f"{owner}:{session_id or uuid4()}"
    parsed = parse_query(payload.query,session_id=scoped_session)
    if owner is None and parsed.get("intent")!="chat":
        raise HTTPException(401,"Authentication required for log queries")
    response = run_investigation(parsed)
    if response["retrieval_status"]=="success":
        if response["intent"]=="investigation":
            from app.services.history_service import save_investigation
            save_investigation(payload.query,response["summary"],response["events"],user_id=owner)
        remember_context(scoped_session,parsed)
    return response
