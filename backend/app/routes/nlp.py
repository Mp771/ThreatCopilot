from fastapi import APIRouter, Query, Depends, HTTPException
from app.auth.dependencies import optional_user
from app.schemas.nlp_schema import NLPQuery
from app.services.nlp_service import is_chat_query, parse_query
from app.services.elastic_service import search_events, get_top_attackers

router = APIRouter()


def generate_summary(results):
    if not results:
        return "No matching events were retrieved. This does not establish the absence of suspicious activity."

    count = len(results)
    ips = list(set([r.get("source_ip") for r in results if r.get("source_ip")]))

    return f"{count} events detected involving {len(ips)} unique IP address(es)."

@router.get("/welcome")
def welcome_message():
    return {
        "message": (
            "👋 Hi, I'm ThreatCopilot.\n"
            "I help you investigate security logs using natural language.\n"
            "You can try commands like:\n"
            "• Show failed vpn logins\n"
            "• Show brute force attempts more than 2\n"
            "• Show ssh failures yesterday\n"
            "• Show malware detected events"
        )
    }

@router.post("/nlp")
def nlp_search(payload: NLPQuery, session_id: str = Query("default"), user=Depends(optional_user)):
    # Gate log queries before session access, provider invocation or persistence.
    if not user and not is_chat_query(payload.query):
        raise HTTPException(401, "Authentication required for log queries")
    owner = user["user_id"] if user else None
    session_id = f"{owner}:{session_id}"

    parsed = parse_query(payload.query, session_id=session_id)

    # Handle greeting / chat queries
    if parsed.get("intent") == "chat":
        return {
            "summary": parsed["message"],
            "events": [],
            "timeline": []
        }

    if owner is None:
        raise HTTPException(401, "Authentication required for log queries")

    # Handle threshold queries
    threshold = parsed.get("threshold")

    if threshold is not None:
        attackers = get_top_attackers(int(threshold))

        return {
            "parsed_intent": parsed,
            "attackers": attackers
        }

    # Normal investigation search
    results = search_events(
        event=parsed.get("event"),
        protocol=parsed.get("protocol"),
        user=parsed.get("user"),
        time_range=parsed.get("time_range")
    )

    summary = generate_summary(results)
    from app.services.history_service import save_investigation

    save_investigation(payload.query, summary, results, user_id=owner)

    return {
        "parsed_intent": parsed,
        "summary": summary,
        "total_results": len(results),
        "events": results
    }