from fastapi import APIRouter, Query, HTTPException
from app.services.elastic_service import search_events,get_top_attackers,SearchUnavailable
router = APIRouter()

@router.get("/search")
def dynamic_search(event:str=Query(None),protocol:str=Query(None),user:str=Query(None),time_range:str=Query(None)):
    try:
        results = search_events(event,protocol,user,time_range)
    except SearchUnavailable as exc:
        raise HTTPException(503,"Event retrieval unavailable") from exc
    except ValueError as exc:
        raise HTTPException(422,"Invalid time filter") from exc
    return {"total_results":len(results),"events":results,"retrieval_status":"success"}

@router.get("/top-attackers")
def top_attackers(threshold:int=Query(0,ge=0)):
    try:
        result = get_top_attackers(threshold)
    except SearchUnavailable as exc:
        raise HTTPException(503,"Event retrieval unavailable") from exc
    return {"threshold":threshold,"attackers":result,"retrieval_status":"success"}
