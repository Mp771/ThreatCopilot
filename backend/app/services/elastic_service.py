from datetime import datetime, timezone
from elasticsearch import Elasticsearch, ApiError
from elastic_transport import TransportError
from app.core.config import ELASTIC_URL, INDEX_NAME
from app.services.query_time import relative_window, utc_bounds

es = Elasticsearch(ELASTIC_URL)
SEARCH_LIMIT = 10
BUCKET_LIMIT = 10

class SearchUnavailable(RuntimeError):
    pass

def build_time_filter(time_range):
    if time_range is None:
        return None
    if isinstance(time_range,str):
        bounds = relative_window(time_range)
    elif isinstance(time_range,dict) and set(time_range)=={"gte","lt"} and all(isinstance(v,str) for v in time_range.values()):
        bounds = utc_bounds(datetime.fromisoformat(time_range["gte"]),datetime.fromisoformat(time_range["lt"]))
    else:
        raise ValueError("Invalid time boundaries")
    return {"range":{"@timestamp":bounds}}

def build_query(event=None,protocol=None,user=None,time_range=None):
    filters = []
    for field,value in (("event.action.keyword",event),("network.protocol.keyword",protocol),("user.name",user)):
        if value:
            filters.append({"term":{field:value.lower()}})
    window = build_time_filter(time_range)
    if window:
        filters.append(window)
    return {"bool":{"filter":filters}} if filters else {"match_all":{}}

def execute_search(**kwargs):
    try:
        result = es.search(index=INDEX_NAME,allow_partial_search_results=False,**kwargs)
    except (ApiError,TransportError,TimeoutError,OSError) as exc:
        raise SearchUnavailable("Event retrieval failed") from exc
    if result.get("timed_out") or result.get("_shards",{}).get("failed",0):
        raise SearchUnavailable("Search incomplete")
    return result


def serialize_event_timestamp(value):
    if not isinstance(value, str):
        return value

    try:
        stamp = datetime.fromisoformat(value)

        if stamp.tzinfo is None:
            stamp = stamp.replace(tzinfo=timezone.utc)

        return stamp.astimezone(timezone.utc).isoformat()

    except ValueError:
        return value


def search_events(event=None,protocol=None,user=None,time_range=None):
    response = execute_search(query=build_query(event,protocol,user,time_range),size=SEARCH_LIMIT)
    results = []
    for hit in response["hits"]["hits"]:
        source = hit["_source"]
        results.append({"timestamp":serialize_event_timestamp(source.get("@timestamp")),"event":source.get("event.action"),
                        "user":source.get("user.name"),"source_ip":source.get("source.ip"),
                        "protocol":source.get("network.protocol"),"host":source.get("host.name"),
                        "mitre_technique":"Unknown"})
    return results

def get_top_attackers(threshold=0,protocol=None,user=None,time_range=None):
    threshold = int(threshold)
    if threshold<0:
        raise ValueError("Threshold cannot be negative")
    result = execute_search(size=0,query=build_query("failure",protocol,user,time_range),
        aggs={"top_attackers":{"terms":{"field":"source.ip.keyword","size":BUCKET_LIMIT,"show_term_doc_count_error":True}}})
    return [b for b in result["aggregations"]["top_attackers"]["buckets"] if b["doc_count"]>threshold]
