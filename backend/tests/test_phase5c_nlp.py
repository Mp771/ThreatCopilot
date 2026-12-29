from datetime import datetime, timezone
from unittest.mock import Mock
import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from app.routes import nlp
from app.services import nlp_service as parser, elastic_service as elastic, history_service as history

@pytest.fixture(autouse=True)
def clear_context():
    parser.SESSION_CONTEXT.clear()
    yield
    parser.SESSION_CONTEXT.clear()

@pytest.mark.parametrize("query",["jbsviyew","2025","attacks?","random words"])
def test_unsupported(query):
    assert parser.parse_query(query)["intent"]=="unsupported"

def test_greeting():
    assert parser.parse_query("hello!")["intent"]=="chat"

@pytest.mark.parametrize("query",["23rd dec 2024","16 jan 2026","2026-02-17"])
def test_distinct_date_windows(query):
    actual = parser.parse_query(query)
    assert actual["intent"]=="investigation"
    low = datetime.fromisoformat(actual["time_range"]["gte"])
    high = datetime.fromisoformat(actual["time_range"]["lt"])
    observed_low = datetime(2026,2,17,8,tzinfo=timezone.utc)
    observed_high = datetime(2026,2,17,11,tzinfo=timezone.utc)
    assert (low<=observed_low and observed_high<high)==(query=="2026-02-17")

def test_custom_window():
    p = parser.parse_query("show failed VPN logins 11:00 - 23:00 on 22nd december 2026")
    assert p["time_range"]=={"gte":"2026-12-22T05:30:00+00:00","lt":"2026-12-22T17:30:00+00:00"}

@pytest.mark.parametrize("query",["11:00 am - 23:03 pm on 22nd december 2026","23:00 - 11:00 on 22nd december 2026","31st february 2026"])
def test_invalid_time(query):
    assert parser.parse_query(query)["intent"]=="unsupported"

def test_success_only_and_context_isolation():
    p=parser.parse_query("show failed vpn logins","one")
    assert parser.parse_query("yesterday","one")["protocol"] is None
    parser.remember_context("one",p)
    assert parser.parse_query("yesterday","one")["protocol"]=="vpn"
    assert parser.parse_query("yesterday","two")["protocol"] is None
    assert parser.parse_query("show malware events","one")["protocol"] is None

def test_persisted_context_input():
    p=parser.parse_query("show failed vpn logins")
    q=parser.parse_query("2026-02-17",previous=p)
    assert q["protocol"]=="vpn" and q["event"]=="failure"

def test_demo_mode_cannot_bypass_filter(monkeypatch):
    monkeypatch.setenv("DEMO_MODE","true")
    p=parser.parse_query("2026-02-17")
    filters=elastic.build_query(time_range=p["time_range"])["bool"]["filter"]
    assert {"range":{"@timestamp":p["time_range"]}} in filters

def test_threshold_filters(monkeypatch):
    search=Mock(return_value={"aggregations":{"top_attackers":{"buckets":[{"key":"192.0.2.1","doc_count":5}]}}})
    monkeypatch.setattr(elastic.es,"search",search)
    assert len(elastic.get_top_attackers(2,protocol="vpn",time_range="yesterday"))==1
    filters=search.call_args.kwargs["query"]["bool"]["filter"]
    assert {"term":{"network.protocol.keyword":"vpn"}} in filters
    assert any("range" in f for f in filters)

def test_partial_search_raises(monkeypatch):
    monkeypatch.setattr(elastic.es,"search",Mock(return_value={"_shards":{"failed":1},"hits":{"hits":[]}}))
    with pytest.raises(elastic.SearchUnavailable):
        elastic.search_events()

def test_history_timestamp():
    assert history.history_timestamp(datetime(2026,12,28,5,13,21))=="2026-12-28T05:13:21+00:00"

@pytest.fixture
def client():
    app=FastAPI()
    app.include_router(nlp.router)
    app.dependency_overrides[nlp.optional_user]=lambda:{"user_id":1,"username":"test"}
    with TestClient(app) as c:
        yield c

def test_unsupported_never_searches(client,monkeypatch):
    search=Mock()
    save=Mock()
    monkeypatch.setattr(nlp,"search_events",search)
    monkeypatch.setattr(history,"save_investigation",save)
    r=client.post("/nlp",json={"query":"jbsviyew"})
    assert r.json()["retrieval_status"]=="not_attempted"
    search.assert_not_called()
    save.assert_not_called()

def test_failed_search_not_saved_or_committed(client,monkeypatch):
    search=Mock(side_effect=elastic.SearchUnavailable("private"))
    save=Mock()
    monkeypatch.setattr(nlp,"search_events",search)
    monkeypatch.setattr(history,"save_investigation",save)
    r=client.post("/nlp?session_id=one",json={"query":"show vpn failures"})
    assert r.status_code==503 and "private" not in r.text
    save.assert_not_called()
    assert parser.SESSION_CONTEXT=={}

def test_successful_zero_search(client,monkeypatch):
    monkeypatch.setattr(nlp,"search_events",lambda **kwargs:[])
    save=Mock()
    monkeypatch.setattr(history,"save_investigation",save)
    r=client.post("/nlp?session_id=one",json={"query":"show vpn failures on 2025-01-01"})
    assert r.status_code==200 and r.json()["total_results"]==0
    assert r.json()["retrieval_status"]=="success"
    save.assert_called_once()
    assert parser.SESSION_CONTEXT["1:one"]["protocol"]=="vpn"

@pytest.mark.parametrize("query,protocol,start,end", [
    (
        "17th dec 2026 8:00 am - 7:00 pm",
        None,
        "2026-12-17T02:30:00+00:00",
        "2026-12-17T13:30:00+00:00",
    ),
    (
        "2026-02-17 vpn logins",
        "vpn",
        "2026-02-16T18:30:00+00:00",
        "2026-02-17T18:30:00+00:00",
    ),
    (
        "show SSH failures on 2026-02-17'",
        "ssh",
        "2026-02-16T18:30:00+00:00",
        "2026-02-17T18:30:00+00:00",
    ),
    (
        "show failed VPN logins on 2026-02-17 from 1:00 pm to 5:00 pm",
        "vpn",
        "2026-02-17T07:30:00+00:00",
        "2026-02-17T11:30:00+00:00",
    ),
])
def test_flexible_date_order(query, protocol, start, end):
    result = parser.parse_query(query)
    assert result["intent"] == "investigation"
    assert result["protocol"] == protocol
    assert result["time_range"] == {"gte": start, "lt": end}


@pytest.mark.parametrize("query", ["hii", "hiii"])
def test_greeting_variations(query):
    assert parser.parse_query(query)["intent"] == "chat"


@pytest.mark.parametrize("query", [
    "17 February 2026 23:00 pm - 11:00 pm",
    "31 February 2026 08:00 - 19:00",
])
def test_invalid_date_first(query):
    assert parser.parse_query(query)["intent"] == "unsupported"


@pytest.mark.parametrize("value,expected", [
    ("2026-02-17T08:00:00", "2026-02-17T08:00:00+00:00"),
    ("2026-02-17T13:30:00+05:30", "2026-02-17T08:00:00+00:00"),
])
def test_event_timestamp_serialization(value, expected):
    assert elastic.serialize_event_timestamp(value) == expected

