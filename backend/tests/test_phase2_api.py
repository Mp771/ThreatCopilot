from datetime import datetime, timezone
from unittest.mock import Mock

import psycopg2
import pytest
from fastapi.testclient import TestClient
from jose import jwt

from app.main import app
from app.auth import dependencies
from app.services import network_evidence as net, history_service
from app.services.authentication_replay import load_replay_events
from app.routes import nlp


def token(user_id=1):
    data = {"user_id": user_id, "sub": "tester", "exp": 4102444800}
    return {"Authorization": "Bearer " + jwt.encode(data, "unit-test-only", algorithm="HS256")}


@pytest.fixture
def api(monkeypatch):
    monkeypatch.setattr(dependencies, "SECRET_KEY", "unit-test-only")
    monkeypatch.setattr(dependencies, "ALGORITHM", "HS256")
    now = datetime(2026, 1, 1, tzinfo=timezone.utc)
    row = dict(source_ip="192.0.2.1", destination_ip="192.0.2.2", connection_count=12,
               window_start=now, window_end=now, alert_type="High Connection Volume")
    monkeypatch.setattr(net, "get_alert_by_id", lambda i: row if i in (1, 2) else None)
    monkeypatch.setattr(net, "collect_evidence", lambda **k: dict(
        events=[], connection_count=0, retrieval_method="bounded"))
    monkeypatch.setattr(history_service, "get_connection", Mock(side_effect=AssertionError))
    with TestClient(app) as client:
        yield client


@pytest.mark.parametrize("method,path", [
    ("GET", "/investigation/authentication/x/evidence"),
    ("GET", "/investigation/network/1/evidence"),
    ("POST", "/investigation/authentication/x"),
    ("POST", "/investigation/network/1"),
    ("POST", "/investigation/verify"),
    ("GET", "/history"), ("GET", "/history/1"),
])
def test_auth_required(api, method, path):
    for headers in ({}, {"Authorization": "Bearer invalid"}):
        assert api.request(method, path, headers=headers, json={}).status_code == 401


@pytest.mark.parametrize("modality", ["authentication", "network"])
def test_end_to_end(api, modality):
    auth = modality == "authentication"
    key = "xgboost:" + load_replay_events()[0]["event_id"] if auth else 1
    base = f"/investigation/{modality}/{key}"
    evidence = api.get(base + "/evidence", headers=token()).json()
    result = api.post(base, json={}, headers=token()).json()
    assert result["evidence_package_hash"] == evidence["evidence_package_hash"]
    assert result["supported_claims"] == result["total_claims"] > 0
    assert result["supported_fraction"] == 1 and not result["fallback"]
    f = next(x for x in evidence["evidence_facts"] if x["data_type"] == "integer")
    item = dict(claim_id="c", fact_id=f["fact_id"], field=f["field"], value_type="integer",
                claimed_value=f["value"], evidence_references=[f["fact_id"]], operator="eq")
    payload = {"candidate_id" if auth else "alert_id": key,
               "investigation_id": evidence["investigation_id"],
               "expected_evidence_hash": evidence["evidence_package_hash"],
               "claims": [item, dict(item, claim_id="d", claimed_value=f["value"]+1),
                          dict(item, claim_id="e", evidence_references=["invented"])]}

    def verify(body):
        return api.post("/investigation/verify", headers=token(2), json=body)

    rows = verify(payload).json()["claim_verification_results"]
    assert [r["outcome"] for r in rows] == ["supported", "contradicted", "invalid_claim"]
    assert verify(dict(payload, investigation_id="wrong")).status_code == 409
    assert verify(dict(payload, expected_evidence_hash="0" * 64)).status_code == 409
    assert verify(dict(payload, evidence_facts=[])).status_code == 422
    if not auth:
        other = api.get("/investigation/network/2/evidence", headers=token()).json()
        changed = dict(payload, alert_id=2, investigation_id=other["investigation_id"],
                       expected_evidence_hash=other["evidence_package_hash"])
        assert verify(changed).json()["claim_verification_results"][0]["outcome"] == "insufficient_evidence"
    del payload["expected_evidence_hash"]
    assert verify(payload).status_code == 422


@pytest.mark.parametrize("path", ["network/99", "authentication/missing"])
def test_unknown(api, path):
    base = "/investigation/" + path
    assert api.get(base + "/evidence", headers=token()).status_code == 404
    assert api.post(base, json={}, headers=token()).status_code == 404


def test_database_failure(api, monkeypatch):
    monkeypatch.setattr(net, "get_alert_by_id", Mock(side_effect=psycopg2.OperationalError("private")))
    r = api.post("/investigation/network/1", headers=token(), json={})
    assert r.status_code == 503 and "private" not in r.text


def test_es_failure_and_single_fetch(api, monkeypatch):
    scan = Mock(side_effect=TimeoutError)
    monkeypatch.setattr(net, "collect_evidence", scan)
    r = api.post("/investigation/network/1", headers=token(), json={})
    assert r.json()["evidence_package"]["retrieval_status"] == "retrieval_failed"
    scan.assert_called_once()


def test_history_scope(api, monkeypatch):
    conn = Mock()
    cursor = conn.cursor.return_value
    cursor.fetchall.return_value = []
    cursor.fetchone.return_value = None
    monkeypatch.setattr(history_service, "get_connection", lambda: conn)
    assert api.get("/history", headers=token(2)).status_code == 200
    sql, params = cursor.execute.call_args.args
    assert "WHERE user_id = %s" in sql and params == (2, 20)
    assert api.get("/history/1", headers=token(2)).status_code == 404
    sql, params = cursor.execute.call_args.args
    assert "AND user_id = %s" in sql and params == (1, 2)
    cursor.fetchone.return_value = ("query", "summary", [], datetime(2026, 1, 1))
    assert api.get("/history/1", headers=token()).status_code == 200


@pytest.mark.parametrize("headers,owner", [({}, None), (token(), 1)])
def test_nlp_ownership(api, monkeypatch, headers, owner):
    monkeypatch.setattr(nlp, "parse_query", lambda *args, **kwargs: {})
    monkeypatch.setattr(nlp, "search_events", lambda **kw: [])
    save = Mock()
    monkeypatch.setattr(history_service, "save_investigation", save)
    response = api.post("/nlp", headers=headers, json={"query": "show logs"})
    if owner is None:
        assert response.status_code == 401
        save.assert_not_called()
        return
    assert response.status_code == 200
    assert save.call_args.kwargs["user_id"] == owner
