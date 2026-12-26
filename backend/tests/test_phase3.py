import secrets

import bcrypt
import pytest

from app.auth.password import hash_password, verify_password
from app.schemas.auth import RegisterRequest
from pydantic import ValidationError


def test_bcrypt_roundtrip():
    value = secrets.token_hex(18)
    hashed = hash_password(value)
    assert verify_password(value, hashed)
    assert not verify_password(value + "x", hashed)
    legacy = bcrypt.hashpw(value.encode(), bcrypt.gensalt(prefix=b"2a")).decode()
    assert verify_password(value, legacy)
    assert not verify_password("x" * 73, hashed)


def test_registration_byte_limit():
    with pytest.raises(ValidationError):
        RegisterRequest(username="test", email="tester@example.org", password=chr(233)*37)
    assert RegisterRequest(username="test", email="tester@example.org", password="a"*72)


from fastapi.testclient import TestClient
from app.main import app
from app.routes import nlp
from app.services import elastic_service
from unittest.mock import Mock


@pytest.mark.parametrize("method,path", [
    ("GET", "/search"), ("GET", "/top-attackers"), ("POST", "/nlp"),
    ("POST", "/generate-report"), ("POST", "/network/capture"),
    ("POST", "/network/analyze"), ("GET", "/network/connections"),
    ("GET", "/network/alerts"), ("GET", "/network/investigate/1"),
    ("GET", "/ml/models"), ("GET", "/ml/replay"), ("POST", "/ml/score"),
])
def test_protected_legacy_route(monkeypatch, method, path):
    import app.routes.network as network
    from app.routes import logs
    block = Mock(side_effect=AssertionError("unauthorized backend access"))
    for module, name in [(network, "capture_connections"), (network, "get_connection"),
                         (network.es, "search"), (nlp, "parse_query"),
                         (logs, "search_events"), (logs, "get_top_attackers")]:
        monkeypatch.setattr(module, name, block)
    with TestClient(app) as client:
        for headers in ({}, {"Authorization": "Bearer invalid"}):
            r = client.request(method, path, headers=headers, json={"query": "show failed vpn logins"})
            assert r.status_code == 401
    block.assert_not_called()


def test_public_chat():
    with TestClient(app) as client:
        assert client.post("/nlp", json={"query": "hello"}).json()["events"] == []


def test_single_failure_has_no_attribution(monkeypatch):
    monkeypatch.setattr(elastic_service.es, "search", lambda **kwargs: {
        "hits": {"hits": [{"_source": {"event.action": "failure"}}]}})
    assert elastic_service.search_events()[0]["mitre_technique"] == "Unknown"
