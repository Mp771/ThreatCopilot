from datetime import datetime,timezone
from unittest.mock import MagicMock,Mock
from uuid import uuid4

import pytest
from fastapi import FastAPI,HTTPException
from fastapi.testclient import TestClient
from app.routes import conversations as routes
from app.services import conversation_service as service

NOW=datetime(2026,2,17,tzinfo=timezone.utc)
OWNER=9
CID=42

def fake_connection(monkeypatch):
    conn=MagicMock()
    cur=conn.cursor.return_value.__enter__.return_value
    monkeypatch.setattr(service,"get_connection",lambda:conn)
    return conn,cur

@pytest.fixture
def client():
    app=FastAPI()
    app.include_router(routes.router)
    app.dependency_overrides[routes.get_current_user]=lambda:{"user_id":OWNER}
    with TestClient(app) as client:
        yield client

def test_all_conversation_routes_require_auth():
    app=FastAPI()
    app.include_router(routes.router)
    with TestClient(app) as client:
        for method,path in [("GET","/conversations"),("POST","/conversations"),("GET","/conversations/42"),("PATCH","/conversations/42"),("POST","/conversations/42/messages")]:
            assert client.request(method,path,json={}).status_code==401

def test_create_uses_authenticated_owner(client,monkeypatch):
    fn=Mock(return_value={"id":CID,"title":"VPN"})
    monkeypatch.setattr(service,"create_conversation",fn)
    r=client.post("/conversations",json={"title":"VPN"})
    assert r.status_code==201
    fn.assert_called_once_with(OWNER,"VPN")

def test_rejects_owner_spoof(client):
    assert client.post("/conversations",json={"title":"VPN","user_id":1}).status_code==422

def test_rejects_blank_message(client):
    assert client.post("/conversations/42/messages",json={"query":" ","request_id":str(uuid4())}).status_code==422

def test_list_owner_scope(monkeypatch):
    _,cur=fake_connection(monkeypatch)
    cur.fetchall.return_value=[]
    assert service.list_conversations(OWNER)==[]
    sql,params=cur.execute.call_args.args
    assert "WHERE user_id=%s" in sql and params==(OWNER,100)

def test_detail_owner_scope(monkeypatch):
    _,cur=fake_connection(monkeypatch)
    cur.fetchone.return_value=None
    with pytest.raises(service.ConversationNotFound):
        service.get_conversation(OWNER,CID)
    assert cur.execute.call_args.args[1]==(CID,OWNER)
    cur.fetchall.assert_not_called()

def test_detail_restores_messages(monkeypatch):
    _,cur=fake_connection(monkeypatch)
    cur.fetchone.return_value=(CID,"VPN",NOW,NOW)
    cur.fetchall.return_value=[(1,"user","VPN",None,NOW),(2,"assistant","Results",{"events":[]},NOW)]
    result=service.get_conversation(OWNER,CID)
    assert [m["role"] for m in result["messages"]]==["user","assistant"]
    assert cur.execute.call_args.args[1]==(CID,OWNER)

def test_rename_owner_scope(monkeypatch):
    _,cur=fake_connection(monkeypatch)
    cur.fetchone.return_value=None
    with pytest.raises(service.ConversationNotFound):
        service.rename_conversation(OWNER,CID,"New title")
    assert cur.execute.call_args.args[1]==("New title",CID,OWNER)

def test_unauthorized_conversation_never_retrieves(monkeypatch):
    _,cur=fake_connection(monkeypatch)
    cur.fetchone.return_value=None
    search=Mock()
    monkeypatch.setattr(service,"run_investigation",search)
    with pytest.raises(service.ConversationNotFound):
        service.send_turn(OWNER,CID,uuid4(),"VPN")
    search.assert_not_called()
    assert cur.execute.call_args.args[1]==(CID,OWNER)

def test_successful_turn_persists_context_and_messages(monkeypatch):
    conn,cur=fake_connection(monkeypatch)
    result={"summary":"No matches","retrieval_status":"success","events":[]}
    cur.fetchone.side_effect=[({"protocol":"vpn","event":"failure"},),(1,"user","yesterday",None,NOW),(2,"assistant","No matches",result,NOW)]
    cur.fetchall.return_value=[]
    search=Mock(return_value=result)
    monkeypatch.setattr(service,"run_investigation",search)
    returned=service.send_turn(OWNER,CID,uuid4(),"yesterday")
    assert len(returned["messages"])==2
    assert search.call_args.args[0]["protocol"]=="vpn"
    assert "SET context=%s" in cur.execute.call_args.args[0]
    assert cur.execute.call_args.args[1][0].adapted["protocol"]=="vpn"
    conn.__exit__.assert_called_once()

def test_failed_turn_keeps_prior_context(monkeypatch):
    _,cur=fake_connection(monkeypatch)
    cur.fetchone.side_effect=[({"protocol":"vpn"},),(1,"user","ssh",None,NOW),(2,"assistant","Failed",{"retrieval_status":"failed"},NOW)]
    cur.fetchall.return_value=[]
    monkeypatch.setattr(service,"run_investigation",Mock(side_effect=HTTPException(503,"private")))
    service.send_turn(OWNER,CID,uuid4(),"ssh")
    assert "SET context=%s" not in cur.execute.call_args.args[0]
    inserts=[c.args for c in cur.execute.call_args_list if "INSERT INTO conversation_messages" in c.args[0]]
    assert inserts[1][1][4].adapted["retrieval_status"]=="failed"
    assert "private" not in str(inserts[1][1][4].adapted)

def test_repeat_request_returns_saved_turn(monkeypatch):
    _,cur=fake_connection(monkeypatch)
    cur.fetchone.return_value=({},)
    cur.fetchall.return_value=[(1,"user","vpn",None,NOW),(2,"assistant","Results",{},NOW)]
    search=Mock()
    monkeypatch.setattr(service,"run_investigation",search)
    assert service.send_turn(OWNER,CID,uuid4(),"vpn")["replayed"] is True
    search.assert_not_called()

def test_request_id_cannot_be_reused_with_different_text(monkeypatch):
    _,cur=fake_connection(monkeypatch)
    cur.fetchone.return_value=({},)
    cur.fetchall.return_value=[(1,"user","vpn",None,NOW),(2,"assistant","Results",{},NOW)]
    with pytest.raises(HTTPException) as exc:
        service.send_turn(OWNER,CID,uuid4(),"ssh")
    assert exc.value.status_code==409
