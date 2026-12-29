from unittest.mock import MagicMock
import pytest
from app.services import conversation_service as cs, alert_service as alerts
from app.routes import network


def test_history_snapshot(monkeypatch):
    from app.services import report_generator
    monkeypatch.setattr(report_generator,"generate_report",lambda events: "zero records")
    r = cs.attach_report({"events":[],"retrieval_status":"success"},"saved")
    assert r["saved_event_report"] == "zero records"
    assert cs.attach_report(r,"rebuilt") is r


def test_no_failed_report():
    r = {"events":[],"retrieval_status":"failed"}
    assert cs.attach_report(r,"saved") == r


def test_history_owner(monkeypatch):
    conn = MagicMock()
    cur = conn.cursor.return_value.__enter__.return_value
    cur.fetchone.return_value = None
    monkeypatch.setattr(cs,"get_connection",lambda: conn)
    with pytest.raises(cs.ConversationNotFound):
        cs.rebuild_report(3,4,5)
    assert cur.execute.call_args.args[1] == (3,4,5)
    assert "c.user_id=%s" in cur.execute.call_args.args[0]


def test_duplicate(monkeypatch):
    conn = MagicMock()
    cur = conn.cursor.return_value
    cur.fetchone.return_value = (12,)
    monkeypatch.setattr(alerts,"get_connection",lambda: conn)
    alert = dict(alert_type="X", source_ip="a", destination_ip="b",
                 connection_count=11, window_start=1, window_end=2)
    assert alerts.save_alert(alert) == 12
    assert alert["_existing_alert"]
    assert "pg_advisory_xact_lock" in cur.execute.call_args_list[0].args[0]
    assert "INSERT" not in str(cur.execute.call_args_list)


def test_no_duplicate_count(monkeypatch):
    monkeypatch.setattr(network,"_live_search",lambda **kw: {"hits":{"total":0,"hits":[]}})
    monkeypatch.setattr(network,"detect_suspicious_connections",lambda rows:[{}])
    def existing(a):
        a["_existing_alert"]=True
        return 10
    monkeypatch.setattr(network,"save_alert",existing)
    r = network.analyze_network()
    assert r["alerts_found"] == 0 and r["existing_alert_ids"] == [10]
