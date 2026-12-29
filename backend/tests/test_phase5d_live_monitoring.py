from types import SimpleNamespace
from unittest.mock import Mock

import pytest
from fastapi import HTTPException
from app.routes import network
from app.services import network_monitor as monitor


def connection():
    return SimpleNamespace(
        laddr=SimpleNamespace(ip="192.0.2.1", port=12345),
        raddr=SimpleNamespace(ip="192.0.2.2", port=443),
        status="ESTABLISHED", pid=12,
    )


@pytest.mark.parametrize("failures,status", [
    (0, "complete"), (1, "partial"), (2, "failed"),
])
def test_capture_counts(monkeypatch, failures, status):
    monkeypatch.setattr(monitor.psutil, "net_connections", lambda **kw: [connection(), connection()])
    store = Mock(side_effect=[OSError("test")] * failures + [None] * (2-failures))
    refresh = Mock(return_value=True)
    monkeypatch.setattr(monitor, "store_connection", store)
    monkeypatch.setattr(monitor, "refresh_connections", refresh)
    result = monitor.capture_connections()
    assert result["observed"] == 2
    assert result["indexed"] == 2-failures
    assert result["failed"] == failures
    assert result["status"] == status
    assert refresh.call_count == int(failures < 2)
    assert result["searchable"] is (True if failures < 2 else None)


def test_refresh_failure_is_visible(monkeypatch):
    monkeypatch.setattr(monitor.psutil, "net_connections", lambda **kw: [connection()])
    monkeypatch.setattr(monitor, "store_connection", Mock())
    monkeypatch.setattr(monitor, "refresh_connections", Mock(side_effect=OSError))
    result = monitor.capture_connections()
    assert result["indexed"] == 1
    assert result["searchable"] is False
    assert result["status"] == "partial"


def test_empty_capture(monkeypatch):
    monkeypatch.setattr(monitor.psutil, "net_connections", lambda **kw: [])
    refresh = Mock()
    monkeypatch.setattr(monitor, "refresh_connections", refresh)
    result = monitor.capture_connections()
    assert result["observed"] == result["indexed"] == result["failed"] == 0
    assert result["status"] == "complete"
    refresh.assert_not_called()


def test_capture_unavailable(monkeypatch):
    monkeypatch.setattr(network, "capture_connections", Mock(side_effect=OSError))
    with pytest.raises(HTTPException) as exc:
        network.run_capture()
    assert exc.value.status_code == 503


def test_route_reports_capture_counts(monkeypatch):
    result = {"observed": 2, "indexed": 1, "failed": 1, "status": "partial"}
    monkeypatch.setattr(network, "capture_connections", lambda: result)
    assert all(network.run_capture()[k] == v for k, v in result.items())


def test_missing_index_is_empty(monkeypatch):
    class MissingIndex(Exception):
        body = {"error": {"type": "index_not_found_exception"}}
    monkeypatch.setattr(network, "NotFoundError", MissingIndex)
    monkeypatch.setattr(network.es, "search", Mock(side_effect=MissingIndex))
    save = Mock()
    monkeypatch.setattr(network, "save_alert", save)
    assert network.get_connections() == []
    result = network.analyze_network()
    assert result["events_analyzed"] == result["alerts_found"] == 0
    assert result["detection_truncated"] is False
    save.assert_not_called()


def test_partial_connections_not_silently_displayed(monkeypatch):
    monkeypatch.setattr(network.es, "search", Mock(return_value={
        "timed_out": True, "hits": {"hits": []},
    }))
    with pytest.raises(HTTPException) as exc:
        network.get_connections()
    assert exc.value.status_code == 503
