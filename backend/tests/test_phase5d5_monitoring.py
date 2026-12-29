from datetime import datetime, timedelta, timezone
from threading import Event

import pytest

from app.routes import network
from app.services.live_monitoring_session import LiveMonitoringSession, MonitoringBusy


def capture_result():
    start = datetime.now(timezone.utc)
    return {"capture_started_at": start.isoformat(),
            "capture_finished_at": (start + timedelta(seconds=1)).isoformat(),
            "indexed": 5, "searchable": True, "status": "complete"}


def test_new_capture_window_only():
    session = LiveMonitoringSession()
    result = capture_result()
    calls = []
    assert session._cycle(lambda: result, lambda a, b: calls.append((a,b)) or {})
    assert calls == [(datetime.fromisoformat(result["capture_started_at"]),
                      datetime.fromisoformat(result["capture_finished_at"]))]
    assert session.status()["cycles_completed"] == 1


def test_unsuccessful_capture_skips_analysis():
    session = LiveMonitoringSession()
    assert session._cycle(lambda: {"indexed": 0, "searchable": False},
                          lambda *_: pytest.fail("Unexpected analysis"))
    assert session.status()["last_analysis"] is None
    assert session.status()["last_error"]


def test_stop_prevents_new_cycle():
    session = LiveMonitoringSession()
    session._stop.set()
    assert session._cycle(lambda: pytest.fail("Unexpected capture"), lambda *_: {}) is False


def test_start_stop_and_manual_lock():
    session = LiveMonitoringSession(interval=60)
    entered, release = Event(), Event()
    def capture():
        entered.set()
        assert release.wait(3)
        return capture_result()
    try:
        assert session.start(capture, lambda *_: {})["state"] == "running"
        assert entered.wait(2)
        assert session.start(capture, lambda *_: {})["state"] == "running"
        with pytest.raises(MonitoringBusy):
            with session.manual_operation():
                pass
        assert session.stop()["state"] == "stopping"
    finally:
        release.set()
        session.shutdown()
    assert session.status()["state"] == "stopped"
    assert session.status()["last_analysis"] is None


def test_manual_blocks_start():
    session = LiveMonitoringSession()
    with session.manual_operation():
        with pytest.raises(MonitoringBusy):
            session.start(lambda: {}, lambda *_: {})


def test_retention_targets_only_old_live_records(monkeypatch):
    class ES:
        def options(self, **kw):
            return self
        def delete_by_query(self, **kw):
            calls.append(kw)
            return {"deleted": 7, "timed_out": False, "failures": [], "version_conflicts": 0}
    calls = []
    monkeypatch.setattr(network, "es", ES())
    assert network._purge_expired_live_observations() == 7
    assert calls[0]["index"] == "live-network"
    cutoff = datetime.fromisoformat(calls[0]["query"]["range"]["@timestamp"]["lt"])
    assert abs((datetime.now(timezone.utc) - cutoff).total_seconds() - 365*86400) < 5


def test_retention_disabled_by_default(monkeypatch):
    monkeypatch.delenv("THREATCOPILOT_LIVE_RETENTION_ENABLED", raising=False)
    class Disabled:
        def start_retention(self, callback):
            pytest.fail("Retention must be explicitly enabled")
    monkeypatch.setattr(network, "monitor", Disabled())
    network._start_live_retention()
