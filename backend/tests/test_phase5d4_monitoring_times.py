from datetime import datetime, timedelta

from app.routes import network


def test_empty_analysis_reports_execution_and_search_times(monkeypatch):
    calls = []
    def search(**kwargs):
        calls.append(kwargs)
        return {"hits": {"total": {"value": 0, "relation": "eq"}, "hits": []}}
    monkeypatch.setattr(network, "_live_search", search)
    monkeypatch.setattr(network, "detect_suspicious_connections", lambda rows: [])
    result = network.analyze_network()
    start = datetime.fromisoformat(result["query_window_start"])
    end = datetime.fromisoformat(result["query_window_end"])
    finished = datetime.fromisoformat(result["analysis_finished_at"])
    assert end - start == timedelta(minutes=5)
    assert datetime.fromisoformat(result["analysis_started_at"]) == end
    assert finished >= end
    assert calls[0]["query"]["range"]["@timestamp"] == {
        "gte": result["query_window_start"], "lte": result["query_window_end"]
    }
    assert result["events_analyzed"] == 0
    assert result["detection_window_start"] is None
    assert result["detection_window_end"] is None


def test_analysis_keeps_observation_span_separate(monkeypatch):
    timestamp = "2026-01-01T00:00:00+00:00"
    monkeypatch.setattr(network, "_live_search", lambda **kw: {
        "hits": {"total": 1, "hits": [{"_source": {"@timestamp": timestamp}}]}
    })
    monkeypatch.setattr(network, "detect_suspicious_connections", lambda rows: [])
    result = network.analyze_network()
    assert result["events_analyzed"] == 1
    assert result["detection_window_start"] == datetime.fromisoformat(timestamp)
    assert result["detection_window_end"] == datetime.fromisoformat(timestamp)
    assert result["analysis_finished_at"] != timestamp
