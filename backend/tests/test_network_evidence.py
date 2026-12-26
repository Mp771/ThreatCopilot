from datetime import datetime, timezone

from app.services.network_evidence import build_network_evidence
from app.services import network_evidence


def test_missing_alert(monkeypatch):
    monkeypatch.setattr(network_evidence, "get_alert_by_id", lambda alert_id: None)
    package = build_network_evidence(999)
    assert package.retrieval_status == "candidate_not_found"


def test_missing_detection_window(monkeypatch):
    monkeypatch.setattr(network_evidence, "get_alert_by_id", lambda alert_id: {
        "id": 8, "alert_type": "High Connection Volume", "source_ip": "10.0.0.1",
        "destination_ip": "10.0.0.2", "connection_count": 12,
        "window_start": None, "window_end": None,
    })
    package = build_network_evidence(8)
    assert package.retrieval_status == "missing_detection_window"
    assert package.retrieval_method == "missing_detection_window"


def test_bounded_retrieval_and_count_mismatch(monkeypatch):
    start = datetime(2026, 1, 1, tzinfo=timezone.utc)
    end = datetime(2026, 1, 1, 0, 1, tzinfo=timezone.utc)
    monkeypatch.setattr(network_evidence, "get_alert_by_id", lambda alert_id: {
        "id": 8, "alert_type": "High Connection Volume", "source_ip": "10.0.0.1",
        "destination_ip": "10.0.0.2", "connection_count": 12,
        "window_start": start, "window_end": end,
    })
    monkeypatch.setattr(network_evidence, "collect_evidence", lambda **kwargs: {
        "connection_count": 2, "unique_destinations": 1,
        "top_ports": [443], "top_destinations": ["10.0.0.2"],
        "status_counts": {"ESTABLISHED": 2}, "excluded_events": 0,
        "retrieval_method": "elasticsearch_scan_time_bounded",
        "events": [{
            "event_id": "event-1", "destination_ip": "10.0.0.2",
            "destination_port": 443,
        }],
    })
    package = build_network_evidence(8)
    fields = {fact.field: fact.value for fact in package.evidence_facts}
    assert fields["retrieved_network_record_count"] == 2
    assert fields["detection_retrieval_count_discrepancy"] == 10
    assert any("Unknown" in limitation for limitation in package.limitations)
