from app.services.report_generator import generate_report


def test_empty_report_does_not_invent_attack():
    report = generate_report([])

    assert "Total supplied events: 0" in report
    assert "No events were supplied" in report
    assert "Block malicious IPs" not in report
    assert "No evidence" not in report


def test_nonempty_report_preserves_uncertainty():
    report = generate_report([
        {"source_ip": "192.0.2.10"},
        {"source_ip": "192.0.2.10"},
    ])

    assert "Total supplied events: 2" in report
    assert "192.0.2.10" in report
    assert "does not establish malicious activity" in report


def test_legacy_report_does_not_accept_unverified_mitre():
    report = generate_report([
        {"source_ip": "192.0.2.10", "mitre_technique": "T1110"}
    ])

    assert "T1110" not in report
    assert "Not evidence-grounded" in report


def test_legacy_report_declares_provenance_limitation():
    report = generate_report([])

    assert "client-supplied events" in report
    assert "not been independently verified" in report
