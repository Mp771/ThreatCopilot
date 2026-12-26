import hashlib
from datetime import datetime

from app.services.alert_service import get_alert_by_id
from app.services.evidence_collector import collect_evidence
from app.schemas.grounded_investigation import (
    EvidenceFact,
    EvidencePackage,
    EvidenceReference,
)


def _valid_window(window_start, window_end) -> bool:
    if not window_start or not window_end:
        return False
    try:
        start = window_start if isinstance(window_start, datetime) else datetime.fromisoformat(str(window_start).replace("Z", "+00:00"))
        end = window_end if isinstance(window_end, datetime) else datetime.fromisoformat(str(window_end).replace("Z", "+00:00"))
        return start <= end
    except (TypeError, ValueError):
        return False


def build_network_evidence(alert_id: int) -> EvidencePackage:
    investigation_id = hashlib.sha256(
        f"network:{alert_id}".encode("utf-8")
    ).hexdigest()[:24]
    alert = get_alert_by_id(alert_id)

    if alert is None:
        package = EvidencePackage(
            investigation_id=investigation_id,
            alert_id=alert_id,
            evidence_modality="network",
            alert_type="Unknown",
            evidence_facts=[],
            retrieval_status="candidate_not_found",
            retrieval_method="postgres_alert_lookup",
            time_basis="utc",
            relevant_time_window={"start": None, "end": None},
            limitations=["The requested alert could not be retrieved."],
            provenance={"source": "PostgreSQL alerts"},
        )
        return package.seal()

    window_start = alert.get("window_start")
    window_end = alert.get("window_end")
    valid_window = _valid_window(window_start, window_end)

    evidence = {"retrieval_method": "missing_detection_window"}
    retrieval_status = "missing_detection_window"
    if valid_window and alert.get("source_ip") and alert.get("destination_ip"):
        try:
            evidence = collect_evidence(
                source_ip=alert["source_ip"], destination_ip=alert["destination_ip"],
                window_start=window_start, window_end=window_end,
            )
            # Scan order is unspecified. Stable ordering prevents spurious conflicts.
            evidence["events"] = sorted(evidence["events"], key=lambda event: (
                str(event.get("timestamp")), str(event.get("index")), str(event.get("event_id"))
            ))
            retrieval_status = ("complete_bounded_retrieval" if evidence["connection_count"]
                                else "empty_bounded_retrieval")
        except Exception:
            evidence = {"retrieval_method": "retrieval_failed"}
            retrieval_status = "retrieval_failed"

    event_refs = [
        EvidenceReference(
            reference_type="network_event",
            reference_id=str(event.get("event_id")),
            timestamp=str(event["timestamp"]) if event.get("timestamp") else None,
            index=event.get("index"),
            scope="bounded_detection_window",
            source="Elasticsearch live-network",
        )
        for event in evidence.get("events", [])
        if event.get("event_id")
    ]

    facts: list[EvidenceFact] = []

    def add_fact(field, value, data_type, *, source="PostgreSQL alert", derivation="direct_stored_alert_field", refs=None, unit=None):
        facts.append(EvidenceFact(
            fact_id=f"network:{field}",
            field=field,
            value=value,
            data_type=data_type,
            unit=unit,
            evidence_source=source,
            source_event_references=refs or [],
            derivation_method=derivation,
            temporal_scope=f"detection window {window_start.isoformat() if hasattr(window_start, 'isoformat') else window_start} to {window_end.isoformat() if hasattr(window_end, 'isoformat') else window_end}",
        ))

    detected = alert.get("connection_count")
    if detected is not None:
        add_fact("detected_connection_count", int(detected), "integer",
                 derivation="detection_engine_reported_count", unit="socket observations")
    for key in ("source_ip", "destination_ip"):
        if alert.get(key):
            add_fact(key, alert[key], "string")
    add_fact("retrieval_method", evidence["retrieval_method"], "string",
             source="Evidence collector", derivation="collector_result")
    limitations = [
        "Socket observations may repeat. They do not count unique sessions or attempts.",
        "Detection may be capped at 500 observations. Retrieval covers the stored pair window.",
        "Missing or empty evidence cannot establish absence of malicious activity.",
        "MITRE mapping remains Unknown without independent behavioral evidence.",
    ]
    if "connection_count" in evidence:
        retrieved = int(evidence["connection_count"])

        def observed(field, value, kind, method):
            add_fact(field, value, kind, source="Elasticsearch live-network bounded query",
                     derivation=method, refs=event_refs)

        observed("retrieved_network_record_count", retrieved, "integer", "count_socket_records")
        observed("excluded_events", int(evidence.get("excluded_events", 0)), "integer", "collector_exclusions")
        if detected is not None and int(detected) != retrieved:
            add_fact("detection_retrieval_count_discrepancy", int(detected) - retrieved, "integer",
                     source="PostgreSQL and Elasticsearch", derivation="detected_minus_retrieved", refs=event_refs)
            limitations.append("Stored detection and bounded retrieval counts differ.")
        if retrieved:
            events = evidence["events"]
            destinations = {e["destination_ip"] for e in events if e.get("destination_ip")}
            ports = set()
            for event in events:
                port = event.get("destination_port")
                if type(port) is str and port.isascii() and port.isdigit() and len(port) <= 5:
                    port = int(port)
                if type(port) is int and 0 <= port <= 65535:
                    ports.add(port)
            observed("unique_observed_destinations", len(destinations), "integer", "distinct_ips")
            observed("observed_destination_ports", sorted(ports), "array", "distinct_ports")
            observed("connection_status_counts", evidence.get("status_counts", {}), "object", "status_counts")
            observed("retrieved_event_identifiers", [ref.reference_id for ref in event_refs],
                     "array", "elasticsearch_hit_ids")
        else:
            limitations.append("The bounded query returned no matching records.")
    else:
        limitations.append("Bounded observations are unavailable. Only stored metadata is known.")

    package = EvidencePackage(
        investigation_id=investigation_id,
        alert_id=alert_id,
        evidence_modality="network",
        alert_type=alert["alert_type"],
        evidence_facts=facts,
        retrieval_status=retrieval_status,
        retrieval_method=evidence.get("retrieval_method", "retrieval_failed"),
        time_basis="utc",
        relevant_time_window={
            "start": window_start.isoformat() if hasattr(window_start, "isoformat") else window_start,
            "end": window_end.isoformat() if hasattr(window_end, "isoformat") else window_end,
        },
        limitations=limitations,
        provenance={
            "source": "PostgreSQL alerts and Elasticsearch live-network",
            "alert_id": alert_id,
            "bounded_retrieval": valid_window,
            "retrieved_event_references": [ref.reference_id for ref in event_refs],
        },
    )
    return package.seal()
