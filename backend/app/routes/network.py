from datetime import datetime, timedelta, timezone
import os
from app.services.live_monitoring_session import LiveMonitoringSession, MonitoringBusy
from fastapi import APIRouter, HTTPException
from app.services.network_monitor import capture_connections
from elasticsearch import Elasticsearch, NotFoundError
from app.services.detection_engine import detect_suspicious_connections
from app.services.alert_service import save_alert
from app.services.alert_analyzer import explain_alert
from app.schemas.alert import AlertResponse
from app.schemas.investigation import InvestigationResponse
from app.services.evidence_collector import collect_evidence



router = APIRouter(
    prefix="/network",
    tags=["Network"]
)

es = Elasticsearch("http://localhost:9200")
monitor = LiveMonitoringSession()


def _purge_expired_live_observations():
    cutoff = (datetime.now(timezone.utc) - timedelta(days=365)).isoformat()
    try:
        response = es.options(request_timeout=90).delete_by_query(
            index="live-network",
            query={"range": {"@timestamp": {"lt": cutoff}}},
            conflicts="proceed", refresh=True, wait_for_completion=True,
        )
    except NotFoundError as exc:
        body = exc.body
        error = body.get("error") if isinstance(body, dict) else None
        if isinstance(error, dict) and error.get("type") == "index_not_found_exception":
            return 0
        raise
    if response.get("timed_out") or response.get("failures") or response.get("version_conflicts"):
        raise RuntimeError("Live retention deletion incomplete")
    return int(response["deleted"])


def _start_live_retention():
    if os.getenv("THREATCOPILOT_LIVE_RETENTION_ENABLED", "").lower() == "true":
        monitor.start_retention(_purge_expired_live_observations)


router.add_event_handler("startup", _start_live_retention)
router.add_event_handler("shutdown", monitor.shutdown)


@router.get("/monitoring/status")
def monitoring_status():
    return monitor.status()


@router.post("/monitoring/start")
def start_monitoring():
    try:
        return monitor.start(capture_connections, _analyze_window)
    except MonitoringBusy as exc:
        raise HTTPException(status_code=409, detail=str(exc))


@router.post("/monitoring/stop")
def stop_monitoring():
    return monitor.stop()


@router.post("/capture")
def run_capture():

    try:
        with monitor.manual_operation():
            result = capture_connections()
    except MonitoringBusy as exc:
        raise HTTPException(status_code=409, detail=str(exc))
    except Exception:
        raise HTTPException(status_code=503, detail="Live socket capture unavailable")
    return {"message": "Capture finished; check counts and status", **result}


def _live_search(**kwargs):
    try:
        return es.search(index="live-network", **kwargs)
    except NotFoundError as exc:
        body = exc.body
        error = body.get("error") if isinstance(body, dict) else None
        if isinstance(error, dict) and error.get("type") == "index_not_found_exception":
            return {"hits": {"total": {"value": 0, "relation": "eq"}, "hits": []}}
        raise


@router.post("/analyze")
def analyze_network():
    try:
        with monitor.manual_operation():
            query_window_end = datetime.now(timezone.utc)
            query_window_start = query_window_end - timedelta(minutes=5)
            return _analyze_window(query_window_start, query_window_end, query_window_end)
    except MonitoringBusy as exc:
        raise HTTPException(status_code=409, detail=str(exc))


def _analyze_window(query_window_start, query_window_end, analysis_started_at=None):
    analysis_started_at = analysis_started_at or datetime.now(timezone.utc)
    response = _live_search(
        size=500,
        track_total_hits=True,
        query={
            "range": {
                "@timestamp": {
                    "gte": query_window_start.isoformat(),
                    "lte": query_window_end.isoformat()
                }
            }
        },
        sort=[
            {"@timestamp": {"order": "desc"}}
        ]
    )

    total = response["hits"].get("total")
    exact = isinstance(total, int) or isinstance(total, dict) and total.get("relation") == "eq"
    matched = total.get("value") if isinstance(total, dict) else total
    connections = [
        hit["_source"]
        for hit in response["hits"]["hits"]
    ]

    alerts = detect_suspicious_connections(connections)

    event_times = []

    for connection in connections:
        raw_timestamp = connection.get("@timestamp")

        if not raw_timestamp:
            continue

        try:
            timestamp = datetime.fromisoformat(
                raw_timestamp.replace("Z", "+00:00")
            )

            if timestamp.tzinfo is None:
                timestamp = timestamp.replace(
                    tzinfo=timezone.utc
                )

            event_times.append(timestamp)

        except (ValueError, TypeError):
            continue

    window_start = min(event_times) if event_times else None
    window_end = max(event_times) if event_times else None

    saved_alerts = []
    reused = []

    for alert in alerts:
        alert_id = save_alert(alert)
        if alert.pop("_existing_alert", False):
            reused.append(alert_id)
            continue

        saved_alerts.append({
            **alert,
            "id": alert_id
        })

    return {
        "analysis_started_at": analysis_started_at.isoformat(),
        "analysis_finished_at": datetime.now(timezone.utc).isoformat(),
        "query_window_start": query_window_start.isoformat(),
        "query_window_end": query_window_end.isoformat(),
        "events_analyzed": len(connections),
        "matched_observations": matched,
        "detection_limit": 500,
        "detection_truncated": bool(not exact or matched != len(connections)
                                    or response.get("timed_out")
                                    or response.get("_shards", {}).get("failed")),
        "observation_unit": "socket snapshots",
        "alerts_found": len(saved_alerts),
        "existing_alert_ids": reused,
        "detection_window_start": window_start,
        "detection_window_end": window_end,
        "alerts": saved_alerts
    }


@router.get("/connections")
def get_connections():

    try:
        response = _live_search(
            size=50,
            sort=[{"@timestamp": {"order": "desc"}}]
        )

        if response.get("timed_out") or response.get("_shards", {}).get("failed"):
            raise RuntimeError("Incomplete connection retrieval")
        return [
            hit["_source"]
            for hit in response["hits"]["hits"]
        ]

    except Exception:
        raise HTTPException(status_code=503, detail="Live connection retrieval unavailable")

from app.db.postgres import get_connection

@router.get(
    "/alerts",
    response_model=list[AlertResponse]
)
def get_alerts():

    conn = get_connection()
    cur = conn.cursor()

    cur.execute("""
    SELECT
        id,
        severity,
        alert_type,
        source_ip,
        description,
        created_at,
        connection_count,
        destination_ip,
        window_start,
        window_end
    FROM alerts
    ORDER BY created_at DESC
    LIMIT 50
""")

    rows = cur.fetchall()

    cur.close()
    conn.close()

    return [
    AlertResponse(
        id=row[0],
        severity=row[1],
        alert_type=row[2],
        source_ip=row[3],
        description=row[4],
        created_at=row[5],
        connection_count=row[6],
            destination_ip=row[7],
        window_start=row[8],
        window_end=row[9]
    )
    for row in rows
]

@router.get(
    "/investigate/{alert_id}",
    response_model=InvestigationResponse
)
def investigate_alert(alert_id: int):

    conn = get_connection()
    cur = conn.cursor()

    cur.execute(
    """
    SELECT
        id,
        severity,
        alert_type,
        source_ip,
        description,
        created_at,
        connection_count,
        destination_ip,
        window_start,
        window_end
    FROM alerts
    WHERE id = %s
    """,
    (alert_id,)
  )

    row = cur.fetchone()

    cur.close()
    conn.close()

    if not row:
        raise HTTPException(
            status_code=404,
            detail="Alert not found"
        )

    alert = {
        "id": row[0],
        "severity": row[1],
        "alert_type": row[2],
        "source_ip": row[3],
        "description": row[4],
        "created_at": row[5],
        "connection_count": row[6],
        "destination_ip": row[7],
        "window_start": row[8],
        "window_end": row[9],
    }

    result = explain_alert(alert)
    result["summary"] = (
    f"Source IP {alert['source_ip']} generated "
    f"{alert['connection_count']} socket observations. "
    f"{result['summary']}"
    )

    evidence = collect_evidence(
        source_ip=alert["source_ip"],
        destination_ip=alert["destination_ip"],
        window_start=alert["window_start"],
        window_end=alert["window_end"],
)

    return InvestigationResponse(
        alert_type=result["alert_type"],
        severity=result["severity"],
        mitre_id=result["mitre_id"],
        mitre_name=result["mitre_name"],
        tactic=result["tactic"],

        # Keep the original alert count distinct from retrieved evidence.
        connection_count=alert["connection_count"],
        evidence_connection_count=evidence["connection_count"],
        unique_destinations=evidence["unique_destinations"],
        top_ports=evidence["top_ports"],
        top_destinations=evidence["top_destinations"],

        summary=result["summary"],
        recommendation=result["recommendation"],

        status_counts=evidence["status_counts"],
        excluded_events=evidence["excluded_events"],
        retrieval_method=evidence["retrieval_method"],

        # Return up to 10 records, retaining their source IDs and timestamps.
        evidence_events=evidence["events"][:10],
    )
