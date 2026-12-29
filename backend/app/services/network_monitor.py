import logging
from datetime import datetime, timezone

import psutil

from app.services.es_network import store_connection, refresh_connections

logger = logging.getLogger(__name__)


def capture_connections():
    started = datetime.now(timezone.utc)
    connections = psutil.net_connections(kind="inet")
    indexed = failed = 0
    for conn in connections:
        try:
            document = {
                "@timestamp": datetime.now(timezone.utc).isoformat(),
                "local_ip": conn.laddr.ip if conn.laddr else None,
                "local_port": conn.laddr.port if conn.laddr else None,
                "remote_ip": conn.raddr.ip if conn.raddr else None,
                "remote_port": conn.raddr.port if conn.raddr else None,
                "status": conn.status,
                "pid": conn.pid,
            }
            store_connection(document)
            indexed += 1
        except Exception:
            failed += 1
    if failed:
        logger.warning("Live capture: %d observations could not be indexed", failed)
    searchable = None
    if indexed:
        try:
            searchable = refresh_connections()
        except Exception:
            searchable = False
            logger.warning("Live capture: Elasticsearch refresh failed")
    return {
        "observed": len(connections),
        "indexed": indexed,
        "failed": failed,
        "searchable": searchable,
        "capture_started_at": started.isoformat(),
        "capture_finished_at": datetime.now(timezone.utc).isoformat(),
        "observation_unit": "socket snapshots",
        "status": (
            "failed" if failed and not indexed else
            "partial" if failed or searchable is False else "complete"
        ),
    }
