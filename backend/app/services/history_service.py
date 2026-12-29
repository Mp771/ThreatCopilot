import json
from datetime import timezone

def history_timestamp(value):
    if value is None:
        return None
    if value.tzinfo is None:
        value = value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc).isoformat()

from app.db.postgres import get_connection


def save_investigation(query, summary, events, user_id=None):

    conn = get_connection()
    cur = conn.cursor()

    cur.execute(
        """
        INSERT INTO investigations (query, summary, events, user_id, created_at)
        VALUES (%s, %s, %s, %s, CURRENT_TIMESTAMP AT TIME ZONE 'UTC')
        """,
        (query, summary, json.dumps(events), user_id)
    )

    conn.commit()
    cur.close()
    conn.close()


def get_investigations(user_id, limit=20):

    conn = get_connection()
    cur = conn.cursor()

    cur.execute(
        """
        SELECT id, query, summary, created_at
        FROM investigations
        WHERE user_id = %s
        ORDER BY created_at DESC
        LIMIT %s
        """,
        (user_id, limit)
    )

    rows = cur.fetchall()

    cur.close()
    conn.close()

    investigations = []

    for r in rows:
        investigations.append({
            "id": r[0],
            "query": r[1],
            "summary": r[2],
            "created_at": history_timestamp(r[3])
        })

    return investigations


def get_investigation_by_id(investigation_id, user_id):

    conn = get_connection()
    cur = conn.cursor()

    cur.execute(
        """
        SELECT query, summary, events, created_at
        FROM investigations
        WHERE id = %s AND user_id = %s
        """,
        (investigation_id, user_id)
    )

    row = cur.fetchone()

    cur.close()
    conn.close()

    if not row:
        return None

    return {
        "query": row[0],
        "summary": row[1],
        "events": row[2],
        "created_at": history_timestamp(row[3])
    }