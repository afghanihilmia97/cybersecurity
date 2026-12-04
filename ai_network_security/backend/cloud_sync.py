import json
import os
import sqlite3

import requests

from .database import get_connection


def enqueue(resource: str, payload: dict, connection: sqlite3.Connection | None = None) -> None:
    sql = "INSERT INTO sync_outbox(resource,payload) VALUES(?,?)"
    values = (resource, json.dumps(payload, default=str))
    if connection is not None:
        # Reuse the caller's transaction; a second connection would wait on its write lock.
        connection.execute(sql, values)
        return
    with get_connection() as own:
        own.execute(sql, values)


def cloud_configured() -> bool:
    return bool(os.getenv("AI_SECURITY_CLOUD_URL") and os.getenv("AI_SECURITY_CLOUD_TOKEN"))


def sync_pending() -> dict:
    endpoint = os.getenv("AI_SECURITY_CLOUD_URL")
    token = os.getenv("AI_SECURITY_CLOUD_TOKEN")
    if not endpoint or not token:
        raise RuntimeError("Cloud URL and token are not configured")
    with get_connection() as connection:
        pending = [dict(row) for row in connection.execute(
            "SELECT * FROM sync_outbox WHERE status='PENDING' ORDER BY id LIMIT 100"
        ).fetchall()]
    sent = failed = 0
    for row in pending:
        try:
            response = requests.post(
                f"{endpoint.rstrip('/')}/api/ingest",
                headers={"Authorization": f"Bearer {token}"},
                json={"resource": row["resource"], "payload": json.loads(row["payload"])},
                timeout=10,
            )
            ok = response.ok
        except requests.RequestException:
            ok = False
        with get_connection() as connection:
            if ok:
                connection.execute("UPDATE sync_outbox SET status='SENT' WHERE id=?", (row["id"],))
                sent += 1
            else:
                connection.execute(
                    "UPDATE sync_outbox SET attempts=attempts+1 WHERE id=?", (row["id"],)
                )
                failed += 1
    return {"sent": sent, "failed": failed}
