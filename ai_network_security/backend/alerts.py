import os
import sqlite3

from backend.event_bus import publish_event
from backend.notifier import notify_async

SEVERITY_ORDER = {"Info": 0, "Low": 1, "Medium": 2, "High": 3}


def _notification_config(connection: sqlite3.Connection) -> dict[str, str]:
    keys = (
        "notifications_enabled",
        "notify_min_severity",
        "telegram_bot_token",
        "telegram_chat_id",
        "webhook_url",
    )
    rows = connection.execute(
        f"SELECT key, value FROM settings WHERE key IN ({','.join('?' for _ in keys)})",
        keys,
    ).fetchall()
    return {row["key"]: row["value"] for row in rows}


def raise_alert(
    connection: sqlite3.Connection,
    category: str,
    severity: str,
    title: str,
    message: str,
    dedup_key: str | None = None,
) -> bool:
    """Store an alert unless an unacknowledged alert with the same dedup_key exists."""
    if dedup_key and connection.execute(
        "SELECT 1 FROM alerts WHERE dedup_key=? AND acknowledged=0", (dedup_key,)
    ).fetchone():
        return False
    cursor = connection.execute(
        "INSERT INTO alerts(category,severity,title,message,dedup_key) VALUES(?,?,?,?,?)",
        (category, severity, title, message, dedup_key),
    )
    alert_id = cursor.lastrowid
    publish_event("alert", title, severity=severity, detail=message[:200])
    try:
        from backend.soar_mitre import evaluate_soar_playbooks
        evaluate_soar_playbooks(
            connection,
            alert_id=alert_id,
            category=category,
            severity=severity,
            title=title,
            message=message,
        )
    except Exception:
        pass
    cfg = _notification_config(connection)
    enabled = cfg.get("notifications_enabled", "true").lower() not in {"false", "0", "no"}
    min_level = cfg.get("notify_min_severity") or os.getenv("AI_SECURITY_NOTIFY_MIN", "Medium")
    threshold = SEVERITY_ORDER.get(min_level, 2)
    if SEVERITY_ORDER.get(severity, 0) >= threshold and enabled:
        notify_async(
            title,
            message,
            severity,
            telegram_token=cfg.get("telegram_bot_token") or None,
            telegram_chat_id=cfg.get("telegram_chat_id") or None,
            webhook_url=cfg.get("webhook_url") or None,
        )
    return True
