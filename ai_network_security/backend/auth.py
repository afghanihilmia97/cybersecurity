"""Local multi-user authentication (PBKDF2-SHA256) and session/audit trail helpers."""
import hashlib
import hmac
import secrets
import sqlite3
from datetime import datetime, timedelta, timezone

PBKDF2_ITERATIONS = 200_000
SESSION_TTL_HOURS = 24


def hash_password(password: str) -> str:
    salt = secrets.token_hex(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt.encode("utf-8"), PBKDF2_ITERATIONS)
    return f"pbkdf2_sha256${PBKDF2_ITERATIONS}${salt}${digest.hex()}"


def verify_password(password: str, stored: str) -> bool:
    try:
        scheme, iters, salt, expected = stored.split("$", 3)
        if scheme != "pbkdf2_sha256":
            return False
        digest = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt.encode("utf-8"), int(iters))
        return hmac.compare_digest(digest.hex(), expected)
    except (ValueError, TypeError):
        return False


def auth_is_enabled(connection: sqlite3.Connection) -> bool:
    row = connection.execute("SELECT 1 FROM users LIMIT 1").fetchone()
    return row is not None


def create_session(connection: sqlite3.Connection, user_id: int, username: str, role: str) -> dict:
    token = secrets.token_urlsafe(32)
    expires = (datetime.now(timezone.utc) + timedelta(hours=SESSION_TTL_HOURS)).strftime("%Y-%m-%d %H:%M:%S")
    connection.execute(
        "INSERT INTO sessions(token,user_id,username,role,expires_at) VALUES(?,?,?,?,?)",
        (token, user_id, username, role, expires),
    )
    return {"token": token, "username": username, "role": role, "expires_at": expires}


def get_session(connection: sqlite3.Connection, token: str | None) -> dict | None:
    if not token:
        return None
    row = connection.execute(
        "SELECT * FROM sessions WHERE token=? AND datetime(expires_at) > datetime('now')",
        (token,),
    ).fetchone()
    return dict(row) if row else None


def _compute_audit_hash(prev_hash: str, actor: str, action: str, target: str, detail: str) -> str:
    payload = f"{prev_hash}|{actor}|{action}|{target}|{detail}".encode("utf-8")
    return hashlib.sha256(payload).hexdigest()


def record_audit(
    connection: sqlite3.Connection,
    actor: str,
    action: str,
    target: str = "",
    detail: str = "",
) -> None:
    last = connection.execute(
        "SELECT entry_hash FROM audit_logs WHERE entry_hash IS NOT NULL ORDER BY id DESC LIMIT 1"
    ).fetchone()
    prev_hash = last["entry_hash"] if last and last["entry_hash"] else "GENESIS"
    t = target[:200]
    d = detail[:500]
    entry_hash = _compute_audit_hash(prev_hash, actor, action, t, d)
    connection.execute(
        "INSERT INTO audit_logs(actor,action,target,detail,prev_hash,entry_hash) VALUES(?,?,?,?,?,?)",
        (actor, action, t, d, prev_hash, entry_hash),
    )


def verify_audit_chain(connection: sqlite3.Connection) -> dict:
    rows = connection.execute(
        "SELECT id, actor, action, target, detail, prev_hash, entry_hash FROM audit_logs "
        "WHERE entry_hash IS NOT NULL ORDER BY id ASC"
    ).fetchall()
    expected_prev = "GENESIS"
    broken_ids: list[int] = []
    for row in rows:
        expected_hash = _compute_audit_hash(
            expected_prev,
            row["actor"] or "",
            row["action"] or "",
            row["target"] or "",
            row["detail"] or "",
        )
        if row["prev_hash"] != expected_prev or row["entry_hash"] != expected_hash:
            broken_ids.append(row["id"])
        expected_prev = row["entry_hash"] or expected_prev
    return {
        "valid": len(broken_ids) == 0,
        "checked_entries": len(rows),
        "broken_ids": broken_ids,
    }
