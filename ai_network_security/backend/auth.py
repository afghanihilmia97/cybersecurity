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


def record_audit(
    connection: sqlite3.Connection,
    actor: str,
    action: str,
    target: str = "",
    detail: str = "",
) -> None:
    connection.execute(
        "INSERT INTO audit_logs(actor,action,target,detail) VALUES(?,?,?,?)",
        (actor, action, target[:200], detail[:500]),
    )
