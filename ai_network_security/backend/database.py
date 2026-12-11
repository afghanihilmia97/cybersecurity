import os
import sqlite3
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Iterator

_DEFAULT_DB = (
    "/tmp/ai_network_security.db"
    if os.getenv("VERCEL")
    else str(Path(__file__).resolve().parent.parent / "database" / "app.db")
)
DB_PATH = Path(os.getenv("AI_SECURITY_DB_PATH", _DEFAULT_DB))

UNKNOWN_MAC = "UNKNOWN"


def utc_now() -> str:
    """Same format as SQLite CURRENT_TIMESTAMP so string comparisons stay valid."""
    return datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")


def _connect() -> sqlite3.Connection:
    DB_PATH.parent.mkdir(parents=True, exist_ok=True)
    connection = sqlite3.connect(DB_PATH, timeout=30)
    connection.row_factory = sqlite3.Row
    connection.execute("PRAGMA foreign_keys = ON")
    connection.execute("PRAGMA busy_timeout = 30000")
    return connection


@contextmanager
def get_connection() -> Iterator[sqlite3.Connection]:
    connection = _connect()
    try:
        yield connection
        connection.commit()
    except Exception:
        connection.rollback()
        raise
    finally:
        connection.close()


def _columns(connection: sqlite3.Connection, table: str) -> set[str]:
    return {row["name"] for row in connection.execute(f"PRAGMA table_info({table})")}


def _add_column(connection: sqlite3.Connection, table: str, column: str, decl: str) -> None:
    if column not in _columns(connection, table):
        connection.execute(f"ALTER TABLE {table} ADD COLUMN {column} {decl}")


def _normalize_existing_devices(connection: sqlite3.Connection) -> None:
    """Older builds stored MACs in mixed case and merged every unknown MAC into one row."""
    connection.execute("DROP INDEX IF EXISTS idx_devices_mac_ssid")
    connection.execute(
        "UPDATE devices SET mac=LOWER(REPLACE(mac,'-',':')) WHERE mac IS NOT NULL AND UPPER(mac)!=?",
        (UNKNOWN_MAC,),
    )
    connection.execute("UPDATE devices SET mac=? WHERE mac IS NULL OR UPPER(mac)=?",
                       (UNKNOWN_MAC, UNKNOWN_MAC))
    duplicates = connection.execute(
        """SELECT mac, COALESCE(ssid,'') AS ssid_key, MIN(id) AS keep_id
           FROM devices WHERE mac!=?
           GROUP BY mac, COALESCE(ssid,'') HAVING COUNT(*) > 1""",
        (UNKNOWN_MAC,),
    ).fetchall()
    for dup in duplicates:
        others = [row["id"] for row in connection.execute(
            "SELECT id FROM devices WHERE mac=? AND COALESCE(ssid,'')=? AND id!=?",
            (dup["mac"], dup["ssid_key"], dup["keep_id"]),
        )]
        for other in others:
            connection.execute("UPDATE device_history SET device_id=? WHERE device_id=?",
                               (dup["keep_id"], other))
            connection.execute("DELETE FROM devices WHERE id=?", (other,))
    unknown_dups = connection.execute(
        """SELECT COALESCE(ip,'') AS ip_key, COALESCE(ssid,'') AS ssid_key, MIN(id) AS keep_id
           FROM devices WHERE mac=? GROUP BY COALESCE(ip,''), COALESCE(ssid,'') HAVING COUNT(*) > 1""",
        (UNKNOWN_MAC,),
    ).fetchall()
    for dup in unknown_dups:
        others = [row["id"] for row in connection.execute(
            "SELECT id FROM devices WHERE mac=? AND COALESCE(ip,'')=? AND COALESCE(ssid,'')=? AND id!=?",
            (UNKNOWN_MAC, dup["ip_key"], dup["ssid_key"], dup["keep_id"]),
        )]
        for other in others:
            connection.execute("UPDATE device_history SET device_id=? WHERE device_id=?",
                               (dup["keep_id"], other))
            connection.execute("DELETE FROM devices WHERE id=?", (other,))


def init_db() -> None:
    with get_connection() as connection:
        connection.execute("PRAGMA journal_mode = WAL")
        connection.executescript(
            """
            CREATE TABLE IF NOT EXISTS networks (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                ssid TEXT,
                bssid TEXT,
                local_ip TEXT,
                subnet_mask TEXT,
                gateway TEXT,
                dns TEXT,
                interface_name TEXT,
                status TEXT,
                network_type TEXT,
                changed_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
            );
            CREATE TABLE IF NOT EXISTS devices (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                ip TEXT,
                mac TEXT,
                hostname TEXT,
                vendor TEXT,
                device_type TEXT,
                status TEXT DEFAULT 'UNKNOWN',
                ssid TEXT,
                bssid TEXT,
                custom_name TEXT,
                trusted INTEGER DEFAULT 0,
                first_seen TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
                last_seen TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
            );
            CREATE TABLE IF NOT EXISTS device_history (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                device_id INTEGER NOT NULL,
                event_type TEXT NOT NULL,
                old_value TEXT,
                new_value TEXT,
                created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
                FOREIGN KEY(device_id) REFERENCES devices(id)
            );
            CREATE TABLE IF NOT EXISTS websites (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                domain TEXT UNIQUE NOT NULL,
                status TEXT DEFAULT 'UNKNOWN',
                ssl_status TEXT DEFAULT 'UNKNOWN',
                security_score INTEGER,
                vulnerability_count INTEGER DEFAULT 0,
                last_scan TEXT,
                next_scan TEXT,
                monitoring_status TEXT DEFAULT 'ACTIVE'
            );
            CREATE TABLE IF NOT EXISTS alerts (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                category TEXT NOT NULL,
                severity TEXT NOT NULL,
                title TEXT NOT NULL,
                message TEXT,
                acknowledged INTEGER DEFAULT 0,
                created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
            );
            CREATE TABLE IF NOT EXISTS network_history (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                ssid TEXT,
                bssid TEXT,
                local_ip TEXT,
                gateway TEXT,
                dns TEXT,
                status TEXT,
                event_type TEXT,
                changed_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
            );
            CREATE TABLE IF NOT EXISTS website_findings (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                website_id INTEGER NOT NULL,
                category TEXT NOT NULL,
                title TEXT NOT NULL,
                description TEXT,
                severity TEXT DEFAULT 'Informational',
                recommendation TEXT,
                evidence TEXT,
                detected_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
                FOREIGN KEY(website_id) REFERENCES websites(id)
            );
            CREATE TABLE IF NOT EXISTS remediation_plans (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                finding_id INTEGER,
                change_plan TEXT NOT NULL,
                status TEXT DEFAULT 'PROPOSED',
                backup_path TEXT,
                approved_at TEXT,
                applied_at TEXT,
                verified_at TEXT,
                rolled_back_at TEXT,
                created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
            );
            CREATE TABLE IF NOT EXISTS settings (
                key TEXT PRIMARY KEY,
                value TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS sync_outbox (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                resource TEXT NOT NULL,
                payload TEXT NOT NULL,
                status TEXT DEFAULT 'PENDING',
                attempts INTEGER DEFAULT 0,
                created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
            );
            CREATE TABLE IF NOT EXISTS website_scan_history (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                website_id INTEGER NOT NULL,
                status TEXT NOT NULL,
                http_status INTEGER,
                ssl_status TEXT,
                security_score INTEGER,
                vulnerability_count INTEGER DEFAULT 0,
                scanned_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
                FOREIGN KEY(website_id) REFERENCES websites(id)
            );
            CREATE TABLE IF NOT EXISTS firewall_blocks (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                ip TEXT UNIQUE NOT NULL,
                reason TEXT,
                rule_name TEXT NOT NULL,
                applied INTEGER DEFAULT 0,
                created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
            );
            CREATE TABLE IF NOT EXISTS website_file_hashes (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                website_id INTEGER NOT NULL,
                file_path TEXT NOT NULL,
                sha256 TEXT NOT NULL,
                first_seen TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
                last_seen TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
                UNIQUE(website_id, file_path),
                FOREIGN KEY(website_id) REFERENCES websites(id)
            );
            CREATE TABLE IF NOT EXISTS incidents (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                title TEXT NOT NULL,
                severity TEXT NOT NULL DEFAULT 'Medium',
                status TEXT NOT NULL DEFAULT 'OPEN',
                summary TEXT,
                notes TEXT,
                alert_ids TEXT DEFAULT '[]',
                created_by TEXT DEFAULT 'local',
                created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
                updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
                resolved_at TEXT
            );
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT UNIQUE NOT NULL,
                password_hash TEXT NOT NULL,
                role TEXT NOT NULL DEFAULT 'viewer',
                created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
            );
            CREATE TABLE IF NOT EXISTS sessions (
                token TEXT PRIMARY KEY,
                user_id INTEGER NOT NULL,
                username TEXT NOT NULL,
                role TEXT NOT NULL,
                expires_at TEXT NOT NULL,
                created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
                FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE
            );
            CREATE TABLE IF NOT EXISTS audit_logs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                actor TEXT NOT NULL,
                action TEXT NOT NULL,
                target TEXT,
                detail TEXT,
                prev_hash TEXT,
                entry_hash TEXT,
                created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
            );
            CREATE TABLE IF NOT EXISTS canary_files (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                file_path TEXT UNIQUE NOT NULL,
                sha256 TEXT NOT NULL,
                status TEXT NOT NULL DEFAULT 'OK',
                last_checked TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
            );
            CREATE TABLE IF NOT EXISTS trusted_usb (
                instance_id TEXT PRIMARY KEY,
                name TEXT,
                manufacturer TEXT,
                trusted_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
            );
            CREATE TABLE IF NOT EXISTS breach_checks (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                email TEXT UNIQUE NOT NULL,
                status TEXT NOT NULL DEFAULT 'CLEAN',
                breach_count INTEGER DEFAULT 0,
                breaches_json TEXT DEFAULT '[]',
                checked_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
            );
            """
        )
        connection.execute("DROP TABLE IF EXISTS arp_observations")

        _add_column(connection, "devices", "open_ports", "TEXT")
        _add_column(connection, "devices", "blocked", "INTEGER DEFAULT 0")
        _add_column(connection, "devices", "node_name", "TEXT DEFAULT 'Default'")
        for column, decl in (
            ("gateway_mac", "TEXT"),
            ("connection_type", "TEXT"),
            ("authentication", "TEXT"),
            ("cipher", "TEXT"),
            ("signal", "TEXT"),
            ("last_seen", "TEXT"),
            ("node_name", "TEXT DEFAULT 'Default'"),
        ):
            _add_column(connection, "networks", column, decl)
        for column, decl in (
            ("gateway_mac", "TEXT"),
            ("authentication", "TEXT"),
            ("cipher", "TEXT"),
            ("interface_name", "TEXT"),
            ("node_name", "TEXT DEFAULT 'Default'"),
        ):
            _add_column(connection, "network_history", column, decl)
        _add_column(connection, "alerts", "dedup_key", "TEXT")
        _add_column(connection, "alerts", "acknowledged_at", "TEXT")
        for column, decl in (
            ("ssl_expires_at", "TEXT"),
            ("ssl_grade", "TEXT"),
            ("tls_version", "TEXT"),
            ("ssl_cipher", "TEXT"),
            ("ssl_issuer", "TEXT"),
            ("http_status", "INTEGER"),
            ("last_error", "TEXT"),
            ("response_time_ms", "INTEGER"),
            ("domain_expires_at", "TEXT"),
        ):
            _add_column(connection, "websites", column, decl)
        _add_column(connection, "website_scan_history", "response_time_ms", "INTEGER")
        _add_column(connection, "remediation_plans", "website_id", "INTEGER")
        _add_column(connection, "remediation_plans", "finding_title", "TEXT")
        _add_column(connection, "audit_logs", "prev_hash", "TEXT")
        _add_column(connection, "audit_logs", "entry_hash", "TEXT")

        _normalize_existing_devices(connection)
        connection.executescript(
            """
            CREATE UNIQUE INDEX IF NOT EXISTS idx_devices_known_mac
              ON devices(mac, COALESCE(ssid, '')) WHERE mac != 'UNKNOWN';
            CREATE UNIQUE INDEX IF NOT EXISTS idx_devices_unknown_mac
              ON devices(COALESCE(ip, ''), COALESCE(ssid, '')) WHERE mac = 'UNKNOWN';
            CREATE INDEX IF NOT EXISTS idx_device_history_device ON device_history(device_id);
            CREATE INDEX IF NOT EXISTS idx_alerts_dedup ON alerts(dedup_key, acknowledged);
            CREATE INDEX IF NOT EXISTS idx_network_history_ssid ON network_history(ssid, bssid);
            CREATE INDEX IF NOT EXISTS idx_website_scan_history_site ON website_scan_history(website_id, id DESC);
            """
        )


def purge_old_data(days: int = 30) -> dict:
    cutoff = f"-{int(days)} days"
    with get_connection() as connection:
        removed = {
            "device_history": connection.execute(
                "DELETE FROM device_history WHERE datetime(created_at) < datetime('now', ?)",
                (cutoff,)).rowcount,
            "network_history": connection.execute(
                "DELETE FROM network_history WHERE datetime(changed_at) < datetime('now', ?)",
                (cutoff,)).rowcount,
            "website_scan_history": connection.execute(
                "DELETE FROM website_scan_history WHERE datetime(scanned_at) < datetime('now', ?)",
                (cutoff,)).rowcount,
            "networks": connection.execute(
                "DELETE FROM networks WHERE id != (SELECT MAX(id) FROM networks) "
                "AND datetime(COALESCE(last_seen, changed_at)) < datetime('now', ?)",
                (cutoff,)).rowcount,
            "alerts": connection.execute(
                "DELETE FROM alerts WHERE acknowledged=1 AND datetime(created_at) < datetime('now', ?)",
                (cutoff,)).rowcount,
            "sync_outbox": connection.execute(
                "DELETE FROM sync_outbox WHERE status='SENT' AND datetime(created_at) < datetime('now', ?)",
                (cutoff,)).rowcount,
        }
    return removed


def backup_database() -> Path:
    backup_dir = DB_PATH.parent / "backups"
    backup_dir.mkdir(parents=True, exist_ok=True)
    target = backup_dir / f"app-{datetime.now(timezone.utc).strftime('%Y%m%d-%H%M%S')}.db"
    source = _connect()
    destination = sqlite3.connect(target)
    try:
        # sqlite3 backup API copies a consistent snapshot even while other writers are active.
        source.backup(destination)
    finally:
        destination.close()
        source.close()
    return target
