import csv
import html
import io
import ipaddress
import json
import logging
import os
import queue
import re
import secrets
import sqlite3
import subprocess
import sys
import threading
import time
from contextlib import asynccontextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Literal
from urllib.parse import urlparse

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import requests
from fastapi import APIRouter, Depends, FastAPI, Header, HTTPException, Query, Request, Response
from fastapi.middleware.cors import CORSMiddleware
from fastapi.middleware.trustedhost import TrustedHostMiddleware
from fastapi.responses import FileResponse, StreamingResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from agent.network_discovery import (
    audit_device_ports, discover_local_subnet, get_local_listening_ports,
    get_local_outbound_connections,
)
from agent.wifi_monitor import get_wifi_info
from backend.active_defense import (
    check_canary_files, deploy_canary_files, honeypot, hunt_suspicious_processes,
    hunt_windows_events, inspect_dns_cache, list_usb_devices,
)
from backend.ai_assistant import (
    analyze_security_posture, chat_security_analyst, draft_remediation, explain_alert,
)
from backend.alerts import raise_alert
from backend.anomaly_engine import detect_network_anomalies
from backend.auth import (
    auth_is_enabled, create_session, get_session, hash_password, record_audit,
    verify_audit_chain, verify_password,
)
from backend.cloud_sync import cloud_configured, enqueue, sync_pending
from backend.database import (
    UNKNOWN_MAC, backup_database, get_connection, init_db, purge_old_data, utc_now,
)
from backend.event_bus import format_sse, get_recent_events, publish_event, subscribe, unsubscribe
from backend.host_audit import run_host_audit
from backend.host_firewall import (
    apply_windows_firewall_block, remove_windows_firewall_block, validate_block_ip,
)
from backend.notifier import send_telegram, send_webhook, show_desktop_notification
from backend.remediator import (
    FixTarget, apply_htaccess_remote, generate_fix_bundle, restore_htaccess_remote,
)
from backend.router_control import router_block_device
from backend.soar_mitre import build_mitre_matrix, compute_compliance_scorecard, map_mitre_attack
from backend.telegram_bot import start_telegram_bot_thread
from backend.threat_intel import check_ip_threat, get_threat_intel_status, refresh_threat_feeds
from scanners.advanced_web import check_typosquatting, compute_website_diff, detect_tech_and_cves
from scanners.breach_scanner import check_email_breaches
from scanners.change_detector import compare_baseline
from scanners.domain_intel import discover_subdomains
from scanners.integrity_scanner import scan_remote_webshells
from scanners.website_scanner import scan_website

log = logging.getLogger("backend")

OFFLINE_AFTER_MINUTES = int(os.getenv("AI_SECURITY_OFFLINE_MINUTES", "5"))
WEBSITE_SCAN_MINUTES = int(os.getenv("AI_SECURITY_WEBSITE_SCAN_MINUTES", "15"))
RETENTION_DAYS = int(os.getenv("AI_SECURITY_RETENTION_DAYS", "30"))
MAC_RE = re.compile(r"^([0-9a-f]{2}:){5}[0-9a-f]{2}$")
TRUE_VALUES = {"true", "1", "yes"}


def normalize_mac(value: str | None) -> str | None:
    if not value:
        return None
    mac = value.strip().lower().replace("-", ":")
    if not MAC_RE.match(mac) or mac in {"ff:ff:ff:ff:ff:ff", "00:00:00:00:00:00"}:
        return None
    return mac


def _int_setting(connection: sqlite3.Connection, key: str, default: int) -> int:
    row = connection.execute("SELECT value FROM settings WHERE key=?", (key,)).fetchone()
    if not row:
        return default
    try:
        return max(1, int(row["value"]))
    except (TypeError, ValueError):
        return default


def _llm_config(connection: sqlite3.Connection) -> dict[str, str]:
    rows = connection.execute(
        "SELECT key, value FROM settings WHERE key IN ('llm_api_url','llm_model','llm_api_key')"
    ).fetchall()
    return {row["key"]: row["value"] for row in rows if row["value"]}


def _website_monitor_loop() -> None:
    while True:
        time.sleep(60)
        try:
            with get_connection() as connection:
                interval = _int_setting(connection, "website_scan_minutes", WEBSITE_SCAN_MINUTES)
                due = connection.execute(
                    "SELECT id FROM websites WHERE monitoring_status='ACTIVE' AND "
                    "(last_scan IS NULL OR datetime(last_scan) < datetime('now', ?))",
                    (f"-{interval} minutes",),
                ).fetchall()
            for row in due:
                try:
                    scan_registered_website(row["id"])
                except Exception:
                    log.exception("Scheduled scan failed for website %s", row["id"])
        except Exception:
            log.exception("Website monitor loop failed")


def _maintenance_loop() -> None:
    last_purge = 0.0
    while True:
        time.sleep(60)
        try:
            with get_connection() as connection:
                offline_min = _int_setting(connection, "offline_after_minutes", OFFLINE_AFTER_MINUTES)
                retention = _int_setting(connection, "retention_days", RETENTION_DAYS)
                mark_stale_devices(connection, offline_min)
            if time.time() - last_purge > 6 * 3600:
                purge_old_data(retention)
                last_purge = time.time()
        except Exception:
            log.exception("Maintenance loop failed")


@asynccontextmanager
async def lifespan(_app: FastAPI):
    if os.getenv("AI_SECURITY_DISABLE_SCHEDULER") != "1" and not os.getenv("VERCEL"):
        threading.Thread(target=_website_monitor_loop, daemon=True).start()
        threading.Thread(target=_maintenance_loop, daemon=True).start()
        start_telegram_bot_thread()
    yield


def _extract_session_token(request: Request, authorization: str | None = None, x_session_token: str | None = None) -> str | None:
    if x_session_token:
        return x_session_token.strip()
    if authorization and authorization.lower().startswith("bearer "):
        return authorization[7:].strip()
    return request.query_params.get("token")


def require_local_api_key(
    request: Request,
    x_api_key: str | None = Header(default=None),
    authorization: str | None = Header(default=None),
    x_session_token: str | None = Header(default=None),
) -> None:
    required = os.getenv("AI_SECURITY_API_KEY")
    supplied = x_api_key or request.query_params.get("api_key") or request.query_params.get("key") or ""
    if required and not secrets.compare_digest(supplied, required):
        raise HTTPException(status_code=401, detail="Invalid API key")

    with get_connection() as connection:
        if not auth_is_enabled(connection):
            request.state.actor = "local"
            request.state.role = "admin"
            return
        # Allow local agent ingestion endpoints if API key matches (or loopback without users blocking agent)
        if request.url.path in {"/api/networks", "/api/devices/scan"} and request.method == "POST":
            request.state.actor = "agent"
            request.state.role = "admin"
            return
        token = _extract_session_token(request, authorization, x_session_token)
        session = get_session(connection, token)
        if not session:
            raise HTTPException(status_code=401, detail="Login required")
        if request.method in {"POST", "PUT", "PATCH", "DELETE"} and session["role"] != "admin":
            raise HTTPException(status_code=403, detail="Admin role required for this action")
        request.state.actor = session["username"]
        request.state.role = session["role"]


init_db()

_allowed_hosts = ["127.0.0.1", "localhost", "::1", "[::1]", "testserver"] + [
    h.strip() for h in os.getenv("AI_SECURITY_ALLOWED_HOSTS", "").split(",") if h.strip()
]
if os.getenv("VERCEL"):
    _allowed_hosts.append("*.vercel.app")
    for env_key in ("VERCEL_URL", "VERCEL_BRANCH_URL", "VERCEL_PROJECT_PRODUCTION_URL"):
        val = (os.getenv(env_key) or "").strip()
        if val:
            _allowed_hosts.append(val)

app = FastAPI(title="AI Network Security API", version="1.5.0", lifespan=lifespan)
# Blocks DNS-rebinding pages from reaching the API through a foreign Host header.
app.add_middleware(TrustedHostMiddleware, allowed_hosts=_allowed_hosts)
app.add_middleware(
    CORSMiddleware,
    allow_origin_regex=r"https?://(localhost|127\.0\.0\.1)(:\d+)?|https://.*\.vercel\.app",
    allow_methods=["*"],
    allow_headers=["*"],
)
api = APIRouter(prefix="/api", dependencies=[Depends(require_local_api_key)])


@app.get("/api/health")
def health():
    with get_connection() as connection:
        users_enabled = auth_is_enabled(connection)
    return {
        "ok": True,
        "auth_required": bool(os.getenv("AI_SECURITY_API_KEY")),
        "user_auth_enabled": users_enabled,
    }


class AuthCredentialsIn(BaseModel):
    username: str = Field(min_length=3, max_length=64)
    password: str = Field(min_length=6, max_length=200)


class UserCreateIn(BaseModel):
    username: str = Field(min_length=3, max_length=64)
    password: str = Field(min_length=6, max_length=200)
    role: Literal["admin", "viewer"] = "viewer"


class IncidentIn(BaseModel):
    title: str = Field(min_length=3, max_length=200)
    severity: Literal["Info", "Low", "Medium", "High"] = "Medium"
    summary: str = Field(default="", max_length=2000)
    notes: str = Field(default="", max_length=4000)
    alert_ids: list[int] = Field(default_factory=list)


class IncidentUpdateIn(BaseModel):
    status: Literal["OPEN", "INVESTIGATING", "CONTAINED", "RESOLVED"] | None = None
    severity: Literal["Info", "Low", "Medium", "High"] | None = None
    notes: str | None = Field(default=None, max_length=4000)


@app.get("/api/auth/status")
def auth_status(
    request: Request,
    authorization: str | None = Header(default=None),
    x_session_token: str | None = Header(default=None),
):
    with get_connection() as connection:
        enabled = auth_is_enabled(connection)
        token = _extract_session_token(request, authorization, x_session_token)
        session = get_session(connection, token) if enabled else None
    return {
        "auth_enabled": enabled,
        "authenticated": (not enabled) or bool(session),
        "user": {"username": session["username"], "role": session["role"]} if session else None,
    }


@app.post("/api/auth/setup")
def auth_setup(payload: AuthCredentialsIn):
    username = payload.username.strip()
    with get_connection() as connection:
        if auth_is_enabled(connection):
            raise HTTPException(409, "Akun admin awal sudah dibuat. Silakan login.")
        cursor = connection.execute(
            "INSERT INTO users(username,password_hash,role) VALUES(?,?,?)",
            (username, hash_password(payload.password), "admin"),
        )
        session = create_session(connection, cursor.lastrowid, username, "admin")
        record_audit(connection, username, "AUTH_SETUP", username, "Admin account initialized")
    publish_event("auth", f"Mode login multi-user diaktifkan oleh {username}", severity="Info")
    return session


@app.post("/api/auth/login")
def auth_login(payload: AuthCredentialsIn):
    username = payload.username.strip()
    with get_connection() as connection:
        user = connection.execute("SELECT * FROM users WHERE username=?", (username,)).fetchone()
        if not user or not verify_password(payload.password, user["password_hash"]):
            raise HTTPException(401, "Username atau password salah")
        session = create_session(connection, user["id"], user["username"], user["role"])
        record_audit(connection, user["username"], "LOGIN", user["username"], f"Role: {user['role']}")
    return session


@app.post("/api/auth/logout")
def auth_logout(
    request: Request,
    authorization: str | None = Header(default=None),
    x_session_token: str | None = Header(default=None),
):
    token = _extract_session_token(request, authorization, x_session_token)
    if token:
        with get_connection() as connection:
            connection.execute("DELETE FROM sessions WHERE token=?", (token,))
    return {"ok": True}


def cloud_sharing_enabled(connection: sqlite3.Connection, resource: str) -> bool:
    if resource == "device" and not os.getenv("AI_SECURITY_ALLOW_DEVICE_CLOUD"):
        return False
    settings = {row["key"]: row["value"].lower() for row in connection.execute(
        "SELECT key,value FROM settings WHERE key IN ('cloud_sync_enabled','cloud_device_sharing')"
    )}
    if settings.get("cloud_sync_enabled") not in TRUE_VALUES:
        return False
    if resource == "device":
        return settings.get("cloud_device_sharing") in TRUE_VALUES
    return True


class NetworkIn(BaseModel):
    ssid: str | None = None
    bssid: str | None = None
    local_ip: str | None = None
    subnet_mask: str | None = None
    gateway: str | None = None
    gateway_mac: str | None = None
    dns: str | None = None
    interface_name: str | None = None
    status: str = "CONNECTED"
    network_type: str | None = None
    connection_type: str | None = None
    authentication: str | None = None
    cipher: str | None = None
    signal: str | None = None
    node_name: str = "Default"


class DeviceIn(BaseModel):
    ip: str | None = None
    mac: str = UNKNOWN_MAC
    hostname: str | None = None
    vendor: str | None = None
    device_type: str = "Unknown Device"
    status: str | None = None
    ssid: str | None = None
    bssid: str | None = None
    custom_name: str | None = None
    trusted: bool | None = None
    open_ports: list[dict] | None = None
    node_name: str = "Default"


class DeviceScanIn(BaseModel):
    node_name: str = "Default"
    ssid: str | None = None
    bssid: str | None = None
    gateway: str | None = None
    gateway_mac: str | None = None
    devices: list[DeviceIn] = Field(default_factory=list, max_length=1024)


class DeviceUpdate(BaseModel):
    custom_name: str | None = Field(default=None, max_length=100)
    trusted: bool | None = None
    blocked: bool | None = None


class WebsiteIn(BaseModel):
    domain: str = Field(min_length=3, max_length=253)
    monitoring_status: Literal["ACTIVE", "PAUSED"] = "ACTIVE"


class WebsiteUpdate(BaseModel):
    monitoring_status: Literal["ACTIVE", "PAUSED"]


class SettingIn(BaseModel):
    value: str = Field(max_length=500)


class RemediationIn(BaseModel):
    finding_id: int
    change_plan: str = Field(min_length=10, max_length=5000)


class AiFindingIn(BaseModel):
    finding_id: int


class AiAlertIn(BaseModel):
    alert_id: int


class AutostartIn(BaseModel):
    enabled: bool


class ApplyFixIn(BaseModel):
    protocol: Literal["ftps", "ftp", "sftp"] = "ftps"
    host: str = Field(min_length=1, max_length=253)
    port: int = Field(default=21, ge=1, le=65535)
    username: str = Field(min_length=1, max_length=200)
    password: str = Field(min_length=1, max_length=500)
    remote_path: str = Field(default="/public_html/.htaccess", min_length=1, max_length=500)
    auto_rollback: bool = True


class FirewallBlockIn(BaseModel):
    ip: str = Field(min_length=3, max_length=64)
    reason: str = Field(default="Manual quarantine from dashboard", max_length=200)


class WebshellScanIn(BaseModel):
    protocol: Literal["ftps", "ftp", "sftp"] = "ftps"
    host: str = Field(min_length=1, max_length=253)
    port: int = Field(default=21, ge=1, le=65535)
    username: str = Field(min_length=1, max_length=200)
    password: str = Field(min_length=1, max_length=500)
    root_path: str = Field(default="/public_html", min_length=1, max_length=500)


def _network_key(data: dict) -> str:
    return data.get("ssid") or f"wired:{data.get('interface_name') or 'unknown'}"


def _wifi_security_alert(connection: sqlite3.Connection, data: dict) -> None:
    ssid = data.get("ssid")
    if not ssid:
        return
    auth = (data.get("authentication") or "").lower()
    cipher = (data.get("cipher") or "").lower()
    if (auth == "open" and cipher in {"", "none"}) or "wep" in cipher or auth == "shared":
        raise_alert(
            connection, "NETWORK", "High", "Insecure Wi-Fi connection",
            f"'{ssid}' uses {data.get('authentication') or 'no'} authentication with "
            f"{data.get('cipher') or 'no'} encryption. Traffic can be read by nearby devices.",
            dedup_key=f"insecure-wifi:{ssid}",
        )
    elif "tkip" in cipher or auth.startswith("wpa-"):
        raise_alert(
            connection, "NETWORK", "Medium", "Outdated Wi-Fi encryption",
            f"'{ssid}' uses {data.get('authentication')} / {data.get('cipher')}. "
            "Switch the router to WPA2-AES (CCMP) or WPA3.",
            dedup_key=f"weak-wifi:{ssid}",
        )


def _network_change_alerts(connection: sqlite3.Connection, previous: sqlite3.Row | None,
                           data: dict) -> None:
    if data["status"] != "CONNECTED":
        return
    key = _network_key(data)
    label = data.get("ssid") or data.get("interface_name") or "wired network"
    _wifi_security_alert(connection, data)
    if previous is None:
        return
    if previous["gateway"] and data.get("gateway") and previous["gateway"] != data["gateway"]:
        raise_alert(connection, "NETWORK", "High", "Gateway changed",
                    f"{label}: gateway {previous['gateway']} -> {data['gateway']}",
                    dedup_key=f"gateway:{key}:{data['gateway']}")
    if previous["dns"] and data.get("dns") and previous["dns"] != data["dns"]:
        raise_alert(connection, "NETWORK", "Medium", "DNS servers changed",
                    f"{label}: {previous['dns']} -> {data['dns']}. "
                    "Unexpected DNS changes can redirect you to fake websites.",
                    dedup_key=f"dns:{key}:{data['dns']}")
    if (previous["gateway_mac"] and data.get("gateway_mac")
            and previous["gateway"] == data.get("gateway")
            and previous["gateway_mac"] != data["gateway_mac"]):
        raise_alert(connection, "NETWORK", "High", "Router MAC address changed",
                    f"{label}: gateway {data['gateway']} moved from {previous['gateway_mac']} to "
                    f"{data['gateway_mac']}. This can mean ARP spoofing (man-in-the-middle) "
                    "unless the router was replaced.",
                    dedup_key=f"gateway-mac:{key}:{data['gateway_mac']}")


@api.get("/nodes")
def list_nodes():
    with get_connection() as connection:
        rows = connection.execute(
            """SELECT COALESCE(node_name, 'Default') AS node_name,
                      MAX(COALESCE(last_seen, changed_at)) AS last_seen,
                      COUNT(*) AS snapshots
               FROM networks
               GROUP BY COALESCE(node_name, 'Default')
               ORDER BY last_seen DESC"""
        ).fetchall()
        nodes = []
        for row in rows:
            name = row["node_name"]
            latest = connection.execute(
                "SELECT status, ssid, gateway, local_ip FROM networks "
                "WHERE COALESCE(node_name,'Default')=? ORDER BY id DESC LIMIT 1",
                (name,),
            ).fetchone()
            dev_count = connection.execute(
                "SELECT COUNT(*) AS cnt FROM devices WHERE COALESCE(node_name,'Default')=?",
                (name,),
            ).fetchone()["cnt"]
            nodes.append({
                "node_name": name,
                "last_seen": row["last_seen"],
                "status": latest["status"] if latest else "UNKNOWN",
                "ssid": latest["ssid"] if latest else None,
                "gateway": latest["gateway"] if latest else None,
                "local_ip": latest["local_ip"] if latest else None,
                "device_count": dev_count,
            })
    return nodes


@api.get("/anomalies")
def get_anomalies(node: str | None = None):
    with get_connection() as connection:
        return detect_network_anomalies(connection, node_name=node)


@api.get("/overview")
def overview(node: str | None = None):
    with get_connection() as connection:
        if node:
            network = connection.execute(
                "SELECT * FROM networks WHERE COALESCE(node_name,'Default')=? ORDER BY id DESC LIMIT 1",
                (node,),
            ).fetchone()
            dev_where = "WHERE COALESCE(node_name,'Default')=?"
            dev_and = "AND COALESCE(node_name,'Default')=?"
            params: tuple = (node, node, node, node, node)
        else:
            network = connection.execute("SELECT * FROM networks ORDER BY id DESC LIMIT 1").fetchone()
            dev_where = ""
            dev_and = ""
            params = ()
        counts = connection.execute(
            f"""
            SELECT
              (SELECT COUNT(*) FROM devices {dev_where}) total_devices,
              (SELECT COUNT(*) FROM devices WHERE status!='DEVICE OFFLINE' {dev_and}) online_devices,
              (SELECT COUNT(*) FROM devices WHERE status='DEVICE OFFLINE' {dev_and}) offline_devices,
              (SELECT COUNT(*) FROM devices
               WHERE datetime(first_seen) >= datetime('now','-1 day') {dev_and}) new_devices,
              (SELECT COUNT(*) FROM devices
               WHERE trusted=0 AND (custom_name IS NULL OR custom_name='') {dev_and}) unknown_devices,
              (SELECT COUNT(*) FROM websites) total_websites,
              (SELECT COUNT(*) FROM websites WHERE status='ONLINE') websites_online,
              (SELECT COUNT(*) FROM websites WHERE status='DOWN') websites_down,
              (SELECT COALESCE(SUM(vulnerability_count),0) FROM websites) vulnerabilities,
              (SELECT COUNT(*) FROM website_findings WHERE severity='High') critical_findings,
              (SELECT AVG(security_score) FROM websites
               WHERE status='ONLINE' AND security_score IS NOT NULL) avg_score,
              (SELECT COUNT(*) FROM alerts WHERE acknowledged=0) open_alerts,
              (SELECT COUNT(*) FROM alerts WHERE acknowledged=0 AND severity='High') high_alerts
            """,
            params,
        ).fetchone()
    result = dict(counts)
    avg = result.pop("avg_score")
    last_seen = (network["last_seen"] or network["changed_at"]) if network else None
    agent_status = "OFFLINE"
    agent_age_seconds: int | None = None
    if last_seen:
        try:
            normalized = last_seen.replace(" ", "T")
            if not normalized.endswith("Z") and "+" not in normalized:
                normalized += "+00:00"
            dt = datetime.fromisoformat(normalized)
            age = max(0, int((datetime.now(timezone.utc) - dt).total_seconds()))
            agent_age_seconds = age
            agent_status = "ONLINE" if age <= 120 else "STALE"
        except ValueError:
            agent_status = "ONLINE"
    return {
        "network": dict(network) if network else None,
        "agent_last_seen": last_seen,
        "agent_status": agent_status,
        "agent_age_seconds": agent_age_seconds,
        **result,
        "average_security_score": round(avg) if avg is not None else None,
    }


@api.post("/networks")
def save_network(payload: NetworkIn):
    data = payload.model_dump()
    data["bssid"] = normalize_mac(data["bssid"])
    data["gateway_mac"] = normalize_mac(data["gateway_mac"])
    tracked = ("ssid", "bssid", "local_ip", "subnet_mask", "gateway", "gateway_mac", "dns",
               "interface_name", "status", "connection_type", "authentication", "cipher")
    with get_connection() as connection:
        latest = connection.execute("SELECT * FROM networks ORDER BY id DESC LIMIT 1").fetchone()
        previous_same = None
        if data["status"] == "CONNECTED":
            for row in connection.execute(
                "SELECT * FROM networks WHERE status='CONNECTED' ORDER BY id DESC LIMIT 50"
            ):
                if _network_key(dict(row)) == _network_key(data):
                    previous_same = row
                    break
        # ARP sometimes misses the gateway; keep the last known MAC instead of flapping.
        if (not data["gateway_mac"] and previous_same is not None
                and previous_same["gateway"] == data["gateway"]):
            data["gateway_mac"] = previous_same["gateway_mac"]

        if data["ssid"] and data["bssid"]:
            ssid_known = connection.execute(
                "SELECT 1 FROM network_history WHERE ssid=? LIMIT 1", (data["ssid"],)).fetchone()
            bssid_known = connection.execute(
                "SELECT 1 FROM network_history WHERE ssid=? AND bssid=? LIMIT 1",
                (data["ssid"], data["bssid"])).fetchone()
            if ssid_known and not bssid_known:
                raise_alert(
                    connection, "NETWORK", "Low", "New access point for known Wi-Fi",
                    f"'{data['ssid']}' is now served by {data['bssid']}. Normal for mesh or "
                    "repeater setups; otherwise it can be a look-alike (evil twin) hotspot.",
                    dedup_key=f"bssid:{data['ssid']}:{data['bssid']}",
                )

        changed = latest is None or any(latest[k] != data[k] for k in tracked)
        if changed:
            columns = list(data.keys())
            connection.execute(
                f"INSERT INTO networks ({','.join(columns)},last_seen) "
                f"VALUES ({','.join('?' for _ in columns)},CURRENT_TIMESTAMP)",
                tuple(data[c] for c in columns),
            )
            if latest is None:
                event = "FIRST SNAPSHOT"
            elif latest["status"] != data["status"]:
                event = data["status"]
            else:
                event = "CHANGED: " + ", ".join(k for k in tracked if latest[k] != data[k])
            connection.execute(
                """INSERT INTO network_history
                   (ssid,bssid,local_ip,gateway,gateway_mac,dns,status,authentication,cipher,
                    interface_name,event_type)
                   VALUES (?,?,?,?,?,?,?,?,?,?,?)""",
                (data["ssid"], data["bssid"], data["local_ip"], data["gateway"],
                 data["gateway_mac"], data["dns"], data["status"], data["authentication"],
                 data["cipher"], data["interface_name"], event),
            )
            if cloud_sharing_enabled(connection, "network"):
                enqueue("network", data, connection)
        else:
            connection.execute(
                "UPDATE networks SET last_seen=CURRENT_TIMESTAMP, signal=? WHERE id=?",
                (data["signal"], latest["id"]),
            )
        _network_change_alerts(connection, previous_same, data)
    return {"ok": True, "changed": changed}


def mark_stale_devices(connection: sqlite3.Connection, minutes: int = OFFLINE_AFTER_MINUTES) -> int:
    rows = connection.execute(
        "SELECT id, ip FROM devices WHERE status!='DEVICE OFFLINE' "
        "AND datetime(last_seen) < datetime('now', ?)",
        (f"-{int(minutes)} minutes",),
    ).fetchall()
    for row in rows:
        connection.execute("UPDATE devices SET status='DEVICE OFFLINE' WHERE id=?", (row["id"],))
        connection.execute(
            "INSERT INTO device_history(device_id,event_type,old_value) VALUES(?,?,?)",
            (row["id"], "DEVICE OFFLINE", row["ip"]),
        )
    return len(rows)


def _alert_risky_ports(
    connection: sqlite3.Connection,
    device_label: str,
    ip: str | None,
    mac: str,
    open_ports: list[dict] | None,
) -> None:
    if not open_ports:
        return
    risky = [p for p in open_ports if p.get("risk") == "High"]
    if not risky:
        return
    summary = ", ".join(f"{p['port']}/{p.get('service', 'TCP')}" for p in risky)
    raise_alert(
        connection,
        "NETWORK",
        "High",
        "Risky open port on local device",
        f"{device_label} ({ip or '-'}, MAC {mac}) exposes high-risk ports: {summary}. "
        "Disable unused services or restrict access with a firewall.",
        dedup_key=f"risky-ports:{mac}:{summary}",
    )


def _upsert_device(connection: sqlite3.Connection, device: DeviceIn, alert_new: bool) -> int:
    mac = normalize_mac(device.mac) or UNKNOWN_MAC
    ssid = device.ssid or None
    ports_json = json.dumps(device.open_ports) if device.open_ports is not None else None
    if mac == UNKNOWN_MAC:
        if not device.ip:
            raise HTTPException(422, "A device without a MAC address needs an IP address")
        row = connection.execute(
            "SELECT * FROM devices WHERE mac=? AND COALESCE(ip,'')=? AND COALESCE(ssid,'')=?",
            (UNKNOWN_MAC, device.ip, ssid or ""),
        ).fetchone()
    else:
        row = connection.execute(
            "SELECT * FROM devices WHERE mac=? AND COALESCE(ssid,'')=?", (mac, ssid or "")
        ).fetchone()

    if row:
        if row["ip"] and device.ip and row["ip"] != device.ip:
            status, event = "DEVICE IP CHANGED", ("DEVICE IP CHANGED", row["ip"], device.ip)
        elif row["status"] == "DEVICE OFFLINE":
            status, event = "DEVICE ONLINE", ("DEVICE BACK ONLINE", None, device.ip)
        else:
            status, event = "DEVICE ONLINE", None
        device_type = device.device_type if device.device_type != "Unknown Device" else None
        connection.execute(
            """UPDATE devices SET ip=COALESCE(?,ip), hostname=COALESCE(?,hostname),
               vendor=COALESCE(?,vendor), device_type=COALESCE(?,device_type), status=?,
               bssid=COALESCE(?,bssid), open_ports=COALESCE(?,open_ports),
               last_seen=CURRENT_TIMESTAMP WHERE id=?""",
            (device.ip, device.hostname, device.vendor, device_type, status,
             normalize_mac(device.bssid), ports_json, row["id"]),
        )
        if event:
            connection.execute(
                "INSERT INTO device_history(device_id,event_type,old_value,new_value) VALUES(?,?,?,?)",
                (row["id"], *event),
            )
        _alert_risky_ports(
            connection,
            row["custom_name"] or device.hostname or row["hostname"] or "Device",
            device.ip or row["ip"],
            mac,
            device.open_ports,
        )
        if row["blocked"]:
            raise_alert(
                connection,
                "NETWORK",
                "High",
                "Blocked device reconnected",
                f"{row['custom_name'] or row['hostname'] or 'Blocked device'} "
                f"({device.ip or row['ip'] or '-'}, MAC {mac}) is still active on "
                f"{ssid or 'local network'}. Block its MAC on your router or change the Wi-Fi password.",
                dedup_key=f"blocked-active:{mac}:{device.ip or row['ip'] or ''}",
            )
        return row["id"]

    cursor = connection.execute(
        """INSERT INTO devices
           (ip,mac,hostname,vendor,device_type,status,ssid,bssid,custom_name,trusted,open_ports,node_name)
           VALUES (?,?,?,?,?,?,?,?,?,?,?,?)""",
        (device.ip, mac, device.hostname, device.vendor, device.device_type, "NEW DEVICE",
         ssid, normalize_mac(device.bssid), device.custom_name or None, int(bool(device.trusted)),
         ports_json, device.node_name or "Default"),
    )
    device_id = cursor.lastrowid
    connection.execute(
        "INSERT INTO device_history(device_id,event_type,new_value) VALUES(?,?,?)",
        (device_id, "NEW DEVICE", device.ip),
    )
    if alert_new and not device.trusted:
        raise_alert(
            connection, "NETWORK", "Medium", "New device joined the network",
            f"{device.hostname or 'Unknown host'} ({device.ip or '-'}, MAC {mac}) on "
            f"{ssid or 'wired network'}. Mark it as trusted if you recognise it.",
            dedup_key=f"new-device:{mac}:{device.ip if mac == UNKNOWN_MAC else ''}:{ssid or ''}",
        )
    _alert_risky_ports(
        connection,
        device.custom_name or device.hostname or "Device",
        device.ip,
        mac,
        device.open_ports,
    )
    return device_id


def _network_has_baseline(connection: sqlite3.Connection, ssid: str | None) -> bool:
    return bool(connection.execute(
        "SELECT 1 FROM devices WHERE COALESCE(ssid,'')=? LIMIT 1", (ssid or "",)
    ).fetchone())


@api.post("/devices")
def upsert_device(payload: DeviceIn):
    with get_connection() as connection:
        baseline = _network_has_baseline(connection, payload.ssid)
        device_id = _upsert_device(connection, payload, alert_new=baseline)
        if cloud_sharing_enabled(connection, "device"):
            enqueue("device", payload.model_dump(), connection)
    return {"id": device_id, "ok": True}


@api.post("/devices/scan")
def record_device_scan(payload: DeviceScanIn):
    gateway_mac = normalize_mac(payload.gateway_mac)
    with get_connection() as connection:
        baseline = _network_has_baseline(connection, payload.ssid)
        ids = []
        for device in payload.devices:
            device.ssid = payload.ssid
            device.bssid = device.bssid or payload.bssid
            device.node_name = payload.node_name or device.node_name or "Default"
            ids.append(_upsert_device(connection, device, alert_new=baseline))
            mac = normalize_mac(device.mac)
            if gateway_mac and mac == gateway_mac and device.ip and device.ip != payload.gateway:
                raise_alert(
                    connection, "NETWORK", "High", "Device impersonating the router",
                    f"{device.ip} answers with the router's MAC address {gateway_mac}. "
                    "This is a typical sign of ARP spoofing.",
                    dedup_key=f"gateway-clone:{payload.ssid or ''}:{device.ip}",
                )
        if not baseline and ids:
            raise_alert(
                connection, "NETWORK", "Info", "Device baseline created",
                f"{len(ids)} devices recorded on {payload.ssid or 'wired network'}. "
                "Devices that appear later will raise an alert.",
                dedup_key=f"baseline:{payload.ssid or ''}",
            )
        offline = mark_stale_devices(connection)
        if cloud_sharing_enabled(connection, "device"):
            for device in payload.devices:
                enqueue("device", device.model_dump(), connection)
    return {"ok": True, "recorded": len(ids), "marked_offline": offline}


@api.post("/devices/reconcile")
def reconcile_devices():
    with get_connection() as connection:
        return {"offline_devices_updated": mark_stale_devices(connection)}


def _hydrate_device(row: sqlite3.Row) -> dict:
    item = dict(row)
    raw_ports = item.get("open_ports")
    if isinstance(raw_ports, str) and raw_ports:
        try:
            item["open_ports"] = json.loads(raw_ports)
        except json.JSONDecodeError:
            item["open_ports"] = []
    else:
        item["open_ports"] = []
    return item


@api.get("/devices")
def list_devices(node: str | None = None):
    with get_connection() as connection:
        if node:
            rows = connection.execute(
                "SELECT * FROM devices WHERE COALESCE(node_name,'Default')=? "
                "ORDER BY status='DEVICE OFFLINE', last_seen DESC",
                (node,),
            ).fetchall()
        else:
            rows = connection.execute(
                "SELECT * FROM devices ORDER BY status='DEVICE OFFLINE', last_seen DESC"
            ).fetchall()
        return [_hydrate_device(row) for row in rows]


@api.post("/devices/{device_id}/scan-ports")
def scan_device_ports(device_id: int):
    with get_connection() as connection:
        row = connection.execute("SELECT * FROM devices WHERE id=?", (device_id,)).fetchone()
    if not row:
        raise HTTPException(404, "Device not found")
    if not row["ip"]:
        raise HTTPException(422, "Device has no IP address to audit")
    open_ports = audit_device_ports(row["ip"])
    with get_connection() as connection:
        connection.execute(
            "UPDATE devices SET open_ports=? WHERE id=?",
            (json.dumps(open_ports), device_id),
        )
        _alert_risky_ports(
            connection,
            row["custom_name"] or row["hostname"] or "Device",
            row["ip"],
            row["mac"],
            open_ports,
        )
    return {"device_id": device_id, "ip": row["ip"], "open_ports": open_ports}


@api.post("/network/scan-now")
def trigger_network_scan(scan_ports: bool = False):
    network = get_wifi_info()
    save_network(NetworkIn(**network))
    recorded = 0
    if network["status"] == "CONNECTED" and network["local_ip"] and network["subnet_mask"]:
        discovered = discover_local_subnet(
            network["local_ip"],
            network["subnet_mask"],
            gateway=network.get("gateway"),
            scan_ports=scan_ports,
        )
        res = record_device_scan(
            DeviceScanIn(
                ssid=network.get("ssid"),
                bssid=network.get("bssid"),
                gateway=network.get("gateway"),
                gateway_mac=network.get("gateway_mac"),
                devices=[DeviceIn(**d) for d in discovered],
            )
        )
        recorded = res["recorded"]
    return {"ok": True, "status": network["status"], "devices_recorded": recorded}


@api.get("/host/ports")
def host_listening_ports():
    return get_local_listening_ports()


@api.get("/host/connections")
def host_outbound_connections():
    conns = get_local_outbound_connections()
    with get_connection() as connection:
        row = connection.execute(
            "SELECT value FROM settings WHERE key='abuseipdb_api_key'"
        ).fetchone()
        abuse_key = row["value"] if row else None
        for item in conns:
            threat = check_ip_threat(item["remote_ip"], abuseipdb_key=abuse_key)
            item["threat"] = threat
            if threat["malicious"]:
                item["risk"] = "High"
                raise_alert(
                    connection,
                    "HOST",
                    "High",
                    "Host connected to known malicious IP",
                    f"Proses {item['process']} (PID {item['pid']}) terhubung ke "
                    f"{item['remote_ip']}:{item['remote_port']} ({threat['source']}: {threat['reason']}).",
                    dedup_key=f"malicious-ip:{item['remote_ip']}:{item['process']}",
                )
    return conns


@api.get("/threat-intel/status")
def threat_intel_status():
    return get_threat_intel_status()


@api.post("/threat-intel/refresh")
def threat_intel_refresh():
    return refresh_threat_feeds()


@api.get("/host/firewall")
def list_firewall_blocks():
    with get_connection() as connection:
        return [
            dict(r)
            for r in connection.execute("SELECT * FROM firewall_blocks ORDER BY id DESC").fetchall()
        ]


@api.post("/host/firewall/block")
def firewall_block_ip(payload: FirewallBlockIn):
    try:
        clean_ip = validate_block_ip(payload.ip)
    except ValueError as exc:
        raise HTTPException(422, str(exc)) from exc

    fw_res = apply_windows_firewall_block(clean_ip)
    with get_connection() as connection:
        connection.execute(
            """INSERT INTO firewall_blocks(ip,reason,rule_name,applied)
               VALUES(?,?,?,?)
               ON CONFLICT(ip) DO UPDATE SET reason=excluded.reason, applied=excluded.applied""",
            (clean_ip, payload.reason, fw_res["rule_name"], int(fw_res["applied"])),
        )
        row = connection.execute("SELECT * FROM firewall_blocks WHERE ip=?", (clean_ip,)).fetchone()
    return {"ok": fw_res["applied"], "block": dict(row), "error": fw_res["error"]}


@api.delete("/host/firewall/{block_id}")
def firewall_unblock_ip(block_id: int):
    with get_connection() as connection:
        row = connection.execute("SELECT * FROM firewall_blocks WHERE id=?", (block_id,)).fetchone()
        if not row:
            raise HTTPException(404, "Firewall block not found")
        remove_windows_firewall_block(row["ip"])
        connection.execute("DELETE FROM firewall_blocks WHERE id=?", (block_id,))
    return {"ok": True, "ip": row["ip"]}


def _router_settings(connection: sqlite3.Connection) -> dict[str, str]:
    rows = connection.execute(
        "SELECT key, value FROM settings WHERE key IN ('router_type','router_host','router_user','router_password')"
    ).fetchall()
    return {row["key"]: row["value"] for row in rows}


def _set_device_block(device_id: int, block: bool) -> dict:
    with get_connection() as connection:
        row = connection.execute("SELECT * FROM devices WHERE id=?", (device_id,)).fetchone()
        if not row:
            raise HTTPException(404, "Device not found")
        net = connection.execute("SELECT gateway FROM networks ORDER BY id DESC LIMIT 1").fetchone()
        rcfg = _router_settings(connection)
        gateway = net["gateway"] if net else None

    try:
        router_res = router_block_device(
            router_type=rcfg.get("router_type", "manual"),
            host=rcfg.get("router_host") or gateway or "",
            username=rcfg.get("router_user", ""),
            password=rcfg.get("router_password", ""),
            mac=row["mac"],
            ip=row["ip"],
            block=block,
        )
    except (ValueError, RuntimeError) as exc:
        raise HTTPException(502, str(exc)) from exc
    except Exception as exc:
        raise HTTPException(502, f"Gagal menghubungi router: {exc}") from exc

    with get_connection() as connection:
        connection.execute(
            "UPDATE devices SET blocked=?, trusted=CASE WHEN ?=1 THEN 0 ELSE trusted END WHERE id=?",
            (int(block), int(block), device_id),
        )
        connection.execute(
            "INSERT INTO device_history(device_id,event_type,new_value) VALUES(?,?,?)",
            (device_id, "DEVICE BLOCKED" if block else "DEVICE UNBLOCKED", router_res["mode"]),
        )
        updated = _hydrate_device(
            connection.execute("SELECT * FROM devices WHERE id=?", (device_id,)).fetchone()
        )
    return {
        "ok": True,
        "device": updated,
        "gateway": gateway,
        **router_res,
    }


@api.post("/devices/{device_id}/block")
def block_device(device_id: int):
    return _set_device_block(device_id, True)


@api.post("/devices/{device_id}/unblock")
def unblock_device(device_id: int):
    return _set_device_block(device_id, False)


@api.patch("/devices/{device_id}")
def update_device(device_id: int, payload: DeviceUpdate):
    with get_connection() as connection:
        row = connection.execute("SELECT * FROM devices WHERE id=?", (device_id,)).fetchone()
        if not row:
            raise HTTPException(404, "Device not found")
        if payload.custom_name is not None:
            name = payload.custom_name.strip() or None
            connection.execute("UPDATE devices SET custom_name=? WHERE id=?", (name, device_id))
        if payload.trusted is not None:
            connection.execute("UPDATE devices SET trusted=? WHERE id=?",
                               (int(payload.trusted), device_id))
            if payload.trusted:
                connection.execute("UPDATE devices SET blocked=0 WHERE id=?", (device_id,))
                connection.execute(
                    "UPDATE alerts SET acknowledged=1, acknowledged_at=CURRENT_TIMESTAMP "
                    "WHERE acknowledged=0 AND dedup_key LIKE ?",
                    (f"new-device:{row['mac']}:{row['ip'] if row['mac'] == UNKNOWN_MAC else ''}:%",),
                )
        if payload.blocked is not None:
            connection.execute(
                "UPDATE devices SET blocked=?, trusted=CASE WHEN ?=1 THEN 0 ELSE trusted END WHERE id=?",
                (int(payload.blocked), int(payload.blocked), device_id),
            )
        return _hydrate_device(connection.execute("SELECT * FROM devices WHERE id=?", (device_id,)).fetchone())


@api.delete("/devices/{device_id}")
def delete_device(device_id: int):
    with get_connection() as connection:
        connection.execute("DELETE FROM device_history WHERE device_id=?", (device_id,))
        if connection.execute("DELETE FROM devices WHERE id=?", (device_id,)).rowcount == 0:
            raise HTTPException(404, "Device not found")
    return {"ok": True}


@api.get("/devices/{device_id}/history")
def device_history(device_id: int):
    with get_connection() as connection:
        if not connection.execute("SELECT id FROM devices WHERE id=?", (device_id,)).fetchone():
            raise HTTPException(404, "Device not found")
        rows = connection.execute(
            "SELECT * FROM device_history WHERE device_id=? ORDER BY id DESC LIMIT 200",
            (device_id,),
        ).fetchall()
        return [dict(row) for row in rows]


def _validate_domain(raw_value: str) -> str:
    raw = raw_value.lower().strip().rstrip(".")
    parsed = urlparse(raw if "://" in raw else f"https://{raw}")
    domain = (parsed.hostname or "").rstrip(".")
    if not domain or len(domain) > 253 or any(char.isspace() for char in domain):
        raise HTTPException(422, "Enter a valid domain name")
    try:
        domain.encode("ascii")
    except UnicodeEncodeError:
        raise HTTPException(422, "Internationalized domains must use punycode")
    if domain == "localhost" or domain.endswith(".localhost"):
        raise HTTPException(422, "Local addresses cannot be monitored")
    try:
        address = ipaddress.ip_address(domain)
    except ValueError:
        if "." not in domain:
            raise HTTPException(422, "Enter a full domain name such as example.com")
        return domain
    if address.is_loopback or address.is_link_local or address.is_unspecified or address.is_multicast:
        raise HTTPException(422, "Local addresses cannot be monitored")
    return domain


@api.get("/websites")
def list_websites():
    with get_connection() as connection:
        return [dict(row) for row in connection.execute(
            "SELECT * FROM websites ORDER BY id"
        ).fetchall()]


@api.post("/websites")
def add_website(payload: WebsiteIn):
    domain = _validate_domain(payload.domain)
    with get_connection() as connection:
        try:
            cursor = connection.execute(
                "INSERT INTO websites(domain,monitoring_status) VALUES(?,?)",
                (domain, payload.monitoring_status),
            )
        except sqlite3.IntegrityError as exc:
            raise HTTPException(409, "Website already exists") from exc
        if cloud_sharing_enabled(connection, "website"):
            enqueue("website", {"domain": domain, "monitoring_status": payload.monitoring_status},
                    connection)
    return {"id": cursor.lastrowid, "domain": domain, "ok": True}


@api.patch("/websites/{website_id}")
def update_website(website_id: int, payload: WebsiteUpdate):
    with get_connection() as connection:
        if connection.execute("UPDATE websites SET monitoring_status=? WHERE id=?",
                              (payload.monitoring_status, website_id)).rowcount == 0:
            raise HTTPException(404, "Website not found")
    return {"ok": True}


@api.delete("/websites/{website_id}")
def delete_website(website_id: int):
    with get_connection() as connection:
        connection.execute("DELETE FROM website_findings WHERE website_id=?", (website_id,))
        connection.execute("DELETE FROM website_scan_history WHERE website_id=?", (website_id,))
        connection.execute(
            "DELETE FROM settings WHERE key IN (?,?)",
            (f"website_baseline_{website_id}", f"website_dns_baseline_{website_id}"),
        )
        if connection.execute("DELETE FROM websites WHERE id=?", (website_id,)).rowcount == 0:
            raise HTTPException(404, "Website not found")
    return {"ok": True}


@api.post("/websites/{website_id}/scan")
def scan_registered_website(website_id: int):
    with get_connection() as connection:
        row = connection.execute("SELECT * FROM websites WHERE id=?", (website_id,)).fetchone()
    if not row:
        raise HTTPException(404, "Website not found")
    # The scan can take tens of seconds, so no connection is held while it runs.
    result = scan_website(row["domain"])
    with get_connection() as connection:
        connection.execute(
            """UPDATE websites SET status=?,ssl_status=?,ssl_expires_at=?,ssl_grade=?,
               tls_version=?,ssl_cipher=?,ssl_issuer=?,http_status=?,
               response_time_ms=?,domain_expires_at=COALESCE(?,domain_expires_at),
               security_score=?,vulnerability_count=?,last_scan=?,last_error=? WHERE id=?""",
            (result["status"], result["ssl_status"], result["ssl_expires_at"],
             result.get("ssl_grade"), result.get("tls_version"), result.get("ssl_cipher"),
             result.get("ssl_issuer"), result["http_status"], result.get("response_time_ms"),
             result.get("domain_expires_at"), result["security_score"], result["vulnerability_count"],
             utc_now(), result["error"], website_id),
        )
        connection.execute(
            """INSERT INTO website_scan_history
               (website_id,status,http_status,response_time_ms,ssl_status,security_score,vulnerability_count)
               VALUES(?,?,?,?,?,?,?)""",
            (website_id, result["status"], result["http_status"], result.get("response_time_ms"),
             result["ssl_status"], result["security_score"], result["vulnerability_count"]),
        )
        previous_titles = {r["title"] for r in connection.execute(
            "SELECT title FROM website_findings WHERE website_id=?", (website_id,))}
        connection.execute("DELETE FROM website_findings WHERE website_id=?", (website_id,))
        for finding in result["findings"]:
            connection.execute(
                """INSERT INTO website_findings
                   (website_id,category,title,description,severity,recommendation,evidence)
                   VALUES(?,?,?,?,?,?,?)""",
                (website_id, finding["category"], finding["title"], finding["description"],
                 finding["severity"], finding["recommendation"], finding.get("evidence")),
            )
            if finding["severity"] == "High" and finding["title"] not in previous_titles:
                raise_alert(connection, "WEBSITE", "High", f"{row['domain']}: {finding['title']}",
                            finding["description"],
                            dedup_key=f"finding:{website_id}:{finding['title']}")
        if result["status"] == "DOWN" and row["status"] == "ONLINE":
            raise_alert(connection, "WEBSITE", "High", f"{row['domain']} is down",
                        result["error"] or "The website did not respond.",
                        dedup_key=f"down:{website_id}")
        if result.get("content_fingerprint"):
            change = compare_baseline(connection, website_id, result["content_fingerprint"])
            if change["changed"]:
                raise_alert(
                    connection, "WEBSITE", "Medium", "Website content changed",
                    f"{row['domain']} homepage differs from the last scan. Check that the change "
                    "was made by you (defacement or injected scripts look like this too).",
                    dedup_key=f"content:{website_id}:{result['content_fingerprint'][:16]}",
                )
        dns_fp = result.get("dns_fingerprint")
        if dns_fp:
            dns_key = f"website_dns_baseline_{website_id}"
            prev_dns = connection.execute("SELECT value FROM settings WHERE key=?", (dns_key,)).fetchone()
            if prev_dns is None:
                connection.execute("INSERT INTO settings(key,value) VALUES(?,?)", (dns_key, dns_fp))
            elif prev_dns["value"] != dns_fp:
                connection.execute("UPDATE settings SET value=? WHERE key=?", (dns_fp, dns_key))
                raise_alert(
                    connection, "WEBSITE", "High", "DNS records changed",
                    f"{row['domain']} A/AAAA/NS/MX records changed since the previous scan. "
                    "Verify this change at your DNS registrar to rule out DNS hijacking.",
                    dedup_key=f"dns-change:{website_id}:{dns_fp[:16]}",
                )
    return result


@api.get("/websites/{website_id}/history")
def website_scan_history(website_id: int, limit: int = Query(30, ge=1, le=200)):
    with get_connection() as connection:
        if not connection.execute("SELECT id FROM websites WHERE id=?", (website_id,)).fetchone():
            raise HTTPException(404, "Website not found")
        rows = connection.execute(
            "SELECT * FROM website_scan_history WHERE website_id=? ORDER BY id DESC LIMIT ?",
            (website_id, limit),
        ).fetchall()
    return [dict(row) for row in rows]


@api.get("/websites/{website_id}/findings")
def website_findings(website_id: int):
    with get_connection() as connection:
        rows = connection.execute(
            """SELECT * FROM website_findings WHERE website_id=?
               ORDER BY CASE severity WHEN 'High' THEN 0 WHEN 'Medium' THEN 1
                        WHEN 'Low' THEN 2 ELSE 3 END, id""",
            (website_id,),
        ).fetchall()
        return [dict(row) for row in rows]


@api.get("/websites/{website_id}/dns")
def website_dns(website_id: int):
    with get_connection() as connection:
        row = connection.execute("SELECT domain FROM websites WHERE id=?", (website_id,)).fetchone()
    if not row:
        raise HTTPException(404, "Website not found")
    from scanners.dns_scanner import inspect_dns
    return inspect_dns(row["domain"])


@api.get("/websites/{website_id}/subdomains")
def website_subdomains(website_id: int):
    with get_connection() as connection:
        row = connection.execute("SELECT domain FROM websites WHERE id=?", (website_id,)).fetchone()
    if not row:
        raise HTTPException(404, "Website not found")
    subs = discover_subdomains(row["domain"])
    return {"domain": row["domain"], "subdomains": subs, "count": len(subs)}


@api.post("/websites/{website_id}/scan-webshells")
def scan_website_webshells(website_id: int, payload: WebshellScanIn):
    with get_connection() as connection:
        site = connection.execute("SELECT * FROM websites WHERE id=?", (website_id,)).fetchone()
        if not site:
            raise HTTPException(404, "Website not found")
        prev_hashes = {
            r["file_path"]: r["sha256"]
            for r in connection.execute(
                "SELECT file_path, sha256 FROM website_file_hashes WHERE website_id=?",
                (website_id,),
            ).fetchall()
        }

    try:
        result = scan_remote_webshells(
            protocol=payload.protocol,
            host=payload.host.strip(),
            port=payload.port,
            username=payload.username.strip(),
            password=payload.password,
            root_path=payload.root_path.strip() or "/public_html",
        )
    except RuntimeError as exc:
        raise HTTPException(503, str(exc)) from exc
    except Exception as exc:
        raise HTTPException(502, f"Gagal memindai file PHP via {payload.protocol.upper()}: {exc}") from exc

    new_files: list[str] = []
    modified_files: list[str] = []
    with get_connection() as connection:
        for f in result["files"]:
            path = f["path"]
            sha = f["sha256"]
            if prev_hashes:
                if path not in prev_hashes:
                    new_files.append(path)
                elif prev_hashes[path] != sha:
                    modified_files.append(path)
            connection.execute(
                """INSERT INTO website_file_hashes(website_id,file_path,sha256,last_seen)
                   VALUES(?,?,?,CURRENT_TIMESTAMP)
                   ON CONFLICT(website_id,file_path)
                   DO UPDATE SET sha256=excluded.sha256, last_seen=CURRENT_TIMESTAMP""",
                (website_id, path, sha),
            )
        for hit in result["suspicious"]:
            raise_alert(
                connection,
                "WEBSITE",
                "High",
                f"{site['domain']}: Indikasi webshell/backdoor PHP",
                f"{hit['path']} — {hit['reason']}",
                dedup_key=f"webshell:{website_id}:{hit['path']}",
            )
    return {
        "domain": site["domain"],
        "scanned_count": result["scanned_count"],
        "suspicious_count": result["suspicious_count"],
        "suspicious": result["suspicious"],
        "new_files": new_files,
        "modified_files": modified_files,
        "baseline_initialized": not bool(prev_hashes),
    }


@api.get("/websites/{website_id}/fix-bundle")
def website_fix_bundle(website_id: int, target: FixTarget = "htaccess"):
    with get_connection() as connection:
        site = connection.execute("SELECT * FROM websites WHERE id=?", (website_id,)).fetchone()
        if not site:
            raise HTTPException(404, "Website not found")
        rows = connection.execute(
            "SELECT * FROM website_findings WHERE website_id=? ORDER BY id", (website_id,)
        ).fetchall()
    return generate_fix_bundle(site["domain"], [dict(r) for r in rows], target=target)


@api.get("/websites/{website_id}/fix-bundle/download")
def download_website_fix_bundle(website_id: int, target: FixTarget = "htaccess"):
    bundle = website_fix_bundle(website_id, target=target)
    return Response(
        content=bundle["content"],
        media_type="text/plain; charset=utf-8",
        headers={"Content-Disposition": f'attachment; filename="{bundle["filename"]}"'},
    )


@api.post("/websites/{website_id}/apply-fix")
def apply_website_fix(website_id: int, payload: ApplyFixIn):
    with get_connection() as connection:
        site = connection.execute("SELECT * FROM websites WHERE id=?", (website_id,)).fetchone()
        if not site:
            raise HTTPException(404, "Website not found")
        rows = connection.execute(
            "SELECT * FROM website_findings WHERE website_id=? ORDER BY id", (website_id,)
        ).fetchall()
    score_before = site["security_score"]
    bundle = generate_fix_bundle(site["domain"], [dict(r) for r in rows], target="htaccess")
    if not bundle["applied_rules"]:
        raise HTTPException(409, "Tidak ada temuan header/.htaccess yang perlu diterapkan pada website ini")

    try:
        backup_path, original = apply_htaccess_remote(
            domain=site["domain"],
            protocol=payload.protocol,
            host=payload.host.strip(),
            port=payload.port,
            username=payload.username.strip(),
            password=payload.password,
            remote_path=payload.remote_path.strip(),
            block=bundle["content"],
        )
    except RuntimeError as exc:
        raise HTTPException(503, str(exc)) from exc
    except Exception as exc:
        raise HTTPException(502, f"Gagal terhubung atau menulis ke server: {exc}") from exc

    verification = scan_registered_website(website_id)
    rolled_back = False
    broken = verification["status"] == "DOWN" or (verification.get("http_status") or 0) >= 500
    if broken and payload.auto_rollback:
        try:
            restore_htaccess_remote(
                protocol=payload.protocol,
                host=payload.host.strip(),
                port=payload.port,
                username=payload.username.strip(),
                password=payload.password,
                remote_path=payload.remote_path.strip(),
                original_content=original,
            )
            rolled_back = True
            verification = scan_registered_website(website_id)
        except Exception as exc:
            log.exception("Auto-rollback failed for %s: %s", site["domain"], exc)

    with get_connection() as connection:
        connection.execute(
            """INSERT INTO remediation_plans
               (website_id,finding_title,change_plan,status,backup_path,applied_at,verified_at,rolled_back_at)
               VALUES(?,?,?,?,?,CURRENT_TIMESTAMP,?,?)""",
            (
                website_id,
                f"Auto-Fix .htaccess ({len(bundle['applied_rules'])} aturan)",
                ", ".join(bundle["applied_rules"]),
                "REJECTED" if rolled_back else "VERIFIED",
                str(backup_path),
                None if rolled_back else utc_now(),
                utc_now() if rolled_back else None,
            ),
        )

    return {
        "ok": not rolled_back,
        "rolled_back": rolled_back,
        "backup_path": str(backup_path),
        "applied_rules": bundle["applied_rules"],
        "score_before": score_before,
        "score_after": verification.get("security_score"),
        "http_status": verification.get("http_status"),
        "remaining_findings": verification.get("vulnerability_count"),
    }


@api.get("/alerts")
def list_alerts(status: Literal["all", "open"] = "all", limit: int = Query(200, le=1000)):
    where = "WHERE acknowledged=0" if status == "open" else ""
    with get_connection() as connection:
        return [dict(row) for row in connection.execute(
            f"SELECT * FROM alerts {where} ORDER BY id DESC LIMIT ?", (limit,)
        ).fetchall()]


@api.post("/alerts/{alert_id}/acknowledge")
def acknowledge_alert(alert_id: int):
    with get_connection() as connection:
        result = connection.execute(
            "UPDATE alerts SET acknowledged=1, acknowledged_at=CURRENT_TIMESTAMP WHERE id=?",
            (alert_id,),
        )
        if result.rowcount == 0:
            raise HTTPException(404, "Alert not found")
    return {"ok": True}


@api.post("/alerts/acknowledge-all")
def acknowledge_all_alerts():
    with get_connection() as connection:
        count = connection.execute(
            "UPDATE alerts SET acknowledged=1, acknowledged_at=CURRENT_TIMESTAMP WHERE acknowledged=0"
        ).rowcount
    return {"acknowledged": count}


@api.get("/networks/history")
def network_history():
    with get_connection() as connection:
        rows = connection.execute(
            "SELECT * FROM network_history ORDER BY id DESC LIMIT 200"
        ).fetchall()
        return [dict(row) for row in rows]


BOOL_SETTINGS = {
    "cloud_sync_enabled",
    "cloud_device_sharing",
    "monitoring_enabled",
    "notifications_enabled",
    "port_scan_enabled",
    "weekly_digest_enabled",
    "soar_auto_incident_high",
    "soar_auto_firewall_c2",
    "telegram_bot_enabled",
}
INT_SETTINGS = {
    "offline_after_minutes": (1, 1440),
    "website_scan_minutes": (1, 1440),
    "retention_days": (1, 3650),
}
ENUM_SETTINGS = {
    "notify_min_severity": {"Info", "Low", "Medium", "High"},
    "router_type": {"manual", "mikrotik", "openwrt"},
}
STRING_SETTINGS = {
    "telegram_bot_token",
    "telegram_chat_id",
    "webhook_url",
    "llm_api_url",
    "llm_model",
    "llm_api_key",
    "router_host",
    "router_user",
    "router_password",
    "abuseipdb_api_key",
}
SECRET_SETTINGS = {"telegram_bot_token", "llm_api_key", "router_password", "abuseipdb_api_key"}
SETTING_KEYS = BOOL_SETTINGS | set(INT_SETTINGS) | set(ENUM_SETTINGS) | STRING_SETTINGS


@api.get("/settings")
def list_settings():
    with get_connection() as connection:
        rows = connection.execute("SELECT key,value FROM settings").fetchall()
    stored = {row["key"]: row["value"] for row in rows if row["key"] in SETTING_KEYS}
    tg_token = stored.get("telegram_bot_token") or os.getenv("AI_SECURITY_TELEGRAM_TOKEN") or ""
    tg_chat = stored.get("telegram_chat_id") or os.getenv("AI_SECURITY_TELEGRAM_CHAT_ID") or ""
    webhook = stored.get("webhook_url") or os.getenv("AI_SECURITY_WEBHOOK_URL") or ""
    llm_key = stored.get("llm_api_key") or os.getenv("AI_SECURITY_LLM_API_KEY") or os.getenv("OPENAI_API_KEY") or ""
    return {
        "monitoring_enabled": stored.get("monitoring_enabled", "true"),
        "notifications_enabled": stored.get("notifications_enabled", "true"),
        "port_scan_enabled": stored.get("port_scan_enabled", "false"),
        "weekly_digest_enabled": stored.get("weekly_digest_enabled", "false"),
        "soar_auto_incident_high": stored.get("soar_auto_incident_high", "false"),
        "soar_auto_firewall_c2": stored.get("soar_auto_firewall_c2", "false"),
        "telegram_bot_enabled": stored.get("telegram_bot_enabled", "false"),
        "cloud_sync_enabled": stored.get("cloud_sync_enabled", "false"),
        "cloud_device_sharing": stored.get("cloud_device_sharing", "false"),
        "cloud_configured": cloud_configured(),
        "notify_min_severity": stored.get("notify_min_severity") or os.getenv("AI_SECURITY_NOTIFY_MIN", "Medium"),
        "telegram_configured": bool(tg_token and tg_chat),
        "telegram_chat_id": tg_chat,
        "webhook_configured": bool(webhook),
        "webhook_url": webhook,
        "llm_configured": bool(llm_key),
        "llm_api_url": stored.get("llm_api_url") or os.getenv("AI_SECURITY_LLM_API_URL", "https://api.openai.com/v1/chat/completions"),
        "llm_model": stored.get("llm_model") or os.getenv("AI_SECURITY_LLM_MODEL", "gpt-4o-mini"),
        "router_type": stored.get("router_type", "manual"),
        "router_host": stored.get("router_host", ""),
        "router_user": stored.get("router_user", ""),
        "router_configured": bool(
            stored.get("router_type", "manual") != "manual"
            and stored.get("router_host")
            and stored.get("router_user")
            and stored.get("router_password")
        ),
        "offline_after_minutes": int(stored.get("offline_after_minutes") or OFFLINE_AFTER_MINUTES),
        "website_scan_minutes": int(stored.get("website_scan_minutes") or WEBSITE_SCAN_MINUTES),
        "retention_days": int(stored.get("retention_days") or RETENTION_DAYS),
    }


@api.put("/settings/{key}")
def set_setting(key: str, payload: SettingIn):
    if key not in SETTING_KEYS:
        raise HTTPException(404, "Unsupported setting")
    raw = payload.value.strip()
    if key in BOOL_SETTINGS:
        value = raw.lower()
        if value not in {"true", "false"}:
            raise HTTPException(422, "Value must be 'true' or 'false'")
    elif key in INT_SETTINGS:
        low, high = INT_SETTINGS[key]
        try:
            num = int(raw)
        except ValueError as exc:
            raise HTTPException(422, f"Value must be an integer between {low} and {high}") from exc
        if not (low <= num <= high):
            raise HTTPException(422, f"Value must be between {low} and {high}")
        value = str(num)
    elif key in ENUM_SETTINGS:
        allowed = ENUM_SETTINGS[key]
        matched = next((opt for opt in allowed if opt.lower() == raw.lower()), None)
        if not matched:
            raise HTTPException(422, f"Value must be one of: {', '.join(sorted(allowed))}")
        value = matched
    else:
        if key in {"webhook_url", "llm_api_url"} and raw and not raw.startswith(("https://", "http://")):
            raise HTTPException(422, "URL must start with https:// or http://")
        value = raw

    with get_connection() as connection:
        if value == "" and key in STRING_SETTINGS:
            connection.execute("DELETE FROM settings WHERE key=?", (key,))
        else:
            connection.execute(
                "INSERT INTO settings(key,value) VALUES(?,?) "
                "ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                (key, value),
            )
    return {"key": key, "value": "***" if key in SECRET_SETTINGS and value else value}


@api.post("/notifications/test")
def test_notifications():
    with get_connection() as connection:
        rows = connection.execute(
            "SELECT key, value FROM settings WHERE key IN ('telegram_bot_token','telegram_chat_id','webhook_url')"
        ).fetchall()
    cfg = {row["key"]: row["value"] for row in rows}
    title = "AI Network Security (Tes)"
    message = "Notifikasi uji coba dari dashboard AI Network Security berhasil dikirim."
    desktop_ok = show_desktop_notification(title, message)
    tg_token = cfg.get("telegram_bot_token") or os.getenv("AI_SECURITY_TELEGRAM_TOKEN")
    tg_chat = cfg.get("telegram_chat_id") or os.getenv("AI_SECURITY_TELEGRAM_CHAT_ID")
    telegram_ok = send_telegram(title, message, "Info", token=tg_token, chat_id=tg_chat) if (tg_token and tg_chat) else None
    webhook = cfg.get("webhook_url") or os.getenv("AI_SECURITY_WEBHOOK_URL")
    webhook_ok = send_webhook(title, message, "Info", webhook_url=webhook) if webhook else None
    return {"desktop": desktop_ok, "telegram": telegram_ok, "webhook": webhook_ok}


@api.post("/ai/remediation-draft")
def ai_remediation_draft(payload: AiFindingIn):
    with get_connection() as connection:
        finding = connection.execute(
            """SELECT f.*, w.domain FROM website_findings f
               JOIN websites w ON w.id = f.website_id
               WHERE f.id=?""",
            (payload.finding_id,),
        ).fetchone()
        if not finding:
            raise HTTPException(404, "Finding not found")
        llm_cfg = _llm_config(connection)
    return draft_remediation(dict(finding), finding["domain"], llm_cfg=llm_cfg)


@api.post("/ai/explain-alert")
def ai_explain_alert(payload: AiAlertIn):
    with get_connection() as connection:
        alert = connection.execute("SELECT * FROM alerts WHERE id=?", (payload.alert_id,)).fetchone()
        if not alert:
            raise HTTPException(404, "Alert not found")
        llm_cfg = _llm_config(connection)
    return explain_alert(dict(alert), llm_cfg=llm_cfg)


@api.get("/ai/summary")
def ai_posture_summary():
    ov = overview()
    with get_connection() as connection:
        devices = [_hydrate_device(r) for r in connection.execute("SELECT * FROM devices").fetchall()]
        websites = [dict(r) for r in connection.execute("SELECT * FROM websites").fetchall()]
        alerts = [dict(r) for r in connection.execute("SELECT * FROM alerts ORDER BY id DESC LIMIT 100").fetchall()]
        llm_cfg = _llm_config(connection)
    return analyze_security_posture(ov, devices, websites, alerts, llm_cfg=llm_cfg)


AUTOSTART_TASK = "AINetworkSecurityAgent"


@api.get("/system/autostart")
def get_autostart_status():
    if sys.platform != "win32":
        return {"supported": False, "enabled": False}
    result = subprocess.run(
        ["schtasks.exe", "/Query", "/TN", AUTOSTART_TASK],
        capture_output=True,
        text=True,
        creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
    )
    return {"supported": True, "enabled": result.returncode == 0}


@api.post("/system/autostart")
def set_autostart_status(payload: AutostartIn):
    if sys.platform != "win32":
        raise HTTPException(400, "Auto-start Task Scheduler is only supported on Windows")
    root = Path(__file__).resolve().parent.parent
    if payload.enabled:
        task_cmd = f'cmd.exe /c cd /d "{root}" && "{sys.executable}" -m agent.main --interval 30'
        cmd = ["schtasks.exe", "/Create", "/F", "/TN", AUTOSTART_TASK, "/SC", "ONLOGON", "/TR", task_cmd]
    else:
        cmd = ["schtasks.exe", "/Delete", "/F", "/TN", AUTOSTART_TASK]
    result = subprocess.run(
        cmd,
        capture_output=True,
        text=True,
        creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
    )
    if result.returncode != 0 and payload.enabled:
        raise HTTPException(500, result.stderr.strip() or "Failed to configure Windows Task Scheduler")
    return {"supported": True, "enabled": payload.enabled}


@api.post("/cloud/sync")
def run_cloud_sync():
    try:
        return sync_pending()
    except RuntimeError as exc:
        raise HTTPException(503, str(exc))
    except requests.RequestException as exc:
        raise HTTPException(502, f"Cloud sync failed: {exc}")


@api.post("/maintenance/backup")
def create_backup():
    return {"backup_path": str(backup_database())}


@api.post("/maintenance/purge")
def purge(days: int = Query(RETENTION_DAYS, ge=1, le=3650)):
    return purge_old_data(days)


# Remediation is tracked, not applied: changes are made by the site owner, then verified by rescan.
@api.post("/remediation/plans")
def create_remediation_plan(payload: RemediationIn):
    with get_connection() as connection:
        finding = connection.execute(
            "SELECT id, website_id, title FROM website_findings WHERE id=?", (payload.finding_id,)
        ).fetchone()
        if not finding:
            raise HTTPException(404, "Finding not found")
        cursor = connection.execute(
            "INSERT INTO remediation_plans(finding_id,website_id,finding_title,change_plan) "
            "VALUES(?,?,?,?)",
            (finding["id"], finding["website_id"], finding["title"], payload.change_plan),
        )
        return {"id": cursor.lastrowid, "status": "PROPOSED"}


@api.get("/remediation/plans")
def list_remediation_plans():
    with get_connection() as connection:
        rows = connection.execute("SELECT * FROM remediation_plans ORDER BY id DESC").fetchall()
        return [dict(row) for row in rows]


def _plan(connection: sqlite3.Connection, plan_id: int) -> sqlite3.Row:
    row = connection.execute("SELECT * FROM remediation_plans WHERE id=?", (plan_id,)).fetchone()
    if not row:
        raise HTTPException(404, "Remediation plan not found")
    return row


@api.post("/remediation/plans/{plan_id}/approve")
def approve_remediation_plan(plan_id: int):
    with get_connection() as connection:
        if _plan(connection, plan_id)["status"] != "PROPOSED":
            raise HTTPException(409, "Only proposed plans can be approved")
        connection.execute(
            "UPDATE remediation_plans SET status='APPROVED',approved_at=CURRENT_TIMESTAMP WHERE id=?",
            (plan_id,),
        )
    return {"status": "APPROVED"}


@api.post("/remediation/plans/{plan_id}/reject")
def reject_remediation_plan(plan_id: int):
    with get_connection() as connection:
        _plan(connection, plan_id)
        connection.execute("UPDATE remediation_plans SET status='REJECTED' WHERE id=?", (plan_id,))
    return {"status": "REJECTED"}


@api.post("/remediation/plans/{plan_id}/verify")
def verify_remediation_plan(plan_id: int):
    with get_connection() as connection:
        plan = _plan(connection, plan_id)
    if plan["status"] != "APPROVED":
        raise HTTPException(409, "Plan must be approved before verification")
    if not plan["website_id"]:
        raise HTTPException(409, "Plan is not linked to a website")
    result = scan_registered_website(plan["website_id"])
    if any(f["title"] == plan["finding_title"] for f in result["findings"]):
        raise HTTPException(409, "Finding is still present after rescan")
    with get_connection() as connection:
        connection.execute(
            "UPDATE remediation_plans SET status='VERIFIED',verified_at=CURRENT_TIMESTAMP WHERE id=?",
            (plan_id,),
        )
    return {"status": "VERIFIED"}


def _rows_response(rows: list[dict], format: str, name: str, title: str, columns: list[str]):
    if format == "json":
        return rows
    if format == "csv":
        output = io.StringIO()
        writer = csv.DictWriter(output, fieldnames=columns, extrasaction="ignore")
        writer.writeheader()
        writer.writerows(rows)
        return Response(
            content=output.getvalue(),
            media_type="text/csv",
            headers={"Content-Disposition": f'attachment; filename="{name}.csv"'},
        )
    if format == "pdf":
        try:
            from reportlab.lib.pagesizes import A4, landscape
            from reportlab.pdfgen import canvas
        except ImportError:
            raise HTTPException(503, "PDF reporting dependency is not installed")
        output = io.BytesIO()
        width, height = landscape(A4)
        pdf = canvas.Canvas(output, pagesize=(width, height))
        pdf.setTitle(title)

        def header(y: float) -> float:
            pdf.setFont("Helvetica-Bold", 9)
            pdf.drawString(30, y, " | ".join(columns))
            pdf.setFont("Helvetica", 8)
            return y - 14

        pdf.setFont("Helvetica-Bold", 14)
        pdf.drawString(30, height - 40, title)
        pdf.setFont("Helvetica", 9)
        pdf.drawString(30, height - 56, f"Generated {utc_now()} UTC, {len(rows)} rows")
        y = header(height - 80)
        for row in rows:
            pdf.drawString(30, y, " | ".join(str(row.get(c) or "-") for c in columns)[:180])
            y -= 12
            if y < 30:
                pdf.showPage()
                y = header(height - 40)
        pdf.save()
        return Response(
            content=output.getvalue(),
            media_type="application/pdf",
            headers={"Content-Disposition": f'attachment; filename="{name}.pdf"'},
        )
    raise HTTPException(404, "Unsupported report format")


@api.get("/reports/network.{format}")
def network_report(format: str):
    columns = ["custom_name", "hostname", "ip", "mac", "device_type", "status", "trusted",
               "ssid", "first_seen", "last_seen"]
    with get_connection() as connection:
        rows = [dict(r) for r in connection.execute(
            f"SELECT {','.join(columns)} FROM devices ORDER BY last_seen DESC")]
    return _rows_response(rows, format, "network-report", "Network Device Report", columns)


@api.get("/reports/websites.{format}")
def websites_report(format: str):
    columns = ["domain", "status", "ssl_status", "ssl_expires_at", "security_score",
               "severity", "title", "recommendation"]
    with get_connection() as connection:
        rows = [dict(r) for r in connection.execute(
            """SELECT w.domain, w.status, w.ssl_status, w.ssl_expires_at, w.security_score,
                      f.severity, f.title, f.recommendation
               FROM websites w LEFT JOIN website_findings f ON f.website_id = w.id
               ORDER BY w.domain, f.id""")]
    return _rows_response(rows, format, "website-report", "Website Security Report", columns)


@api.get("/reports/alerts.{format}")
def alerts_report(format: str):
    columns = ["created_at", "severity", "category", "title", "message", "acknowledged"]
    with get_connection() as connection:
        rows = [dict(r) for r in connection.execute(
            f"SELECT {','.join(columns)} FROM alerts ORDER BY id DESC LIMIT 1000")]
    return _rows_response(rows, format, "alerts-report", "Security Alerts Report", columns)


@api.post("/reports/send-digest")
def send_weekly_digest():
    ov = overview()
    with get_connection() as connection:
        rows = connection.execute(
            "SELECT key, value FROM settings WHERE key IN ('telegram_bot_token','telegram_chat_id','webhook_url')"
        ).fetchall()
        websites = connection.execute(
            "SELECT domain, status, security_score, vulnerability_count FROM websites ORDER BY domain"
        ).fetchall()
    cfg = {r["key"]: r["value"] for r in rows}
    site_lines = [
        f"- {w['domain']}: {w['status']} | Skor {w['security_score'] if w['security_score'] is not None else '-'}/100 ({w['vulnerability_count']} temuan)"
        for w in websites
    ]
    body = (
        f"Ringkasan Keamanan ({utc_now()} UTC)\n"
        f"Perangkat aktif: {ov['online_devices']}/{ov['total_devices']} (belum dikenal: {ov['unknown_devices']})\n"
        f"Peringatan terbuka: {ov['open_alerts']} (High: {ov['high_alerts']})\n"
        f"Website online: {ov['websites_online']}/{ov['total_websites']} (skor rata-rata: {ov['average_security_score'] or '-'}/100)\n"
        + ("\nWebsite:\n" + "\n".join(site_lines) if site_lines else "")
    )
    tg_token = cfg.get("telegram_bot_token") or os.getenv("AI_SECURITY_TELEGRAM_TOKEN")
    tg_chat = cfg.get("telegram_chat_id") or os.getenv("AI_SECURITY_TELEGRAM_CHAT_ID")
    webhook = cfg.get("webhook_url") or os.getenv("AI_SECURITY_WEBHOOK_URL")
    telegram_ok = send_telegram("Rekap Mingguan AI Network Security", body, "Info", token=tg_token, chat_id=tg_chat) if (tg_token and tg_chat) else None
    webhook_ok = send_webhook("Rekap Mingguan AI Network Security", body, "Info", webhook_url=webhook) if webhook else None
    return {"ok": True, "telegram": telegram_ok, "webhook": webhook_ok, "digest": body}


@api.get("/reports/executive.pdf")
def executive_pdf_report():
    try:
        from reportlab.lib import colors
        from reportlab.lib.pagesizes import A4
        from reportlab.pdfgen import canvas
    except ImportError:
        raise HTTPException(503, "PDF reporting dependency is not installed")

    ov = overview()
    with get_connection() as connection:
        websites = [dict(r) for r in connection.execute("SELECT * FROM websites ORDER BY domain").fetchall()]
        top_findings = [dict(r) for r in connection.execute(
            """SELECT w.domain, f.severity, f.category, f.title, f.recommendation
               FROM website_findings f JOIN websites w ON w.id = f.website_id
               ORDER BY CASE f.severity WHEN 'High' THEN 0 WHEN 'Medium' THEN 1 ELSE 2 END, f.id
               LIMIT 25"""
        ).fetchall()]
        open_alerts = [dict(r) for r in connection.execute(
            "SELECT severity, category, title, created_at FROM alerts WHERE acknowledged=0 ORDER BY id DESC LIMIT 15"
        ).fetchall()]

    output = io.BytesIO()
    width, height = A4
    pdf = canvas.Canvas(output, pagesize=A4)
    pdf.setTitle("AI Network Security - Executive Report")

    # Header bar
    pdf.setFillColor(colors.HexColor("#0b121b"))
    pdf.rect(0, height - 82, width, 82, fill=1, stroke=0)
    pdf.setFillColor(colors.white)
    pdf.setFont("Helvetica-Bold", 16)
    pdf.drawString(36, height - 38, "AI Network Security - Laporan Eksekutif")
    pdf.setFont("Helvetica", 9)
    pdf.setFillColor(colors.HexColor("#9fb0c3"))
    pdf.drawString(36, height - 58, f"Dibuat: {utc_now()} UTC | Status Agent: {ov['agent_status']}")

    y = height - 110
    # KPI strip
    kpis = [
        ("Perangkat Aktif", f"{ov['online_devices']} / {ov['total_devices']}"),
        ("Belum Dikenal", str(ov["unknown_devices"])),
        ("Skor Rata-rata Web", f"{ov['average_security_score'] or '-'}/100"),
        ("Alert Terbuka", f"{ov['open_alerts']} (High: {ov['high_alerts']})"),
    ]
    box_w = (width - 72 - 24) / 4
    for idx, (label, val) in enumerate(kpis):
        x = 36 + idx * (box_w + 8)
        pdf.setFillColor(colors.HexColor("#f4f6f9"))
        pdf.setStrokeColor(colors.HexColor("#cfd8e3"))
        pdf.roundRect(x, y - 44, box_w, 44, 4, fill=1, stroke=1)
        pdf.setFillColor(colors.HexColor("#47586e"))
        pdf.setFont("Helvetica", 8)
        pdf.drawString(x + 8, y - 16, label)
        pdf.setFillColor(colors.HexColor("#101824"))
        pdf.setFont("Helvetica-Bold", 12)
        pdf.drawString(x + 8, y - 34, val)

    y -= 68

    def section(title: str) -> None:
        nonlocal y
        if y < 90:
            pdf.showPage()
            y = height - 50
        pdf.setFillColor(colors.HexColor("#0f6e66"))
        pdf.setFont("Helvetica-Bold", 11)
        pdf.drawString(36, y, title)
        pdf.setStrokeColor(colors.HexColor("#cfd8e3"))
        pdf.line(36, y - 4, width - 36, y - 4)
        y -= 18
        pdf.setFillColor(colors.HexColor("#101824"))
        pdf.setFont("Helvetica", 8.5)

    section("1. Ringkasan Website Dipantau")
    if not websites:
        pdf.drawString(36, y, "Belum ada website yang dipantau.")
        y -= 14
    else:
        for w in websites:
            if y < 50:
                pdf.showPage()
                y = height - 50
                pdf.setFont("Helvetica", 8.5)
            lat = f"{w['response_time_ms']}ms" if w.get("response_time_ms") is not None else "-"
            line = (
                f"{w['domain']} | {w['status']} | TLS: {w['ssl_status']} | "
                f"Skor: {w['security_score'] if w['security_score'] is not None else '-'}/100 | "
                f"Respon: {lat} | Temuan: {w['vulnerability_count']}"
            )
            pdf.drawString(36, y, line[:105])
            y -= 13

    y -= 8
    section("2. Temuan Website Prioritas")
    if not top_findings:
        pdf.drawString(36, y, "Tidak ada temuan website terbuka.")
        y -= 14
    else:
        for f in top_findings:
            if y < 50:
                pdf.showPage()
                y = height - 50
                pdf.setFont("Helvetica", 8.5)
            line = f"[{f['severity'].upper()}] {f['domain']} - {f['title']} ({f['category']})"
            pdf.drawString(36, y, line[:105])
            y -= 13

    y -= 8
    section("3. Peringatan Keamanan Terbuka")
    if not open_alerts:
        pdf.drawString(36, y, "Tidak ada peringatan terbuka.")
        y -= 14
    else:
        for a in open_alerts:
            if y < 50:
                pdf.showPage()
                y = height - 50
                pdf.setFont("Helvetica", 8.5)
            line = f"[{a['severity'].upper()}] {a['title']} ({a['created_at']})"
            pdf.drawString(36, y, line[:105])
            y -= 13

    pdf.save()
    return Response(
        content=output.getvalue(),
        media_type="application/pdf",
        headers={"Content-Disposition": 'attachment; filename="executive-security-report.pdf"'},
    )


@api.get("/host/audit")
def host_security_audit():
    return run_host_audit()


@api.get("/incidents")
def list_incidents():
    with get_connection() as connection:
        rows = connection.execute("SELECT * FROM incidents ORDER BY id DESC LIMIT 100").fetchall()
    result = []
    for r in rows:
        item = dict(r)
        try:
            item["alert_ids"] = json.loads(item.get("alert_ids") or "[]")
        except json.JSONDecodeError:
            item["alert_ids"] = []
        result.append(item)
    return result


@api.post("/incidents")
def create_incident(payload: IncidentIn, request: Request):
    actor = getattr(request.state, "actor", "local")
    with get_connection() as connection:
        cursor = connection.execute(
            """INSERT INTO incidents(title,severity,status,summary,notes,alert_ids,created_by)
               VALUES(?,?,?,?,?,?,?)""",
            (payload.title.strip(), payload.severity, "OPEN", payload.summary.strip(),
             payload.notes.strip(), json.dumps(payload.alert_ids), actor),
        )
        inc_id = cursor.lastrowid
        record_audit(connection, actor, "INCIDENT_CREATE", f"incident:{inc_id}", payload.title.strip())
        row = connection.execute("SELECT * FROM incidents WHERE id=?", (inc_id,)).fetchone()
    publish_event("incident", f"Incident baru #{inc_id}: {payload.title.strip()}", severity=payload.severity)
    item = dict(row)
    item["alert_ids"] = payload.alert_ids
    return item


@api.patch("/incidents/{incident_id}")
def update_incident(incident_id: int, payload: IncidentUpdateIn, request: Request):
    actor = getattr(request.state, "actor", "local")
    with get_connection() as connection:
        existing = connection.execute("SELECT * FROM incidents WHERE id=?", (incident_id,)).fetchone()
        if not existing:
            raise HTTPException(404, "Incident not found")
        next_status = payload.status or existing["status"]
        next_sev = payload.severity or existing["severity"]
        next_notes = payload.notes if payload.notes is not None else existing["notes"]
        resolved_at = utc_now() if next_status == "RESOLVED" and not existing["resolved_at"] else existing["resolved_at"]
        connection.execute(
            """UPDATE incidents SET status=?, severity=?, notes=?, updated_at=CURRENT_TIMESTAMP,
               resolved_at=? WHERE id=?""",
            (next_status, next_sev, next_notes, resolved_at, incident_id),
        )
        record_audit(connection, actor, "INCIDENT_UPDATE", f"incident:{incident_id}", f"status={next_status}")
        row = connection.execute("SELECT * FROM incidents WHERE id=?", (incident_id,)).fetchone()
    publish_event("incident", f"Incident #{incident_id} -> {next_status}", severity=next_sev)
    item = dict(row)
    item["alert_ids"] = json.loads(item.get("alert_ids") or "[]")
    return item


@api.get("/incidents/{incident_id}/export")
def export_incident_forensics(incident_id: int):
    with get_connection() as connection:
        inc = connection.execute("SELECT * FROM incidents WHERE id=?", (incident_id,)).fetchone()
        if not inc:
            raise HTTPException(404, "Incident not found")
        alert_ids = json.loads(inc["alert_ids"] or "[]")
        linked_alerts = []
        if alert_ids:
            placeholders = ",".join("?" for _ in alert_ids)
            linked_alerts = [
                dict(r)
                for r in connection.execute(
                    f"SELECT * FROM alerts WHERE id IN ({placeholders}) ORDER BY id", tuple(alert_ids)
                ).fetchall()
            ]
        network = connection.execute("SELECT * FROM networks ORDER BY id DESC LIMIT 1").fetchone()
        devices = [_hydrate_device(r) for r in connection.execute("SELECT * FROM devices ORDER BY last_seen DESC LIMIT 50").fetchall()]
        audit = [
            dict(r)
            for r in connection.execute(
                "SELECT * FROM audit_logs WHERE target=? ORDER BY id DESC LIMIT 50",
                (f"incident:{incident_id}",),
            ).fetchall()
        ]
    bundle = {
        "exported_at": utc_now(),
        "incident": {**dict(inc), "alert_ids": alert_ids},
        "linked_alerts": linked_alerts,
        "network_snapshot": dict(network) if network else None,
        "devices_snapshot": devices,
        "audit_trail": audit,
    }
    return Response(
        content=json.dumps(bundle, indent=2, default=str),
        media_type="application/json",
        headers={"Content-Disposition": f'attachment; filename="incident-{incident_id}-forensics.json"'},
    )


@api.get("/events/recent")
def recent_events():
    return get_recent_events(30)


@api.get("/events/stream")
def stream_events():
    def event_generator():
        q = subscribe()
        try:
            yield ": connected\n\n"
            while True:
                try:
                    event = q.get(timeout=15)
                    yield format_sse(event)
                except queue.Empty:
                    yield ": keepalive\n\n"
        finally:
            unsubscribe(q)

    return StreamingResponse(
        event_generator(),
        media_type="text/event-stream",
        headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"},
    )


@api.get("/auth/users")
def list_users():
    with get_connection() as connection:
        return [
            dict(r)
            for r in connection.execute(
                "SELECT id, username, role, created_at FROM users ORDER BY id"
            ).fetchall()
        ]


@api.post("/auth/users")
def create_user(payload: UserCreateIn, request: Request):
    actor = getattr(request.state, "actor", "local")
    username = payload.username.strip()
    with get_connection() as connection:
        try:
            cursor = connection.execute(
                "INSERT INTO users(username,password_hash,role) VALUES(?,?,?)",
                (username, hash_password(payload.password), payload.role),
            )
        except sqlite3.IntegrityError as exc:
            raise HTTPException(409, "Username already exists") from exc
        record_audit(connection, actor, "USER_CREATE", username, f"Role: {payload.role}")
    return {"id": cursor.lastrowid, "username": username, "role": payload.role}


@api.delete("/auth/users/{user_id}")
def delete_user(user_id: int, request: Request):
    actor = getattr(request.state, "actor", "local")
    with get_connection() as connection:
        target = connection.execute("SELECT username, role FROM users WHERE id=?", (user_id,)).fetchone()
        if not target:
            raise HTTPException(404, "User not found")
        if target["role"] == "admin":
            admins = connection.execute("SELECT COUNT(*) AS cnt FROM users WHERE role='admin'").fetchone()["cnt"]
            if admins <= 1:
                raise HTTPException(409, "Tidak dapat menghapus admin terakhir")
        connection.execute("DELETE FROM users WHERE id=?", (user_id,))
        record_audit(connection, actor, "USER_DELETE", target["username"], f"id={user_id}")
    return {"ok": True}


@api.get("/audit-logs")
def list_audit_logs(limit: int = Query(100, ge=1, le=500)):
    with get_connection() as connection:
        return [
            dict(r)
            for r in connection.execute(
                "SELECT * FROM audit_logs ORDER BY id DESC LIMIT ?", (limit,)
            ).fetchall()
        ]


@api.get("/audit-logs/verify")
def verify_audit_logs():
    with get_connection() as connection:
        return verify_audit_chain(connection)


@api.get("/mitre/matrix")
def mitre_matrix():
    with get_connection() as connection:
        alerts = [dict(r) for r in connection.execute("SELECT * FROM alerts ORDER BY id DESC LIMIT 300").fetchall()]
        findings = [dict(r) for r in connection.execute("SELECT * FROM website_findings ORDER BY id DESC LIMIT 300").fetchall()]
    return build_mitre_matrix(alerts, findings)


@api.get("/compliance/scorecard")
def compliance_scorecard():
    ov = overview()
    audit = run_host_audit()
    with get_connection() as connection:
        websites = [dict(r) for r in connection.execute("SELECT * FROM websites").fetchall()]
        devices = [_hydrate_device(r) for r in connection.execute("SELECT * FROM devices").fetchall()]
    return compute_compliance_scorecard(ov, audit, websites, devices)


@api.post("/defense/canary/deploy")
def api_deploy_canary():
    return {"files": deploy_canary_files()}


@api.get("/defense/canary/check")
def api_check_canary():
    return check_canary_files()


@api.get("/defense/honeypot")
def api_honeypot_status():
    return honeypot.status()


@api.post("/defense/honeypot/start")
def api_honeypot_start(port: int = Query(2323, ge=1024, le=65535)):
    try:
        return honeypot.start(port)
    except OSError as exc:
        raise HTTPException(409, f"Gagal membuka port honeypot {port}: {exc}") from exc


@api.post("/defense/honeypot/stop")
def api_honeypot_stop():
    return honeypot.stop()


@api.get("/defense/events")
def api_windows_events():
    return hunt_windows_events()


@api.get("/defense/dns-cache")
def api_dns_cache():
    return inspect_dns_cache()


class UsbTrustIn(BaseModel):
    instance_id: str = Field(min_length=2, max_length=300)
    name: str = ""
    manufacturer: str = ""


@api.get("/defense/usb")
def api_usb_devices():
    connected = list_usb_devices()
    with get_connection() as connection:
        trusted_ids = {r["instance_id"] for r in connection.execute("SELECT instance_id FROM trusted_usb").fetchall()}
    for item in connected:
        item["trusted"] = item["instance_id"] in trusted_ids
    return {"total": len(connected), "untrusted_count": sum(1 for i in connected if not i["trusted"]), "devices": connected}


@api.post("/defense/usb/trust")
def api_trust_usb(payload: UsbTrustIn):
    with get_connection() as connection:
        connection.execute(
            "INSERT INTO trusted_usb(instance_id,name,manufacturer) VALUES(?,?,?) "
            "ON CONFLICT(instance_id) DO UPDATE SET name=excluded.name",
            (payload.instance_id, payload.name, payload.manufacturer),
        )
    return {"ok": True}


@api.get("/defense/processes")
def api_suspicious_processes():
    items = hunt_suspicious_processes()
    return {"count": len(items), "processes": items}


@api.get("/websites/{website_id}/diff")
def api_website_diff(website_id: int):
    with get_connection() as connection:
        if not connection.execute("SELECT id FROM websites WHERE id=?", (website_id,)).fetchone():
            raise HTTPException(404, "Website not found")
        return compute_website_diff(connection, website_id)


@api.get("/websites/{website_id}/typosquat")
def api_website_typosquat(website_id: int):
    with get_connection() as connection:
        row = connection.execute("SELECT domain FROM websites WHERE id=?", (website_id,)).fetchone()
    if not row:
        raise HTTPException(404, "Website not found")
    return check_typosquatting(row["domain"])


@api.get("/websites/{website_id}/cves")
def api_website_cves(website_id: int):
    with get_connection() as connection:
        row = connection.execute("SELECT domain FROM websites WHERE id=?", (website_id,)).fetchone()
    if not row:
        raise HTTPException(404, "Website not found")
    html = ""
    server_hdr = ""
    try:
        resp = requests.get(f"https://{row['domain']}/", timeout=8, headers={"User-Agent": "AI-Network-Security/1.5"})
        html = resp.text[:300_000]
        server_hdr = resp.headers.get("Server", "")
    except requests.RequestException:
        pass
    return detect_tech_and_cves(row["domain"], html=html, server_header=server_hdr)


class AiChatIn(BaseModel):
    question: str = Field(min_length=2, max_length=1000)


class BreachCheckIn(BaseModel):
    email: str = Field(min_length=5, max_length=254)


@api.post("/ai/chat")
def ai_analyst_chat(payload: AiChatIn):
    ov = overview()
    with get_connection() as connection:
        devices = [_hydrate_device(r) for r in connection.execute("SELECT * FROM devices").fetchall()]
        websites = [dict(r) for r in connection.execute("SELECT * FROM websites").fetchall()]
        findings = [dict(r) for r in connection.execute("SELECT * FROM website_findings").fetchall()]
        alerts = [dict(r) for r in connection.execute("SELECT * FROM alerts ORDER BY id DESC LIMIT 100").fetchall()]
        llm_cfg = _llm_config(connection)
    return chat_security_analyst(
        payload.question,
        overview=ov,
        devices=devices,
        websites=websites,
        findings=findings,
        alerts=alerts,
        llm_cfg=llm_cfg,
    )


@api.get("/breach/history")
def list_breach_checks():
    with get_connection() as connection:
        rows = connection.execute("SELECT * FROM breach_checks ORDER BY id DESC LIMIT 50").fetchall()
    result = []
    for r in rows:
        item = dict(r)
        try:
            item["breaches"] = json.loads(item.pop("breaches_json") or "[]")
        except json.JSONDecodeError:
            item["breaches"] = []
        result.append(item)
    return result


@api.post("/breach/check")
def run_breach_check(payload: BreachCheckIn):
    try:
        res = check_email_breaches(payload.email)
    except ValueError as exc:
        raise HTTPException(422, str(exc)) from exc

    with get_connection() as connection:
        connection.execute(
            """INSERT INTO breach_checks(email,status,breach_count,breaches_json,checked_at)
               VALUES(?,?,?,?,CURRENT_TIMESTAMP)
               ON CONFLICT(email) DO UPDATE SET
                 status=excluded.status,
                 breach_count=excluded.breach_count,
                 breaches_json=excluded.breaches_json,
                 checked_at=CURRENT_TIMESTAMP""",
            (res["email"], res["status"], res["breach_count"], json.dumps(res["breaches"])),
        )
        if res["status"] == "BREACHED":
            raise_alert(
                connection,
                "BREACH",
                "High",
                f"Email terdeteksi dalam kebocoran data: {res['email']}",
                f"Ditemukan {res['breach_count']} insiden kebocoran ({', '.join(res['breaches'][:5])}). "
                "Segera ganti password akun terkait dan aktifkan 2FA.",
                dedup_key=f"breach:{res['email']}:{res['breach_count']}",
            )
    return res


@api.post("/websites/{website_id}/ct-watch")
def website_ct_watch(website_id: int):
    with get_connection() as connection:
        row = connection.execute("SELECT domain FROM websites WHERE id=?", (website_id,)).fetchone()
        if not row:
            raise HTTPException(404, "Website not found")
        domain = row["domain"]
        key = f"website_ct_baseline_{website_id}"
        prev_row = connection.execute("SELECT value FROM settings WHERE key=?", (key,)).fetchone()

    current = discover_subdomains(domain)
    prev_set = set(json.loads(prev_row["value"])) if prev_row else None
    new_subs = sorted(set(current) - prev_set) if prev_set is not None else []

    with get_connection() as connection:
        connection.execute(
            "INSERT INTO settings(key,value) VALUES(?,?) "
            "ON CONFLICT(key) DO UPDATE SET value=excluded.value",
            (key, json.dumps(current)),
        )
        if new_subs:
            raise_alert(
                connection,
                "WEBSITE",
                "High",
                "New certificate/subdomain detected (CT Watch)",
                f"Sertifikat/subdomain baru muncul untuk {domain}: {', '.join(new_subs[:6])}. "
                "Verifikasi apakah ini penerbitan resmi Anda.",
                dedup_key=f"ct-watch:{website_id}:{','.join(new_subs[:3])}",
            )
    return {
        "domain": domain,
        "total_subdomains": len(current),
        "new_subdomains": new_subs,
        "baseline_initialized": prev_set is None,
    }


@api.get("/reports/siem.sarif")
def export_siem_sarif():
    with get_connection() as connection:
        findings = [dict(r) for r in connection.execute(
            """SELECT w.domain, f.* FROM website_findings f JOIN websites w ON w.id = f.website_id ORDER BY f.id DESC LIMIT 200"""
        ).fetchall()]
    level_map = {"High": "error", "Medium": "warning", "Low": "note", "Info": "note"}
    results = []
    for f in findings:
        mitre = map_mitre_attack(f["title"], f["category"])
        results.append({
            "ruleId": mitre["technique_id"],
            "level": level_map.get(f["severity"], "note"),
            "message": {"text": f"[{f['domain']}] {f['title']}: {f['description']}"},
            "locations": [{"physicalLocation": {"artifactLocation": {"uri": f"https://{f['domain']}/"}}}],
        })
    sarif = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {"name": "AI Network Security", "version": "1.5.0"}},
            "results": results,
        }],
    }
    return Response(
        content=json.dumps(sarif, indent=2),
        media_type="application/sarif+json",
        headers={"Content-Disposition": 'attachment; filename="ai-network-security.sarif"'},
    )


@api.get("/reports/siem.cef")
def export_siem_cef():
    with get_connection() as connection:
        alerts = [dict(r) for r in connection.execute("SELECT * FROM alerts ORDER BY id DESC LIMIT 300").fetchall()]
    sev_num = {"Info": 2, "Low": 4, "Medium": 7, "High": 9}
    lines = []
    for a in alerts:
        mitre = map_mitre_attack(a["title"], a["category"])
        title = str(a["title"]).replace("|", "\\|")
        msg = str(a["message"] or "").replace("\n", " ").replace("=", "\\=")
        lines.append(
            f"CEF:0|AINetworkSecurity|MiniSOC|1.5|{mitre['technique_id']}|{title}|"
            f"{sev_num.get(a['severity'], 5)}|cat={a['category']} msg={msg} rt={a['created_at']}"
        )
    return Response(
        content="\n".join(lines) + "\n",
        media_type="text/plain; charset=utf-8",
        headers={"Content-Disposition": 'attachment; filename="ai-network-security.cef"'},
    )


@app.get("/api/badge/{domain}.svg")
def public_security_badge(domain: str):
    clean = domain.lower().strip()
    with get_connection() as connection:
        row = connection.execute("SELECT * FROM websites WHERE domain=?", (clean,)).fetchone()
    if not row:
        label = html.escape(clean)
        status_text = "NOT MONITORED"
        color = "#47586e"
    else:
        label = html.escape(row["domain"])
        score = row["security_score"]
        grade = row["ssl_grade"] or row["ssl_status"] or "-"
        if row["status"] != "ONLINE":
            status_text = "DOWN"
            color = "#a61b2b"
        else:
            status_text = f"SCORE {score if score is not None else '-'}/100 | TLS {grade}"
            color = "#0f6e66" if (score or 0) >= 80 else ("#8a4b08" if (score or 0) >= 50 else "#a61b2b")

    left_w = max(92, len(label) * 7 + 18)
    right_w = max(118, len(status_text) * 7 + 18)
    total_w = left_w + right_w
    svg = (
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{total_w}" height="24" role="img" aria-label="{label}: {status_text}">'
        f'<rect width="{left_w}" height="24" fill="#111b27" rx="4"/>'
        f'<rect x="{left_w}" width="{right_w}" height="24" fill="{color}" rx="4"/>'
        f'<rect x="{left_w}" width="4" height="24" fill="{color}"/>'
        f'<g fill="#ffffff" font-family="Segoe UI,system-ui,sans-serif" font-size="11" font-weight="600">'
        f'<text x="{left_w / 2:.1f}" y="16" text-anchor="middle">{label}</text>'
        f'<text x="{left_w + right_w / 2:.1f}" y="16" text-anchor="middle">{html.escape(status_text)}</text>'
        f'</g></svg>'
    )
    return Response(content=svg, media_type="image/svg+xml", headers={"Cache-Control": "public, max-age=300"})


@app.get("/api/status/{domain}")
def public_website_status(domain: str):
    clean = domain.lower().strip()
    with get_connection() as connection:
        row = connection.execute("SELECT * FROM websites WHERE domain=?", (clean,)).fetchone()
        if not row:
            raise HTTPException(404, "Domain is not monitored")
        hist = connection.execute(
            "SELECT status FROM website_scan_history WHERE website_id=? ORDER BY id DESC LIMIT 30",
            (row["id"],),
        ).fetchall()
    uptime = round((sum(1 for h in hist if h["status"] == "ONLINE") / len(hist)) * 100, 1) if hist else None
    return {
        "domain": row["domain"],
        "status": row["status"],
        "ssl_status": row["ssl_status"],
        "ssl_grade": row["ssl_grade"],
        "tls_version": row["tls_version"],
        "security_score": row["security_score"],
        "response_time_ms": row["response_time_ms"],
        "uptime_percent": uptime,
        "last_scan": row["last_scan"],
    }


@app.api_route("/api/cron/scan-websites", methods=["GET", "POST"])
def cron_scan_websites(authorization: str | None = Header(default=None)):
    cron_secret = os.getenv("CRON_SECRET")
    if cron_secret and authorization != f"Bearer {cron_secret}":
        raise HTTPException(401, "Invalid cron authorization")
    with get_connection() as connection:
        active = connection.execute(
            "SELECT id, domain FROM websites WHERE monitoring_status='ACTIVE' ORDER BY id"
        ).fetchall()
    scanned = []
    for row in active:
        try:
            res = scan_registered_website(row["id"])
            scanned.append({"domain": row["domain"], "status": res["status"], "score": res["security_score"]})
        except Exception as exc:
            scanned.append({"domain": row["domain"], "status": "ERROR", "error": str(exc)})
    return {"ok": True, "scanned_count": len(scanned), "results": scanned}


app.include_router(api)

_FRONTEND_DIST = Path(__file__).resolve().parent.parent / "frontend" / "dist"
if (_FRONTEND_DIST / "assets").is_dir():
    app.mount("/assets", StaticFiles(directory=str(_FRONTEND_DIST / "assets")), name="assets")


@app.get("/", include_in_schema=False)
def serve_spa_root():
    index_file = _FRONTEND_DIST / "index.html"
    if index_file.is_file():
        return FileResponse(index_file)
    return {"ok": True, "service": "AI Network Security API", "docs": "/docs"}


@app.get("/{full_path:path}", include_in_schema=False)
def serve_spa_fallback(full_path: str):
    if full_path.startswith("api/") or full_path == "api":
        raise HTTPException(404, "Not Found")
    candidate = _FRONTEND_DIST / full_path
    if candidate.is_file():
        return FileResponse(candidate)
    index_file = _FRONTEND_DIST / "index.html"
    if index_file.is_file():
        return FileResponse(index_file)
    raise HTTPException(404, "Not Found")
