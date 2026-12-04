"""Threat intelligence feed manager (Feodo Tracker C2 + Spamhaus DROP + optional AbuseIPDB)."""
import ipaddress
import json
import logging
import os
import time
from datetime import datetime, timezone
from pathlib import Path

import requests

from backend.database import DB_PATH

log = logging.getLogger("threat_intel")
CACHE_PATH = DB_PATH.parent / "threat_intel_cache.json"
CACHE_TTL_SECONDS = 6 * 3600

FEODO_URL = "https://feodotracker.abuse.ch/downloads/ipblocklist_recommended.txt"
SPAMHAUS_URL = "https://www.spamhaus.org/drop/drop.txt"

_memory_cache: dict = {
    "updated_at": None,
    "updated_ts": 0.0,
    "ips": set(),
    "cidrs": [],
    "sources": [],
}


def _load_disk_cache() -> None:
    if _memory_cache["updated_ts"] > 0 or not CACHE_PATH.exists():
        return
    try:
        data = json.loads(CACHE_PATH.read_text(encoding="utf-8"))
        _memory_cache["updated_at"] = data.get("updated_at")
        _memory_cache["updated_ts"] = float(data.get("updated_ts") or 0.0)
        _memory_cache["ips"] = set(data.get("ips") or [])
        _memory_cache["cidrs"] = [
            ipaddress.ip_network(c, strict=False)
            for c in (data.get("cidrs") or [])
            if c
        ]
        _memory_cache["sources"] = list(data.get("sources") or [])
    except Exception:
        pass


def refresh_threat_feeds(timeout: float = 10.0) -> dict:
    """Download public botnet C2 and hijack blocklists into local cache."""
    ips: set[str] = set()
    cidrs: list[str] = []
    sources: list[str] = []

    try:
        resp = requests.get(FEODO_URL, timeout=timeout)
        if resp.ok:
            for line in resp.text.splitlines():
                line = line.strip()
                if not line or line.startswith("#"):
                    continue
                try:
                    ips.add(str(ipaddress.ip_address(line)))
                except ValueError:
                    continue
            sources.append("Feodo Tracker C2")
    except requests.RequestException as exc:
        log.warning("Feodo feed fetch failed: %s", exc)

    try:
        resp = requests.get(SPAMHAUS_URL, timeout=timeout)
        if resp.ok:
            for line in resp.text.splitlines():
                line = line.split(";", 1)[0].strip()
                if not line or line.startswith("#"):
                    continue
                try:
                    net = ipaddress.ip_network(line, strict=False)
                    cidrs.append(str(net))
                except ValueError:
                    continue
            sources.append("Spamhaus DROP")
    except requests.RequestException as exc:
        log.warning("Spamhaus feed fetch failed: %s", exc)

    now_iso = datetime.now(timezone.utc).isoformat()
    now_ts = time.time()
    _memory_cache["updated_at"] = now_iso
    _memory_cache["updated_ts"] = now_ts
    _memory_cache["ips"] = ips
    _memory_cache["cidrs"] = [ipaddress.ip_network(c, strict=False) for c in cidrs]
    _memory_cache["sources"] = sources

    try:
        CACHE_PATH.parent.mkdir(parents=True, exist_ok=True)
        CACHE_PATH.write_text(
            json.dumps(
                {
                    "updated_at": now_iso,
                    "updated_ts": now_ts,
                    "ips": sorted(ips),
                    "cidrs": cidrs,
                    "sources": sources,
                }
            ),
            encoding="utf-8",
        )
    except OSError as exc:
        log.warning("Failed to write threat intel cache: %s", exc)

    return get_threat_intel_status()


def get_threat_intel_status() -> dict:
    _load_disk_cache()
    return {
        "updated_at": _memory_cache["updated_at"],
        "ip_count": len(_memory_cache["ips"]),
        "cidr_count": len(_memory_cache["cidrs"]),
        "sources": _memory_cache["sources"],
    }


def check_ip_threat(ip: str, abuseipdb_key: str | None = None) -> dict:
    """Check if an IP appears in cached threat feeds (or optional AbuseIPDB)."""
    _load_disk_cache()
    try:
        ip_obj = ipaddress.ip_address(ip)
    except ValueError:
        return {"malicious": False, "source": None, "reason": None}
    if ip_obj.is_private or ip_obj.is_loopback or ip_obj.is_multicast:
        return {"malicious": False, "source": None, "reason": None}

    if str(ip_obj) in _memory_cache["ips"]:
        return {
            "malicious": True,
            "source": "Feodo Tracker C2",
            "reason": "IP terdaftar sebagai server Command & Control (C2) botnet/malware.",
        }
    for net in _memory_cache["cidrs"]:
        if ip_obj.version == net.version and ip_obj in net:
            return {
                "malicious": True,
                "source": "Spamhaus DROP",
                "reason": f"IP berada di rentang jaringan berbahaya ({net}).",
            }

    key = (abuseipdb_key or os.getenv("AI_SECURITY_ABUSEIPDB_KEY") or "").strip()
    if key:
        try:
            resp = requests.get(
                "https://api.abuseipdb.com/api/v2/check",
                headers={"Key": key, "Accept": "application/json"},
                params={"ipAddress": str(ip_obj), "maxAgeInDays": "90"},
                timeout=5,
            )
            if resp.ok:
                score = int(resp.json().get("data", {}).get("abuseConfidenceScore") or 0)
                if score >= 50:
                    return {
                        "malicious": True,
                        "source": "AbuseIPDB",
                        "reason": f"Skor reputasi berbahaya AbuseIPDB: {score}/100.",
                    }
        except requests.RequestException:
            pass

    return {"malicious": False, "source": None, "reason": None}
