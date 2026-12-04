"""Passive domain intelligence: RDAP expiry lookup and Certificate Transparency subdomain discovery."""
from datetime import datetime, timezone

import requests


def check_domain_expiry(domain: str, timeout: float = 6.0) -> dict:
    """Query public RDAP to find domain registration expiration date."""
    try:
        resp = requests.get(
            f"https://rdap.org/domain/{domain}",
            headers={"Accept": "application/rdap+json"},
            timeout=timeout,
        )
        if not resp.ok:
            return {"expires_at": None, "days_left": None, "error": f"RDAP HTTP {resp.status_code}"}
        data = resp.json()
        for event in data.get("events") or []:
            if event.get("eventAction") == "expiration" and event.get("eventDate"):
                raw = str(event["eventDate"]).replace("Z", "+00:00")
                dt = datetime.fromisoformat(raw)
                if dt.tzinfo is None:
                    dt = dt.replace(tzinfo=timezone.utc)
                days_left = (dt - datetime.now(timezone.utc)).days
                return {"expires_at": dt.isoformat(), "days_left": days_left, "error": None}
        return {"expires_at": None, "days_left": None, "error": None}
    except Exception as exc:
        return {"expires_at": None, "days_left": None, "error": str(exc)}


def discover_subdomains(domain: str, timeout: float = 12.0, limit: int = 100) -> list[str]:
    """Passively enumerate subdomains from public Certificate Transparency logs (crt.sh)."""
    root = domain.lower().strip().rstrip(".")
    try:
        resp = requests.get(
            "https://crt.sh/",
            params={"q": f"%.{root}", "output": "json"},
            headers={"User-Agent": "AI-Network-Security/1.3 (passive)"},
            timeout=timeout,
        )
        if not resp.ok:
            return []
        entries = resp.json()
    except Exception:
        return []

    found: set[str] = set()
    for item in entries if isinstance(entries, list) else []:
        raw_names = str(item.get("name_value") or "")
        for line in raw_names.splitlines():
            name = line.strip().lower().lstrip("*.")
            if not name or name == root or not name.endswith(f".{root}"):
                continue
            if " " in name or "@" in name:
                continue
            found.add(name)
    return sorted(found)[:limit]
