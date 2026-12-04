"""Advanced passive web intel: Tech-stack CVE lookup (OSV.dev), Scan Diff, and Typosquatting monitor."""
import re
import socket
import sqlite3
from concurrent.futures import ThreadPoolExecutor

import requests

TECH_PATTERNS: list[tuple[str, str, re.Pattern[str]]] = [
    ("jQuery", "npm", re.compile(r"jquery[.-]([0-9]+\.[0-9]+\.[0-9]+)", re.I)),
    ("Bootstrap", "npm", re.compile(r"bootstrap[.-]([0-9]+\.[0-9]+\.[0-9]+)", re.I)),
    ("WordPress", "WordPress", re.compile(r'content="WordPress\s+([0-9]+\.[0-9]+(?:\.[0-9]+)?)"', re.I)),
]


def detect_tech_and_cves(domain: str, html: str = "", server_header: str = "") -> dict:
    detected: list[dict] = []
    seen: set[tuple[str, str]] = set()
    for name, ecosystem, pattern in TECH_PATTERNS:
        m = pattern.search(html or "")
        if m and (name, m.group(1)) not in seen:
            seen.add((name, m.group(1)))
            detected.append({"name": name, "ecosystem": ecosystem, "version": m.group(1), "cves": []})

    if server_header:
        m = re.search(r"([a-zA-Z\-]+)/([0-9]+\.[0-9]+(?:\.[0-9]+)?)", server_header)
        if m:
            detected.append({"name": m.group(1), "ecosystem": "Server", "version": m.group(2), "cves": []})

    for item in detected:
        if item["ecosystem"] != "npm":
            continue
        try:
            resp = requests.post(
                "https://api.osv.dev/v1/query",
                json={"version": item["version"], "package": {"name": item["name"].lower(), "ecosystem": "npm"}},
                timeout=6,
            )
            if resp.ok:
                vulns = resp.json().get("vulns") or []
                item["cves"] = [
                    {
                        "id": v.get("id"),
                        "summary": (v.get("summary") or "")[:160],
                    }
                    for v in vulns[:5]
                ]
        except requests.RequestException:
            pass

    return {"domain": domain, "technologies": detected}


def compute_website_diff(connection: sqlite3.Connection, website_id: int) -> dict:
    rows = connection.execute(
        "SELECT * FROM website_scan_history WHERE website_id=? ORDER BY id DESC LIMIT 2",
        (website_id,),
    ).fetchall()
    if len(rows) < 2:
        return {"has_diff": False, "message": "Butuh minimal 2 riwayat pemindaian untuk membandingkan perubahan."}
    latest, prev = dict(rows[0]), dict(rows[1])
    score_delta = (latest.get("security_score") or 0) - (prev.get("security_score") or 0)
    vuln_delta = (latest.get("vulnerability_count") or 0) - (prev.get("vulnerability_count") or 0)
    lat_delta = None
    if latest.get("response_time_ms") is not None and prev.get("response_time_ms") is not None:
        lat_delta = latest["response_time_ms"] - prev["response_time_ms"]
    return {
        "has_diff": True,
        "latest": latest,
        "previous": prev,
        "score_delta": score_delta,
        "vulnerability_delta": vuln_delta,
        "latency_delta_ms": lat_delta,
        "status_changed": latest.get("status") != prev.get("status"),
    }


def _generate_lookalikes(domain: str) -> list[str]:
    clean = domain.lower().strip().rstrip(".")
    parts = clean.split(".")
    if len(parts) < 2:
        return []
    label = parts[0]
    tld = ".".join(parts[1:])
    candidates: set[str] = set()

    # TLD swaps
    for alt_tld in ("net", "org", "id", "co.id", "info", "online", "xyz"):
        if alt_tld != tld:
            candidates.add(f"{label}.{alt_tld}")

    # Common typos (c <-> k, hyphenation, doubled/omitted char)
    if "c" in label:
        candidates.add(f"{label.replace('c', 'k')}.{tld}")
    if "k" in label:
        candidates.add(f"{label.replace('k', 'c')}.{tld}")
    if len(label) >= 6:
        mid = len(label) // 2
        candidates.add(f"{label[:mid]}-{label[mid:]}.{tld}")
        candidates.add(f"{label[:-1]}.{tld}")
        candidates.add(f"{label}s.{tld}")
        candidates.add(f"{label}-official.{tld}")

    candidates.discard(clean)
    return sorted(candidates)[:18]


def _resolve_domain(dom: str) -> dict | None:
    try:
        infos = socket.getaddrinfo(dom, None, socket.AF_INET)
        ips = sorted({item[4][0] for item in infos})
        if ips:
            return {"domain": dom, "ips": ips[:3]}
    except (socket.gaierror, OSError):
        return None
    return None


def check_typosquatting(domain: str) -> dict:
    candidates = _generate_lookalikes(domain)
    if not candidates:
        return {"domain": domain, "checked": 0, "live_lookalikes": []}
    with ThreadPoolExecutor(max_workers=min(12, len(candidates))) as pool:
        results = [r for r in pool.map(_resolve_domain, candidates) if r is not None]
    return {
        "domain": domain,
        "checked": len(candidates),
        "live_lookalikes": results,
    }
