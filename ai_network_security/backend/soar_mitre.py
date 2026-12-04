"""SOAR Playbook automation engine, MITRE ATT&CK mapper, and NIST CSF 2.0 / OWASP scorecard."""
import json
import sqlite3

from backend.auth import record_audit
from backend.event_bus import publish_event
from backend.host_firewall import apply_windows_firewall_block

MITRE_RULES: list[tuple[tuple[str, ...], str, str, str]] = [
    (("router mac", "impersonating", "arp"), "T1557.002", "ARP Cache Poisoning", "Credential Access"),
    (("malicious ip", "c2", "botnet"), "T1071", "Application Layer Protocol (C2)", "Command and Control"),
    (("webshell", "backdoor"), "T1505.003", "Web Shell", "Persistence"),
    ((".env", ".git", "secret", "api key"), "T1552.001", "Credentials In Files", "Credential Access"),
    (("startup", "persistence", "registry"), "T1547.001", "Registry Run Keys / Startup", "Persistence"),
    (("ransomware", "canary"), "T1486", "Data Encrypted for Impact", "Impact"),
    (("honeypot", "risky open port", "port scan"), "T1046", "Network Service Discovery", "Discovery"),
    (("dns records changed", "dns servers changed", "phishing"), "T1584.002", "DNS Hijacking / Phishing", "Resource Development"),
    (("brute", "4625", "xml-rpc", "user enumeration"), "T1110", "Brute Force / Enumeration", "Credential Access"),
    (("evil twin", "insecure wi-fi", "outdated wi-fi", "new access point"), "T1557", "Adversary-in-the-Middle", "Collection"),
    (("typosquat", "lookalike"), "T1583.001", "Lookalike Domain", "Resource Development"),
    (("lolbin", "suspicious process"), "T1059", "Command and Scripting Interpreter", "Execution"),
    (("usb",), "T1091", "Replication Through Removable Media", "Initial Access"),
    (("content changed", "spam/gambling"), "T1491.002", "External Defacement", "Impact"),
]


def map_mitre_attack(title: str, category: str = "") -> dict:
    haystack = f"{title} {category}".lower()
    for keywords, tech_id, tech_name, tactic in MITRE_RULES:
        if any(k in haystack for k in keywords):
            return {"technique_id": tech_id, "technique": tech_name, "tactic": tactic}
    return {"technique_id": "T1082", "technique": "System / Configuration Discovery", "tactic": "Discovery"}


def build_mitre_matrix(alerts: list[dict], findings: list[dict]) -> dict:
    by_tactic: dict[str, dict[str, dict]] = {}
    for item in alerts:
        m = map_mitre_attack(item.get("title") or "", item.get("category") or "")
        tactic = m["tactic"]
        tid = m["technique_id"]
        slot = by_tactic.setdefault(tactic, {}).setdefault(
            tid, {"technique_id": tid, "technique": m["technique"], "count": 0, "high": 0}
        )
        slot["count"] += 1
        if item.get("severity") == "High":
            slot["high"] += 1
    for item in findings:
        m = map_mitre_attack(item.get("title") or "", item.get("category") or "")
        tactic = m["tactic"]
        tid = m["technique_id"]
        slot = by_tactic.setdefault(tactic, {}).setdefault(
            tid, {"technique_id": tid, "technique": m["technique"], "count": 0, "high": 0}
        )
        slot["count"] += 1
        if item.get("severity") == "High":
            slot["high"] += 1

    matrix = [
        {"tactic": tactic, "techniques": sorted(techs.values(), key=lambda x: -x["count"])}
        for tactic, techs in sorted(by_tactic.items())
    ]
    return {"tactics_count": len(matrix), "matrix": matrix}


def _soar_enabled(connection: sqlite3.Connection, key: str) -> bool:
    row = connection.execute("SELECT value FROM settings WHERE key=?", (key,)).fetchone()
    return bool(row and row["value"].lower() == "true")


def evaluate_soar_playbooks(
    connection: sqlite3.Connection,
    *,
    alert_id: int,
    category: str,
    severity: str,
    title: str,
    message: str,
    context_ip: str | None = None,
) -> list[str]:
    """Execute enabled SOAR automated response playbooks safely."""
    actions_taken: list[str] = []

    # Playbook 1: Auto-create Incident Case on High alerts
    if severity == "High" and _soar_enabled(connection, "soar_auto_incident_high"):
        existing = connection.execute(
            "SELECT id FROM incidents WHERE title=? AND status!='RESOLVED' LIMIT 1",
            (title,),
        ).fetchone()
        if not existing:
            cursor = connection.execute(
                """INSERT INTO incidents(title,severity,status,summary,notes,alert_ids,created_by)
                   VALUES(?,?,?,?,?,?,?)""",
                (title, severity, "OPEN", message[:500], "Dibuat otomatis oleh SOAR Playbook.", json.dumps([alert_id]), "soar"),
            )
            inc_id = cursor.lastrowid
            record_audit(connection, "soar", "SOAR_AUTO_INCIDENT", f"incident:{inc_id}", title)
            publish_event("soar", f"SOAR membuat Incident #{inc_id} otomatis", severity="High", detail=title)
            actions_taken.append(f"Auto-Incident #{inc_id}")

    # Playbook 2: Auto-quarantine malicious C2 IP in Windows Firewall
    if context_ip and "malicious ip" in title.lower() and _soar_enabled(connection, "soar_auto_firewall_c2"):
        fw = apply_windows_firewall_block(context_ip)
        connection.execute(
            """INSERT INTO firewall_blocks(ip,reason,rule_name,applied)
               VALUES(?,?,?,?)
               ON CONFLICT(ip) DO UPDATE SET applied=excluded.applied, reason=excluded.reason""",
            (context_ip, f"SOAR Auto-Quarantine: {title}", fw["rule_name"], int(fw["applied"])),
        )
        record_audit(connection, "soar", "SOAR_AUTO_FIREWALL", context_ip, f"applied={fw['applied']}")
        publish_event("soar", f"SOAR karantina IP {context_ip}", severity="High")
        actions_taken.append(f"Auto-Firewall {context_ip}")

    return actions_taken


def compute_compliance_scorecard(
    overview: dict,
    host_audit: dict,
    websites: list[dict],
    devices: list[dict],
) -> dict:
    """Compute real NIST CSF 2.0 & OWASP readiness percentages from live observed state."""
    total_dev = max(1, len(devices))
    identified_dev = sum(1 for d in devices if d.get("trusted") == 1 or d.get("custom_name"))
    identify_score = round((identified_dev / total_dev) * 100) if devices else 50

    avg_web = overview.get("average_security_score")
    host_score = int(host_audit.get("score") or 0)
    protect_score = round((host_score + (avg_web if avg_web is not None else host_score)) / 2)

    detect_score = 100 if overview.get("agent_status") == "ONLINE" else (60 if overview.get("agent_status") == "STALE" else 20)
    open_high = int(overview.get("high_alerts") or 0)
    respond_score = max(10, 100 - open_high * 20)
    recover_score = 85 if overview.get("websites_down", 0) == 0 else 45

    overall = round((identify_score + protect_score + detect_score + respond_score + recover_score) / 5)
    return {
        "overall_score": overall,
        "nist_csf_2": [
            {"function": "Identify", "score": identify_score, "detail": f"{identified_dev}/{len(devices)} perangkat teridentifikasi"},
            {"function": "Protect", "score": protect_score, "detail": f"Skor PC {host_score}/100, rata-rata website {avg_web if avg_web is not None else '-'}/100"},
            {"function": "Detect", "score": detect_score, "detail": f"Status agent: {overview.get('agent_status')}"},
            {"function": "Respond", "score": respond_score, "detail": f"{open_high} peringatan High belum ditangani"},
            {"function": "Recover", "score": recover_score, "detail": f"{overview.get('websites_down', 0)} website down"},
        ],
    }
