"""Time-based and behavioral network anomaly detection engine."""
import sqlite3
from datetime import datetime, timezone


def detect_network_anomalies(connection: sqlite3.Connection, node_name: str | None = None) -> dict:
    anomalies: list[dict] = []
    node_filter = "WHERE node_name=?" if node_name else ""
    params = (node_name,) if node_name else ()

    devices = [
        dict(r) for r in connection.execute(f"SELECT * FROM devices {node_filter}", params).fetchall()
    ]

    # 1. Surge of new untrusted devices in the last 1 hour
    recent_new = connection.execute(
        f"""SELECT COUNT(*) AS cnt FROM devices
            WHERE trusted=0 AND datetime(first_seen) >= datetime('now', '-1 hour')
            {"AND node_name=?" if node_name else ""}""",
        params,
    ).fetchone()["cnt"]
    if recent_new >= 3:
        anomalies.append({
            "severity": "High",
            "category": "Device Surge",
            "title": f"Lonjakan {recent_new} perangkat asing baru dalam 1 jam terakhir",
            "detail": "Jumlah perangkat tidak dikenal yang bergabung meningkat drastis. Periksa apakah password Wi-Fi bocor.",
        })

    # 2. Off-hours activity (01:00 - 05:00 local time) for untrusted devices
    off_hours_devices: list[str] = []
    for dev in devices:
        if dev.get("trusted"):
            continue
        raw_ts = dev.get("last_seen") or ""
        try:
            dt = datetime.fromisoformat(raw_ts.replace(" ", "T") + "+00:00").astimezone()
            if 1 <= dt.hour < 5:
                off_hours_devices.append(dev.get("custom_name") or dev.get("hostname") or dev.get("ip") or dev["mac"])
        except ValueError:
            continue
    if off_hours_devices:
        anomalies.append({
            "severity": "Medium",
            "category": "Off-Hours Activity",
            "title": f"{len(off_hours_devices)} perangkat belum dikenal aktif di jam dini hari (01.00-05.00)",
            "detail": "Perangkat: " + ", ".join(off_hours_devices[:5]),
        })

    # 3. Frequent IP flapping (>= 3 IP changes in device_history)
    flapping = connection.execute(
        """SELECT d.id, d.custom_name, d.hostname, d.mac, COUNT(h.id) AS changes
           FROM device_history h JOIN devices d ON d.id = h.device_id
           WHERE h.event_type='DEVICE IP CHANGED'
           GROUP BY d.id HAVING COUNT(h.id) >= 3"""
    ).fetchall()
    for row in flapping:
        label = row["custom_name"] or row["hostname"] or row["mac"]
        anomalies.append({
            "severity": "Medium",
            "category": "IP Flapping",
            "title": f"Perangkat {label} sering berganti IP ({row['changes']}x)",
            "detail": "Perubahan IP berulang dapat menandakan konflik DHCP atau perangkat berpindah profil jaringan.",
        })

    # 4. Multiple randomized MACs active on the same network
    rand_online = [
        d for d in devices
        if d.get("status") != "DEVICE OFFLINE"
        and (d.get("vendor") or "").startswith("Randomized MAC")
        and not d.get("trusted")
    ]
    if len(rand_online) >= 3:
        anomalies.append({
            "severity": "Low",
            "category": "MAC Randomization",
            "title": f"{len(rand_online)} perangkat aktif menggunakan MAC acak (Private MAC)",
            "detail": "HP modern memakai MAC acak tiap koneksi; tandai perangkat milik Anda agar mudah dibedakan dari tamu.",
        })

    # 5. Blocked devices currently online
    blocked_online = [
        d for d in devices if d.get("blocked") == 1 and d.get("status") != "DEVICE OFFLINE"
    ]
    if blocked_online:
        anomalies.append({
            "severity": "High",
            "category": "Policy Violation",
            "title": f"{len(blocked_online)} perangkat berstatus BLOCKED masih terhubung",
            "detail": "Segera blokir MAC di router atau ganti password Wi-Fi.",
        })

    return {
        "evaluated_at": datetime.now(timezone.utc).isoformat(),
        "total_devices": len(devices),
        "anomaly_count": len(anomalies),
        "anomalies": anomalies,
    }
