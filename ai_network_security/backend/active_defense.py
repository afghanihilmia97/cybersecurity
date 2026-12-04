"""Active Defense & Threat Hunting modules for Windows:
- Anti-Ransomware Canary files
- LAN Honeypot decoy TCP listener
- Windows Event Log Hunter (4625, 4720, 4732, 1102)
- Host DNS Cache Phishing Guard
- USB Device Guard
- Process Tree / LOLBins EDR Behavior Hunter
"""
import hashlib
import logging
import os
import re
import socket
import subprocess
import sys
import threading
from datetime import datetime, timezone
from pathlib import Path

import psutil

from backend.alerts import raise_alert
from backend.database import get_connection
from backend.event_bus import publish_event

log = logging.getLogger("active_defense")

# --- 1. Anti-Ransomware Canary ---
CANARY_DIR = Path.home() / "Documents"
CANARY_FILES = (".ainetsec_canary_finance.txt", ".ainetsec_canary_backup.txt")
CANARY_BODY = (
    "AI Network Security Anti-Ransomware Canary File.\n"
    "Do not modify or delete this decoy file.\n"
)


def deploy_canary_files() -> list[dict]:
    deployed: list[dict] = []
    CANARY_DIR.mkdir(parents=True, exist_ok=True)
    with get_connection() as connection:
        for name in CANARY_FILES:
            path = CANARY_DIR / name
            if not path.exists():
                path.write_text(CANARY_BODY, encoding="utf-8")
            sha = hashlib.sha256(path.read_bytes()).hexdigest()
            connection.execute(
                """INSERT INTO canary_files(file_path,sha256,status)
                   VALUES(?,?,?)
                   ON CONFLICT(file_path) DO UPDATE SET sha256=excluded.sha256, status='OK'""",
                (str(path), sha, "OK"),
            )
            deployed.append({"file_path": str(path), "sha256": sha, "status": "OK"})
    publish_event("canary", f"{len(deployed)} file umpan anti-ransomware aktif", severity="Info")
    return deployed


def check_canary_files() -> dict:
    checked: list[dict] = []
    tampered: list[dict] = []
    with get_connection() as connection:
        rows = connection.execute("SELECT * FROM canary_files").fetchall()
        for row in rows:
            path = Path(row["file_path"])
            if not path.exists():
                status = "DELETED"
            else:
                current_sha = hashlib.sha256(path.read_bytes()).hexdigest()
                status = "OK" if current_sha == row["sha256"] else "MODIFIED"
            connection.execute(
                "UPDATE canary_files SET status=?, last_checked=CURRENT_TIMESTAMP WHERE id=?",
                (status, row["id"]),
            )
            item = {"id": row["id"], "file_path": row["file_path"], "status": status}
            checked.append(item)
            if status != "OK":
                tampered.append(item)
                raise_alert(
                    connection,
                    "HOST",
                    "High",
                    "Ransomware canary file tampered",
                    f"File umpan anti-ransomware {row['file_path']} berstatus {status}. "
                    "Segera periksa proses aktif yang memodifikasi file di PC Anda!",
                    dedup_key=f"canary:{row['id']}:{status}",
                )
    return {"total": len(checked), "tampered": len(tampered), "files": checked}


# --- 2. LAN Honeypot Decoy TCP Listener ---
class HoneypotManager:
    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._running = False
        self._port = 2323
        self._sock: socket.socket | None = None
        self._hits: list[dict] = []

    def status(self) -> dict:
        with self._lock:
            return {
                "running": self._running,
                "port": self._port,
                "hit_count": len(self._hits),
                "recent_hits": list(self._hits[:20]),
            }

    def start(self, port: int = 2323) -> dict:
        with self._lock:
            if self._running:
                return self.status()
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            sock.bind(("0.0.0.0", port))
            sock.listen(5)
            sock.settimeout(1.0)
            self._sock = sock
            self._port = port
            self._running = True
            threading.Thread(target=self._loop, daemon=True).start()
            publish_event("honeypot", f"LAN Honeypot aktif di port TCP {port}", severity="Info")
            return self.status()

    def stop(self) -> dict:
        with self._lock:
            self._running = False
            if self._sock:
                try:
                    self._sock.close()
                except OSError:
                    pass
                self._sock = None
            return self.status()

    def _loop(self) -> None:
        while True:
            with self._lock:
                if not self._running or not self._sock:
                    break
                sock = self._sock
                port = self._port
            try:
                conn, addr = sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            remote_ip, remote_port = addr[0], addr[1]
            try:
                conn.sendall(b"Unauthorized access logged.\r\n")
            except OSError:
                pass
            finally:
                try:
                    conn.close()
                except OSError:
                    pass
            hit = {
                "ip": remote_ip,
                "remote_port": remote_port,
                "honeypot_port": port,
                "timestamp": datetime.now(timezone.utc).isoformat(),
            }
            with self._lock:
                self._hits.insert(0, hit)
                self._hits = self._hits[:50]
            try:
                with get_connection() as connection:
                    raise_alert(
                        connection,
                        "NETWORK",
                        "High",
                        "LAN Honeypot triggered",
                        f"Perangkat {remote_ip} mencoba mengakses port jebakan TCP {port}. "
                        "Indikasi port scanning atau lateral movement di jaringan lokal.",
                        dedup_key=f"honeypot:{remote_ip}:{port}",
                    )
            except Exception:
                log.exception("Failed recording honeypot alert")


honeypot = HoneypotManager()


# --- 3. Windows Event Log Hunter ---
def hunt_windows_events() -> dict:
    if sys.platform != "win32":
        return {"supported": False, "events": [], "note": "Hanya tersedia di Windows."}
    ps_cmd = (
        "try { "
        "$ev = Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4625,4720,4732,1102; "
        "StartTime=(Get-Date).AddHours(-24)} -MaxEvents 30 -ErrorAction Stop; "
        "$ev | Select-Object Id, TimeCreated, Message | ConvertTo-Json -Compress "
        "} catch { Write-Output 'NO_ACCESS_OR_EMPTY' }"
    )
    try:
        res = subprocess.run(
            ["powershell.exe", "-NoProfile", "-NonInteractive", "-Command", ps_cmd],
            capture_output=True,
            text=True,
            timeout=10,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )
        out = (res.stdout or "").strip()
        if not out or "NO_ACCESS_OR_EMPTY" in out:
            return {
                "supported": True,
                "events": [],
                "note": "Tidak ada event 4625/4720/4732/1102 dalam 24 jam terakhir (atau butuh Run as Administrator untuk membaca Security Log).",
            }
        import json
        parsed = json.loads(out)
        if isinstance(parsed, dict):
            parsed = [parsed]
        labels = {
            4625: ("Failed Logon (Brute-Force Indicator)", "Medium"),
            4720: ("New Windows User Account Created", "High"),
            4732: ("User Added to Local Group (Admin Escalation)", "High"),
            1102: ("Windows Security Audit Log Cleared", "High"),
        }
        events = []
        for item in parsed[:30]:
            eid = int(item.get("Id") or 0)
            label, sev = labels.get(eid, (f"Event {eid}", "Info"))
            events.append({
                "event_id": eid,
                "label": label,
                "severity": sev,
                "message": str(item.get("Message") or "").splitlines()[0][:180],
            })
        return {"supported": True, "events": events, "note": None}
    except Exception as exc:
        return {"supported": True, "events": [], "note": str(exc)}


# --- 4. DNS Cache Phishing Guard ---
SUSPICIOUS_TLD_RE = re.compile(r"\.(xyz|top|click|tk|ml|ga|cf|gq|zip|mov)$", re.I)
PHISH_KEYWORD_RE = re.compile(r"(login-|verify-|secure-bank|free-robux|slotgacor|judol)", re.I)


def inspect_dns_cache() -> dict:
    if sys.platform != "win32":
        return {"total_domains": 0, "flagged": [], "domains": []}
    try:
        res = subprocess.run(
            ["ipconfig", "/displaydns"],
            capture_output=True,
            text=True,
            timeout=8,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )
        raw = res.stdout or ""
    except (subprocess.SubprocessError, OSError):
        return {"total_domains": 0, "flagged": [], "domains": []}

    domains: list[str] = []
    seen: set[str] = set()
    for line in raw.splitlines():
        if "Record Name" in line and ":" in line:
            dom = line.split(":", 1)[1].strip().lower().rstrip(".")
            if dom and "." in dom and dom not in seen:
                seen.add(dom)
                domains.append(dom)

    flagged = []
    for dom in domains:
        if PHISH_KEYWORD_RE.search(dom):
            flagged.append({"domain": dom, "severity": "High", "reason": "Pola kata kunci phishing/spam terdeteksi di cache DNS."})
        elif SUSPICIOUS_TLD_RE.search(dom):
            flagged.append({"domain": dom, "severity": "Low", "reason": "TLD berisiko tinggi sering dipakai domain sementara/phishing."})

    return {"total_domains": len(domains), "flagged": flagged[:30], "domains": domains[:60]}


# --- 5. USB Device Guard ---
def list_usb_devices() -> list[dict]:
    if sys.platform != "win32":
        return []
    ps_cmd = (
        "Get-PnpDevice -Class USB -Status OK -ErrorAction SilentlyContinue | "
        "Select-Object InstanceId, FriendlyName, Manufacturer | ConvertTo-Json -Compress"
    )
    try:
        res = subprocess.run(
            ["powershell.exe", "-NoProfile", "-NonInteractive", "-Command", ps_cmd],
            capture_output=True,
            text=True,
            timeout=8,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )
        out = (res.stdout or "").strip()
        if not out:
            return []
        import json
        parsed = json.loads(out)
        if isinstance(parsed, dict):
            parsed = [parsed]
        return [
            {
                "instance_id": str(d.get("InstanceId") or ""),
                "name": str(d.get("FriendlyName") or "USB Device"),
                "manufacturer": str(d.get("Manufacturer") or "Unknown"),
            }
            for d in parsed
            if d.get("InstanceId")
        ]
    except Exception:
        return []


# --- 6. Suspicious Process Tree / LOLBins Monitor ---
OFFICE_PARENTS = {"winword.exe", "excel.exe", "powerpnt.exe", "outlook.exe", "acrord32.exe", "msaccess.exe"}
LOLBIN_CHILDREN = {"powershell.exe", "pwsh.exe", "cmd.exe", "mshta.exe", "wscript.exe", "cscript.exe", "certutil.exe", "regsvr32.exe"}


def hunt_suspicious_processes() -> list[dict]:
    findings: list[dict] = []
    by_pid: dict[int, dict] = {}
    for proc in psutil.process_iter(["pid", "ppid", "name", "exe"]):
        try:
            info = proc.info
            by_pid[info["pid"]] = info
        except (psutil.NoSuchProcess, psutil.AccessDenied):
            continue

    for pid, info in by_pid.items():
        name = (info.get("name") or "").lower()
        exe = (info.get("exe") or "").lower()
        parent = by_pid.get(info.get("ppid") or -1)
        parent_name = (parent.get("name") or "").lower() if parent else ""

        if parent_name in OFFICE_PARENTS and name in LOLBIN_CHILDREN:
            findings.append({
                "pid": pid,
                "process": info.get("name"),
                "parent": parent.get("name") if parent else "-",
                "exe": info.get("exe") or "-",
                "severity": "High",
                "reason": f"Aplikasi dokumen ({parent_name}) melahirkan proses skrip berbahaya ({name}) — indikasi LOLBin/makro jahat.",
            })
        elif exe and ("\\appdata\\local\\temp\\" in exe or "\\windows\\temp\\" in exe):
            findings.append({
                "pid": pid,
                "process": info.get("name"),
                "parent": parent.get("name") if parent else "-",
                "exe": info.get("exe") or "-",
                "severity": "Medium",
                "reason": "Proses berjalan langsung dari direktori Temp.",
            })
    return findings[:30]
