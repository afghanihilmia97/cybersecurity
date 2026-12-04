"""Windows Host Hardening & Persistence Auditor (Firewall, Defender, RDP, SMBv1, Registry Run)."""
import re
import subprocess
import sys
from datetime import datetime, timezone

SUSPICIOUS_STARTUP_RE = re.compile(
    r"(powershell.*-enc|powershell.*hidden|mshta|wscript|cscript|\\temp\\|cmd\.exe\s*/c|rundll32.*javascript)",
    re.I,
)


def _check_firewall_profiles() -> dict:
    if sys.platform != "win32":
        return {"id": "firewall", "title": "Windows Defender Firewall", "status": "INFO", "detail": "Hanya tersedia di Windows."}
    try:
        res = subprocess.run(
            ["netsh", "advfirewall", "show", "allprofiles", "state"],
            capture_output=True,
            text=True,
            timeout=8,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )
        out = res.stdout or ""
        states = re.findall(r"State\s+(ON|OFF)", out, re.I)
        if not states:
            return {"id": "firewall", "title": "Windows Defender Firewall", "status": "WARN", "detail": "Status profil firewall tidak terbaca."}
        off_count = sum(1 for s in states if s.upper() == "OFF")
        if off_count == 0:
            return {
                "id": "firewall",
                "title": "Windows Defender Firewall",
                "status": "PASS",
                "detail": f"Seluruh {len(states)} profil firewall (Domain/Private/Public) aktif (ON).",
            }
        return {
            "id": "firewall",
            "title": "Windows Defender Firewall",
            "status": "FAIL",
            "detail": f"{off_count} dari {len(states)} profil Windows Firewall dalam kondisi OFF.",
            "recommendation": "Aktifkan seluruh profil Windows Defender Firewall di Windows Security.",
        }
    except Exception as exc:
        return {"id": "firewall", "title": "Windows Defender Firewall", "status": "WARN", "detail": str(exc)}


def _check_defender() -> dict:
    if sys.platform != "win32":
        return {"id": "defender", "title": "Windows Defender Real-Time", "status": "INFO", "detail": "Hanya tersedia di Windows."}
    try:
        res = subprocess.run(
            [
                "powershell.exe",
                "-NoProfile",
                "-NonInteractive",
                "-Command",
                "(Get-MpComputerStatus).RealTimeProtectionEnabled",
            ],
            capture_output=True,
            text=True,
            timeout=8,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )
        val = (res.stdout or "").strip().lower()
        if val == "true":
            return {
                "id": "defender",
                "title": "Windows Defender Real-Time Protection",
                "status": "PASS",
                "detail": "Proteksi antivirus real-time Windows Defender aktif.",
            }
        if val == "false":
            return {
                "id": "defender",
                "title": "Windows Defender Real-Time Protection",
                "status": "FAIL",
                "detail": "Real-Time Protection Windows Defender nonaktif.",
                "recommendation": "Aktifkan Real-Time Protection di Windows Security (kecuali memakai antivirus pihak ketiga).",
            }
        return {
            "id": "defender",
            "title": "Windows Defender Real-Time Protection",
            "status": "INFO",
            "detail": "Status Defender tidak terbaca (kemungkinan dikelola antivirus lain atau sandbox).",
        }
    except Exception:
        return {
            "id": "defender",
            "title": "Windows Defender Real-Time Protection",
            "status": "INFO",
            "detail": "Tidak dapat membaca status Get-MpComputerStatus.",
        }


def _check_rdp_and_smb() -> list[dict]:
    if sys.platform != "win32":
        return []
    import winreg

    checks: list[dict] = []
    # RDP check
    try:
        with winreg.OpenKey(
            winreg.HKEY_LOCAL_MACHINE,
            r"SYSTEM\CurrentControlSet\Control\Terminal Server",
        ) as key:
            deny, _ = winreg.QueryValueEx(key, "fDenyTSConnections")
        if int(deny) == 1:
            checks.append({
                "id": "rdp",
                "title": "Remote Desktop (RDP) Exposure",
                "status": "PASS",
                "detail": "Remote Desktop (RDP) nonaktif, mengurangi permukaan serangan brute-force port 3389.",
            })
        else:
            checks.append({
                "id": "rdp",
                "title": "Remote Desktop (RDP) Exposure",
                "status": "WARN",
                "detail": "Remote Desktop (RDP) aktif di perangkat ini.",
                "recommendation": "Matikan RDP jika tidak digunakan, atau batasi hanya lewat VPN dan NLA.",
            })
    except OSError:
        pass

    # SMBv1 check
    try:
        with winreg.OpenKey(
            winreg.HKEY_LOCAL_MACHINE,
            r"SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters",
        ) as key:
            smb1, _ = winreg.QueryValueEx(key, "SMB1")
        if int(smb1) == 0:
            checks.append({
                "id": "smbv1",
                "title": "Protokol Lawas SMBv1",
                "status": "PASS",
                "detail": "SMBv1 dinonaktifkan secara eksplisit.",
            })
        else:
            checks.append({
                "id": "smbv1",
                "title": "Protokol Lawas SMBv1",
                "status": "FAIL",
                "detail": "SMBv1 aktif — rentan terhadap eksploitasi jaringan lawas (seperti EternalBlue).",
                "recommendation": "Nonaktifkan SMBv1 melalui Windows Features atau Set-SmbServerConfiguration -EnableSMB1Protocol $false.",
            })
    except FileNotFoundError:
        checks.append({
            "id": "smbv1",
            "title": "Protokol Lawas SMBv1",
            "status": "PASS",
            "detail": "Tidak ada aktivasi SMBv1 kustom pada registry (default aman Windows 10/11).",
        })
    except OSError:
        pass

    return checks


def _inspect_startup_persistence() -> list[dict]:
    if sys.platform != "win32":
        return []
    import winreg

    entries: list[dict] = []
    locations = (
        ("HKCU\\Run", winreg.HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\Run"),
        ("HKLM\\Run", winreg.HKEY_LOCAL_MACHINE, r"Software\Microsoft\Windows\CurrentVersion\Run"),
    )
    for scope, root, path in locations:
        try:
            with winreg.OpenKey(root, path) as key:
                idx = 0
                while True:
                    try:
                        name, val, _ = winreg.EnumValue(key, idx)
                    except OSError:
                        break
                    idx += 1
                    cmd = str(val)
                    suspicious = bool(SUSPICIOUS_STARTUP_RE.search(cmd))
                    entries.append({
                        "scope": scope,
                        "name": str(name),
                        "command": cmd[:260],
                        "suspicious": suspicious,
                    })
        except OSError:
            continue
    return entries


def run_host_audit() -> dict:
    checks = [_check_firewall_profiles(), _check_defender(), *_check_rdp_and_smb()]
    startup = _inspect_startup_persistence()
    suspicious_startup = [e for e in startup if e["suspicious"]]
    if suspicious_startup:
        checks.append({
            "id": "persistence",
            "title": "Startup / Persistence Windows",
            "status": "FAIL",
            "detail": f"Ditemukan {len(suspicious_startup)} entri auto-start mencurigakan di Registry Run.",
            "recommendation": "Periksa daftar startup di bawah dan hapus entri yang tidak Anda kenali.",
        })
    else:
        checks.append({
            "id": "persistence",
            "title": "Startup / Persistence Windows",
            "status": "PASS",
            "detail": f"{len(startup)} entri Registry Run diperiksa, tidak ada pola skrip mencurigakan.",
        })

    score = 100
    for chk in checks:
        if chk["status"] == "FAIL":
            score -= 25
        elif chk["status"] == "WARN":
            score -= 10
    score = max(0, score)

    return {
        "audited_at": datetime.now(timezone.utc).isoformat(),
        "score": score,
        "checks": checks,
        "startup_entries": startup,
        "suspicious_startup_count": len(suspicious_startup),
    }
