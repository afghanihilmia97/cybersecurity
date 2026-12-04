"""Windows Defender Firewall quarantine helper for blocking/unblocking remote IPs on this host."""
import ipaddress
import subprocess
import sys


def validate_block_ip(raw_ip: str) -> str:
    ip_obj = ipaddress.ip_address(raw_ip.strip())
    if ip_obj.is_loopback or ip_obj.is_unspecified:
        raise ValueError("Tidak dapat memblokir alamat loopback (127.0.0.1 / ::1).")
    return str(ip_obj)


def _rule_name(ip: str) -> str:
    return f"AINetSec-Block-{ip.replace(':', '_')}"


def apply_windows_firewall_block(ip: str) -> dict:
    clean_ip = validate_block_ip(ip)
    rule = _rule_name(clean_ip)
    if sys.platform != "win32":
        return {"applied": False, "rule_name": rule, "error": "Windows Firewall hanya tersedia di Windows."}

    errors: list[str] = []
    for direction in ("out", "in"):
        cmd = [
            "netsh",
            "advfirewall",
            "firewall",
            "add",
            "rule",
            f"name={rule}-{direction}",
            f"dir={direction}",
            "action=block",
            f"remoteip={clean_ip}",
            "enable=yes",
        ]
        res = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=10,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )
        if res.returncode != 0:
            msg = (res.stdout + " " + res.stderr).strip()
            if "elevation" in msg.lower() or "administrator" in msg.lower():
                errors.append(
                    "Butuh hak Administrator Windows untuk menulis rule Firewall. "
                    "Jalankan start.bat dengan 'Run as administrator' agar blokir aktif di OS."
                )
            else:
                errors.append(msg or f"netsh gagal (kode {res.returncode})")
            break

    if errors:
        return {"applied": False, "rule_name": rule, "error": errors[0]}
    return {"applied": True, "rule_name": rule, "error": None}


def remove_windows_firewall_block(ip: str) -> dict:
    clean_ip = validate_block_ip(ip)
    rule = _rule_name(clean_ip)
    if sys.platform != "win32":
        return {"removed": False, "error": "Windows Firewall hanya tersedia di Windows."}

    for direction in ("out", "in"):
        subprocess.run(
            ["netsh", "advfirewall", "firewall", "delete", "rule", f"name={rule}-{direction}"],
            capture_output=True,
            text=True,
            timeout=10,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )
    return {"removed": True, "error": None}
