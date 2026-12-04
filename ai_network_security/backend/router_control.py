"""Optional router integration (MikroTik REST API / OpenWrt SSH) with manual IndiHome guide fallback."""
import logging
import re

import requests

log = logging.getLogger("router_control")
MAC_RE = re.compile(r"^([0-9a-f]{2}:){5}[0-9a-f]{2}$")


def _clean_mac(mac: str | None) -> str | None:
    if not mac:
        return None
    norm = mac.strip().lower().replace("-", ":")
    return norm if MAC_RE.match(norm) else None


def router_block_device(
    *,
    router_type: str,
    host: str,
    username: str,
    password: str,
    mac: str | None,
    ip: str | None,
    block: bool,
) -> dict:
    """Block or unblock a device via configured router API/SSH, or return manual guidance."""
    rtype = (router_type or "manual").lower().strip()
    norm_mac = _clean_mac(mac)

    if rtype == "manual" or not host or not username or not password:
        return {
            "mode": "manual",
            "applied_on_router": False,
            "message": (
                "Router belum terhubung ke API/SSH. Perangkat ditandai di dashboard; "
                "salin MAC dan blokir melalui halaman admin router."
            ),
        }

    if rtype == "mikrotik":
        if not norm_mac:
            raise ValueError("MAC address valid diperlukan untuk memblokir di MikroTik.")
        base = host if host.startswith(("http://", "https://")) else f"http://{host}"
        url = f"{base.rstrip('/')}/rest/ip/firewall/filter"
        comment = f"ai-netsec-block-{norm_mac}"
        auth = (username, password)
        if block:
            resp = requests.put(
                url,
                auth=auth,
                json={
                    "chain": "forward",
                    "src-mac-address": norm_mac.upper(),
                    "action": "drop",
                    "comment": comment,
                },
                timeout=10,
                verify=False,
            )
            if not resp.ok:
                raise RuntimeError(f"MikroTik REST API error HTTP {resp.status_code}: {resp.text[:160]}")
            return {
                "mode": "mikrotik",
                "applied_on_router": True,
                "message": f"Aturan firewall DROP untuk MAC {norm_mac} berhasil ditambahkan di MikroTik.",
            }
        # Unblock: find rule by comment and delete it.
        existing = requests.get(url, auth=auth, params={"comment": comment}, timeout=10, verify=False)
        if existing.ok:
            for item in existing.json():
                rule_id = item.get(".id")
                if rule_id:
                    requests.delete(f"{url}/{rule_id}", auth=auth, timeout=10, verify=False)
        return {
            "mode": "mikrotik",
            "applied_on_router": True,
            "message": f"Aturan blokir untuk MAC {norm_mac} dihapus dari MikroTik.",
        }

    if rtype == "openwrt":
        if not norm_mac:
            raise ValueError("MAC address valid diperlukan untuk memblokir di OpenWrt.")
        try:
            import paramiko
        except ImportError as exc:
            raise RuntimeError("Konektor OpenWrt SSH membutuhkan paket 'paramiko' (pip install paramiko).") from exc
        rule_name = f"ainetsec_{norm_mac.replace(':', '')}"
        client = paramiko.SSHClient()
        client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
        try:
            client.connect(hostname=host, port=22, username=username, password=password, timeout=10)
            if block:
                cmd = (
                    f"uci set firewall.{rule_name}=rule && "
                    f"uci set firewall.{rule_name}.name='Block {norm_mac}' && "
                    f"uci set firewall.{rule_name}.src='lan' && "
                    f"uci set firewall.{rule_name}.dest='wan' && "
                    f"uci set firewall.{rule_name}.src_mac='{norm_mac}' && "
                    f"uci set firewall.{rule_name}.target='REJECT' && "
                    f"uci commit firewall && /etc/init.d/firewall reload"
                )
            else:
                cmd = (
                    f"uci delete firewall.{rule_name} 2>/dev/null; "
                    f"uci commit firewall && /etc/init.d/firewall reload"
                )
            _, stdout, stderr = client.exec_command(cmd, timeout=15)
            exit_code = stdout.channel.recv_exit_status()
            if exit_code != 0:
                err = stderr.read().decode("utf-8", errors="ignore").strip()
                raise RuntimeError(err or f"Perintah OpenWrt gagal (exit {exit_code})")
        finally:
            client.close()
        return {
            "mode": "openwrt",
            "applied_on_router": True,
            "message": (
                f"MAC {norm_mac} berhasil {'diblokir' if block else 'dibuka blokirnya'} di firewall OpenWrt."
            ),
        }

    return {
        "mode": "manual",
        "applied_on_router": False,
        "message": "Tipe router tidak dikenali; gunakan pemblokiran manual melalui halaman admin router.",
    }
