import ipaddress
import json
import re
import socket
import subprocess
import sys

import psutil

MAC_RE = re.compile(r"^([0-9a-f]{2}:){5}[0-9a-f]{2}$")
VIRTUAL_KEYWORDS = (
    "virtual", "hyper-v", "vmware", "virtualbox", "loopback", "tap-", "tun",
    "wireguard", "tailscale", "zerotier", "wsl", "bluetooth", "npcap",
)


def _norm_mac(value: str | None) -> str | None:
    if not value:
        return None
    mac = value.strip().lower().replace("-", ":")
    return mac if MAC_RE.match(mac) and mac not in {"ff:ff:ff:ff:ff:ff", "00:00:00:00:00:00"} else None


def _run_ps(script: str) -> str:
    result = subprocess.run(
        ["powershell.exe", "-NoProfile", "-NonInteractive", "-Command", script],
        capture_output=True,
        text=True,
        timeout=15,
        creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
    )
    return result.stdout.strip()


def _parse_wlan_interfaces(raw: str) -> dict[str, dict[str, str]]:
    """Parse `netsh wlan show interfaces` grouped by interface name.

    Works even on non-English Windows where some labels change, while BSSID, signal %,
    and standard auth/cipher tokens stay recognizable.
    """
    blocks: dict[str, dict[str, str]] = {}
    current: dict[str, str] = {}
    for line in raw.splitlines():
        if ":" not in line:
            continue
        key, value = line.split(":", 1)
        k = key.strip().lower()
        v = value.strip()
        if not v:
            continue
        if k in {"name", "nama"}:
            if current.get("name"):
                blocks[current["name"].lower()] = current
            current = {"name": v}
            continue
        if k == "ssid" or (k.endswith("ssid") and "bssid" not in k):
            current["ssid"] = v
        elif "bssid" in k:
            mac = _norm_mac(v)
            if mac:
                current["bssid"] = mac
        elif k in {"state", "status", "keadaan"}:
            current["state"] = v.lower()
        elif k in {"network type", "jenis jaringan"}:
            current["network_type"] = v
        elif k in {"authentication", "autentikasi"}:
            current["authentication"] = v
        elif k in {"cipher", "sandi"}:
            current["cipher"] = v
        elif k in {"signal", "sinyal"} or v.endswith("%"):
            if v.endswith("%"):
                current["signal"] = v
    if current.get("name"):
        blocks[current["name"].lower()] = current
    return blocks


def _arp_lookup(ip: str) -> str | None:
    try:
        subprocess.run(
            ["ping", "-n", "1", "-w", "250", ip],
            capture_output=True,
            timeout=2,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )
        out = subprocess.run(
            ["arp", "-a", ip],
            capture_output=True,
            text=True,
            timeout=5,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        ).stdout
        for line in out.splitlines():
            parts = line.split()
            if len(parts) >= 2 and parts[0] == ip:
                mac = _norm_mac(parts[1])
                if mac:
                    return mac
    except (subprocess.SubprocessError, OSError):
        pass
    return None


def _psutil_fallback(info: dict) -> dict:
    stats = psutil.net_if_stats()
    for iface, addrs in psutil.net_if_addrs().items():
        low = iface.lower()
        if any(tok in low for tok in VIRTUAL_KEYWORDS):
            continue
        st = stats.get(iface)
        if st and not st.isup:
            continue
        for addr in addrs:
            if addr.family == socket.AF_INET and not addr.address.startswith(("127.", "169.254.")):
                info["local_ip"] = addr.address
                info["subnet_mask"] = addr.netmask
                info["interface_name"] = iface
                info["status"] = "CONNECTED"
                info["connection_type"] = (
                    "Wi-Fi" if any(w in low for w in ("wi-fi", "wlan", "wireless")) else "Ethernet"
                )
                return info
    return info


def get_wifi_info() -> dict:
    info = {
        "ssid": None,
        "bssid": None,
        "local_ip": None,
        "subnet_mask": None,
        "gateway": None,
        "gateway_mac": None,
        "dns": None,
        "interface_name": None,
        "status": "DISCONNECTED",
        "network_type": "Unknown",
        "connection_type": None,
        "authentication": None,
        "cipher": None,
        "signal": None,
    }
    if sys.platform != "win32":
        return _psutil_fallback(info)

    ps_script = r"""
$r = @{}
$routes = Get-NetRoute -AddressFamily IPv4 -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue |
  Where-Object { $_.NextHop -and $_.NextHop -ne '0.0.0.0' } |
  Sort-Object { $_.RouteMetric + $_.InterfaceMetric }
$chosen = $null
foreach ($rt in $routes) {
  $ad = Get-NetAdapter -InterfaceIndex $rt.InterfaceIndex -ErrorAction SilentlyContinue
  if ($ad -and $ad.Status -eq 'Up' -and $ad.InterfaceDescription -notmatch 'Virtual|Hyper-V|VMware|VirtualBox|Loopback|TAP|WireGuard|Tailscale|ZeroTier|WSL') {
    $chosen = $rt; break
  }
}
if (-not $chosen) { $chosen = $routes | Select-Object -First 1 }
if ($chosen) {
  $idx = $chosen.InterfaceIndex
  $r.gateway = $chosen.NextHop
  $ip = Get-NetIPAddress -InterfaceIndex $idx -AddressFamily IPv4 -ErrorAction SilentlyContinue |
    Where-Object { $_.IPAddress -notlike '127.*' -and $_.IPAddress -notlike '169.254.*' } |
    Select-Object -First 1
  $ad = Get-NetAdapter -InterfaceIndex $idx -ErrorAction SilentlyContinue
  $prof = Get-NetConnectionProfile -InterfaceIndex $idx -ErrorAction SilentlyContinue | Select-Object -First 1
  $dns = Get-DnsClientServerAddress -InterfaceIndex $idx -AddressFamily IPv4 -ErrorAction SilentlyContinue |
    Select-Object -ExpandProperty ServerAddresses -Unique
  $gwNeighbor = Get-NetNeighbor -InterfaceIndex $idx -IPAddress $chosen.NextHop -ErrorAction SilentlyContinue |
    Select-Object -First 1
  if ($ip) {
    $r.local_ip = $ip.IPAddress
    $r.subnet_prefix = $ip.PrefixLength
    $r.interface_name = $ip.InterfaceAlias
  }
  if ($ad) {
    $r.media = "$($ad.PhysicalMediaType) $($ad.MediaType)"
    if (-not $r.interface_name) { $r.interface_name = $ad.Name }
  }
  if ($prof) { $r.profile_name = $prof.Name }
  if ($dns) { $r.dns = (@($dns) -join ', ') }
  if ($gwNeighbor -and $gwNeighbor.LinkLayerAddress) { $r.gateway_mac = $gwNeighbor.LinkLayerAddress }
}
$r | ConvertTo-Json -Compress
"""
    try:
        raw = _run_ps(ps_script)
        data = json.loads(raw) if raw else {}
        if data.get("local_ip"):
            info["local_ip"] = data.get("local_ip")
            info["gateway"] = data.get("gateway")
            info["gateway_mac"] = _norm_mac(data.get("gateway_mac"))
            info["dns"] = data.get("dns")
            info["interface_name"] = data.get("interface_name")
            info["status"] = "CONNECTED"
            prefix = data.get("subnet_prefix")
            if prefix is not None:
                info["subnet_mask"] = str(ipaddress.IPv4Network(f"0.0.0.0/{int(prefix)}").netmask)
            media = (data.get("media") or "").lower()
            iface_low = (info["interface_name"] or "").lower()
            is_wifi = "802.11" in media or "wireless" in media or "wi-fi" in iface_low or "wlan" in iface_low
            info["connection_type"] = "Wi-Fi" if is_wifi else "Ethernet"
            info["network_type"] = "Infrastructure" if is_wifi else "Wired LAN"
    except (subprocess.SubprocessError, json.JSONDecodeError, OSError, ValueError):
        pass

    if info["status"] != "CONNECTED":
        _psutil_fallback(info)

    try:
        netsh_out = subprocess.run(
            ["netsh", "wlan", "show", "interfaces"],
            capture_output=True,
            text=True,
            timeout=10,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        ).stdout
        wlan_map = _parse_wlan_interfaces(netsh_out)
        iface_key = (info["interface_name"] or "").lower()
        wlan = wlan_map.get(iface_key)
        if not wlan:
            wlan = next(
                (item for item in wlan_map.values()
                 if item.get("bssid") or item.get("state") in {"connected", "terhubung"}),
                None,
            )
        if wlan and (info["connection_type"] == "Wi-Fi" or info["status"] != "CONNECTED"):
            is_wlan_up = bool(wlan.get("bssid")) or wlan.get("state") in {"connected", "terhubung"}
            if is_wlan_up and (not iface_key or wlan.get("name", "").lower() == iface_key):
                info["ssid"] = wlan.get("ssid") or info["ssid"]
                info["bssid"] = wlan.get("bssid") or info["bssid"]
                info["network_type"] = wlan.get("network_type") or "Infrastructure"
                info["connection_type"] = "Wi-Fi"
                info["authentication"] = wlan.get("authentication")
                info["cipher"] = wlan.get("cipher")
                info["signal"] = wlan.get("signal")
    except (subprocess.SubprocessError, OSError):
        pass

    if info["status"] == "CONNECTED" and info["gateway"] and not info["gateway_mac"]:
        info["gateway_mac"] = _arp_lookup(info["gateway"])

    return info
