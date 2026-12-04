import ipaddress
import re
import socket
import subprocess
from concurrent.futures import ThreadPoolExecutor

import psutil

MAC_RE = re.compile(r"^([0-9a-f]{2}:){5}[0-9a-f]{2}$")

# Expanded offline OUI prefix table covering routers, phones, PCs, IoT, cameras, printers, and VMs.
OUI_VENDORS: dict[str, str] = {
    # Google
    "00:1a:11": "Google", "3c:5a:b4": "Google", "f4:f5:d8": "Google", "54:60:09": "Google",
    "a4:77:33": "Google", "d8:6c:63": "Google",
    # Apple
    "00:17:f2": "Apple", "3c:22:fb": "Apple", "a4:83:e7": "Apple", "f0:18:98": "Apple",
    "28:cf:e9": "Apple", "dc:a9:04": "Apple", "ac:bc:32": "Apple", "14:7d:da": "Apple",
    "40:b3:95": "Apple", "70:56:81": "Apple", "88:66:a5": "Apple", "b8:e8:56": "Apple",
    "c8:2a:14": "Apple", "d0:03:4b": "Apple", "f4:5c:89": "Apple",
    # Samsung
    "00:16:32": "Samsung", "28:39:5e": "Samsung", "50:01:bb": "Samsung", "8c:f5:a3": "Samsung",
    "18:3a:2d": "Samsung", "34:23:ba": "Samsung", "5c:f6:dc": "Samsung", "94:35:0a": "Samsung",
    "a8:7c:01": "Samsung", "cc:07:ab": "Samsung", "e4:7c:f9": "Samsung",
    # Xiaomi / Redmi / Poco
    "28:6c:07": "Xiaomi", "64:09:80": "Xiaomi", "78:11:dc": "Xiaomi", "f8:a4:5f": "Xiaomi",
    "0c:1d:af": "Xiaomi", "34:ce:00": "Xiaomi", "50:ec:50": "Xiaomi", "64:cc:2e": "Xiaomi",
    "7c:1d:d9": "Xiaomi", "98:fa:e3": "Xiaomi", "d4:97:0b": "Xiaomi",
    # Oppo / Vivo / Realme / OnePlus
    "1c:77:f6": "OPPO", "2c:5b:b8": "OPPO", "a4:3b:fa": "OPPO", "c0:9f:05": "OPPO",
    "10:f6:81": "Vivo", "48:5f:99": "Vivo", "9c:99:a0": "Vivo", "bc:a5:8b": "Vivo",
    "94:65:2d": "OnePlus", "c0:ee:fb": "OnePlus",
    # Huawei / Honor
    "00:e0:fc": "Huawei", "48:46:fb": "Huawei", "88:28:b3": "Huawei", "04:f9:38": "Huawei",
    "20:f3:a3": "Huawei", "54:89:98": "Huawei", "70:72:3c": "Huawei", "ac:e2:15": "Huawei",
    # Routers & Networking (TP-Link, ZTE, FiberHome, MikroTik, Ubiquiti, D-Link, Netgear, Cisco, Tenda)
    "14:cc:20": "TP-Link", "50:c7:bf": "TP-Link", "b0:4e:26": "TP-Link", "c0:25:e9": "TP-Link",
    "18:d6:c7": "TP-Link", "30:b5:c2": "TP-Link", "54:af:97": "TP-Link", "98:da:c4": "TP-Link",
    "b8:dd:71": "ZTE", "d0:15:4a": "ZTE", "34:4b:50": "ZTE", "74:a7:8e": "ZTE",
    "00:19:c6": "ZTE", "2c:95:7f": "ZTE", "9c:d2:4b": "ZTE",
    "00:0a:c2": "FiberHome", "20:08:ed": "FiberHome", "4c:16:fc": "FiberHome", "a4:9b:cd": "FiberHome",
    "44:d9:e7": "Ubiquiti", "78:8a:20": "Ubiquiti", "fc:ec:da": "Ubiquiti", "24:a4:3c": "Ubiquiti",
    "68:72:51": "Ubiquiti", "80:2a:a8": "Ubiquiti",
    "4c:5e:0c": "MikroTik", "64:d1:54": "MikroTik", "cc:2d:e0": "MikroTik", "d4:ca:6d": "MikroTik",
    "e4:8d:8c": "MikroTik", "74:4d:28": "MikroTik",
    "00:1b:11": "D-Link", "1c:7e:e5": "D-Link", "28:10:7b": "D-Link", "c8:be:19": "D-Link",
    "00:1e:2a": "Netgear", "20:4e:7f": "Netgear", "a0:21:b7": "Netgear", "c4:04:15": "Netgear",
    "c8:3a:35": "Tenda", "d8:32:14": "Tenda", "50:2b:73": "Tenda",
    "00:1a:a1": "Cisco", "00:25:45": "Cisco", "3c:ce:73": "Cisco", "f4:cf:e2": "Cisco",
    "00:1a:1e": "Aruba", "24:de:c6": "Aruba", "9c:1c:12": "Aruba",
    # IoT, SBC, Smart Home, CCTV
    "dc:a6:32": "Raspberry Pi", "b8:27:eb": "Raspberry Pi", "e4:5f:01": "Raspberry Pi", "28:cd:c1": "Raspberry Pi",
    "24:0a:c4": "Espressif", "30:ae:a4": "Espressif", "84:cc:a8": "Espressif", "a0:20:a6": "Espressif",
    "5c:cf:7f": "Espressif", "cc:50:e3": "Espressif", "ec:fa:bc": "Espressif",
    "10:d5:61": "Tuya Smart", "68:57:2d": "Tuya Smart", "d8:1f:12": "Tuya Smart",
    "44:19:b6": "Hikvision", "54:c4:15": "Hikvision", "bc:ad:28": "Hikvision", "c0:56:e3": "Hikvision",
    "3c:ef:8c": "Dahua", "a0:bd:1d": "Dahua", "e0:50:8b": "Dahua",
    "00:11:32": "Synology", "24:5e:be": "QNAP",
    "44:65:0d": "Amazon", "74:c2:46": "Amazon", "fc:65:de": "Amazon",
    # PCs, NICs, Laptops
    "00:1b:21": "Intel", "3c:97:0e": "Intel", "8c:8d:28": "Intel", "a4:34:d9": "Intel",
    "00:1e:67": "Intel", "48:51:b7": "Intel", "7c:7a:91": "Intel", "dc:53:60": "Intel",
    "00:e0:4c": "Realtek", "52:54:00": "QEMU/KVM", "08:00:27": "VirtualBox",
    "00:50:56": "VMware", "00:0c:29": "VMware", "00:15:5d": "Hyper-V",
    "3c:d9:2b": "HP", "a0:d3:c1": "HP", "10:1f:74": "HP", "d4:c9:ef": "HP",
    "f8:b1:56": "Dell", "18:03:73": "Dell", "54:bf:64": "Dell", "b8:ca:3a": "Dell",
    "54:ee:75": "Lenovo", "28:d2:44": "Lenovo", "98:fa:9b": "Lenovo", "c8:5b:76": "Lenovo",
    "04:d4:c4": "ASUS", "2c:56:dc": "ASUS", "b0:6e:bf": "ASUS", "74:d0:2b": "ASUS",
    "00:1d:72": "Acer", "c0:98:79": "Acer", "44:8a:5b": "MSI", "d8:cb:8a": "MSI",
    # Printers & TVs
    "00:00:48": "Epson", "a4:ee:57": "Epson", "00:1e:8f": "Canon", "18:0c:ac": "Canon",
    "00:1b:a9": "Brother", "30:05:5c": "Brother",
    "00:1c:62": "LG Electronics", "34:fc:ef": "LG Electronics",
    "00:1d:ba": "Sony", "fc:f1:52": "Sony", "98:b6:e9": "Nintendo",
}

# Common LAN / IoT ports checked during lightweight local audit.
LOCAL_AUDIT_PORTS: dict[int, tuple[str, str]] = {
    21: ("FTP", "High"),
    22: ("SSH", "Info"),
    23: ("Telnet", "High"),
    80: ("HTTP", "Info"),
    443: ("HTTPS", "Info"),
    445: ("SMB", "Medium"),
    1433: ("MSSQL", "Medium"),
    3306: ("MySQL", "Medium"),
    3389: ("RDP", "Medium"),
    5432: ("PostgreSQL", "Medium"),
    5900: ("VNC", "High"),
    6379: ("Redis", "High"),
    8080: ("HTTP-Alt", "Info"),
}


def normalize_mac(raw: str | None) -> str | None:
    if not raw:
        return None
    mac = raw.strip().lower().replace("-", ":")
    if not MAC_RE.match(mac):
        return None
    first_octet = int(mac[:2], 16)
    # Ignore broadcast, all-zero incomplete entries, and multicast MACs (LSB of first octet = 1).
    if mac in {"ff:ff:ff:ff:ff:ff", "00:00:00:00:00:00"} or (first_octet & 0x01):
        return None
    return mac


def is_randomized_mac(mac: str | None) -> bool:
    """Locally-administered unicast MACs have bit 1 set and bit 0 clear in the first octet."""
    norm = normalize_mac(mac)
    if not norm:
        return False
    first_octet = int(norm[:2], 16)
    return bool(first_octet & 0x02) and not bool(first_octet & 0x01)


def lookup_vendor(mac: str | None) -> str | None:
    norm = normalize_mac(mac)
    if not norm:
        return None
    vendor = OUI_VENDORS.get(norm[:8])
    if vendor:
        return vendor
    if is_randomized_mac(norm):
        return "Randomized MAC (Private)"
    return None


def get_arp_table() -> dict[str, str]:
    result: dict[str, str] = {}
    try:
        output = subprocess.run(
            ["arp", "-a"],
            capture_output=True,
            text=True,
            timeout=10,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        ).stdout
        for line in output.splitlines():
            parts = line.split()
            if len(parts) >= 2 and parts[0].count(".") == 3:
                try:
                    ip_obj = ipaddress.IPv4Address(parts[0])
                except ValueError:
                    continue
                if ip_obj.is_multicast or ip_obj.is_unspecified or parts[0].endswith(".255"):
                    continue
                mac = normalize_mac(parts[1])
                if mac:
                    result[parts[0]] = mac
    except (subprocess.SubprocessError, OSError):
        pass
    return result


def _local_interface_mac(local_ip: str) -> str | None:
    for addrs in psutil.net_if_addrs().values():
        has_ip = any(a.family == socket.AF_INET and a.address == local_ip for a in addrs)
        if not has_ip:
            continue
        for addr in addrs:
            mac = normalize_mac(addr.address)
            if mac:
                return mac
    return None


def classify_device(
    mac: str | None,
    hostname: str | None,
    vendor: str | None = None,
    is_gateway: bool = False,
    is_self: bool = False,
) -> str:
    if is_gateway:
        return "Router"
    name = (hostname or "").lower()
    vend = (vendor or "").lower()
    if any(token in name for token in ("router", "gateway", "modem", "mikrotik", "openwrt", "unifi")):
        return "Router"
    if any(token in name for token in ("iphone", "ipad", "android", "galaxy", "pixel", "redmi", "poco", "oppo", "vivo")):
        return "Smartphone"
    if any(token in name for token in ("printer", "hp-", "canon", "epson", "brother", "laserjet")):
        return "Printer"
    if any(token in name for token in ("tv", "roku", "bravia", "chromecast", "webos", "tizen")):
        return "Smart TV"
    if any(token in name for token in ("laptop", "notebook", "macbook", "thinkpad")):
        return "Laptop"
    if any(token in name for token in ("desktop", "pc-", "workstation", "win10", "win11")):
        return "Desktop"
    if any(v in vend for v in ("hikvision", "dahua")):
        return "IP Camera"
    if any(v in vend for v in ("synology", "qnap")):
        return "NAS / Storage"
    if any(v in vend for v in ("espressif", "raspberry", "tuya")):
        return "IoT Device"
    if any(v in vend for v in ("epson", "canon", "brother")):
        return "Printer"
    if any(v in vend for v in ("tp-link", "ubiquiti", "mikrotik", "zte", "fiberhome", "tenda", "d-link", "netgear", "cisco", "aruba")):
        return "Network / Router"
    if any(v in vend for v in ("xiaomi", "samsung", "oppo", "vivo", "oneplus")) or is_randomized_mac(mac):
        return "Mobile / Wi-Fi Client"
    if is_self:
        return "This PC"
    return "Unknown Device"


def _probe_tcp_port(ip: str, port: int, timeout: float = 0.35) -> dict | None:
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.settimeout(timeout)
            if sock.connect_ex((ip, port)) == 0:
                service, risk = LOCAL_AUDIT_PORTS.get(port, ("Unknown", "Info"))
                return {"port": port, "service": service, "risk": risk}
    except OSError:
        return None
    return None


def audit_device_ports(ip: str, timeout: float = 0.35) -> list[dict]:
    """Lightweight TCP connect check for common risky ports on a private LAN IP."""
    try:
        addr = ipaddress.IPv4Address(ip)
    except ValueError:
        return []
    if not (addr.is_private or addr.is_loopback):
        return []
    ports = list(LOCAL_AUDIT_PORTS.keys())
    with ThreadPoolExecutor(max_workers=len(ports)) as pool:
        results = list(pool.map(lambda p: _probe_tcp_port(ip, p, timeout), ports))
    return sorted([item for item in results if item is not None], key=lambda item: item["port"])


def get_local_listening_ports() -> list[dict]:
    """Return TCP ports currently listening on this host via psutil."""
    entries: list[dict] = []
    seen: set[tuple[str, int, int | None]] = set()
    try:
        connections = psutil.net_connections(kind="tcp")
    except (psutil.AccessDenied, OSError, RuntimeError):
        return []
    for conn in connections:
        if conn.status != psutil.CONN_LISTEN or not conn.laddr:
            continue
        ip = conn.laddr.ip
        port = conn.laddr.port
        pid = conn.pid
        key = (ip, port, pid)
        if key in seen:
            continue
        seen.add(key)
        process_name = "System"
        if pid:
            try:
                process_name = psutil.Process(pid).name()
            except (psutil.NoSuchProcess, psutil.AccessDenied):
                process_name = f"PID {pid}"
        exposed = ip in {"0.0.0.0", "::", "*"}
        service, base_risk = LOCAL_AUDIT_PORTS.get(port, ("Custom", "Info"))
        risk = base_risk if exposed else "Info"
        if exposed and base_risk == "Info" and port not in {80, 443, 5173, 8000}:
            risk = "Low"
        entries.append({
            "ip": ip,
            "port": port,
            "pid": pid,
            "process": process_name,
            "service": service,
            "exposed": exposed,
            "risk": risk,
        })
    entries.sort(key=lambda item: (not item["exposed"], item["port"]))
    return entries


def get_local_outbound_connections(limit: int = 40) -> list[dict]:
    """Return active ESTABLISHED outbound TCP connections on this host via psutil."""
    entries: list[dict] = []
    seen: set[tuple[str, int, int | None]] = set()
    try:
        connections = psutil.net_connections(kind="tcp")
    except (psutil.AccessDenied, OSError, RuntimeError):
        return []
    for conn in connections:
        if conn.status != psutil.CONN_ESTABLISHED or not conn.raddr or not conn.laddr:
            continue
        remote_ip = conn.raddr.ip
        remote_port = conn.raddr.port
        pid = conn.pid
        key = (remote_ip, remote_port, pid)
        if key in seen:
            continue
        seen.add(key)
        process_name = "System"
        if pid:
            try:
                process_name = psutil.Process(pid).name()
            except (psutil.NoSuchProcess, psutil.AccessDenied):
                process_name = f"PID {pid}"
        try:
            ip_obj = ipaddress.ip_address(remote_ip)
            is_private = ip_obj.is_private or ip_obj.is_loopback
        except ValueError:
            is_private = False
        risk = "Info"
        if not is_private and remote_port in {23, 21, 445, 3389, 5900, 4444, 6667}:
            risk = "High"
        elif not is_private and remote_port not in {80, 443, 53, 123, 993, 587, 465, 8443}:
            risk = "Low"
        entries.append({
            "local_ip": conn.laddr.ip,
            "local_port": conn.laddr.port,
            "remote_ip": remote_ip,
            "remote_port": remote_port,
            "pid": pid,
            "process": process_name,
            "is_private": is_private,
            "risk": risk,
        })
    entries.sort(key=lambda item: (item["risk"] != "High", item["is_private"], item["remote_port"]))
    return entries[:limit]


def _ping_host(address: str) -> bool:
    try:
        result = subprocess.run(
            ["ping", "-n", "1", "-w", "350", address],
            capture_output=True,
            timeout=1.5,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )
        if result.returncode != 0:
            return False
        # On Windows `ping` can return 0 even when a router replies "Destination host unreachable".
        out = result.stdout.decode("ascii", errors="ignore").lower()
        return "ttl=" in out
    except (subprocess.SubprocessError, OSError):
        return False


def _resolve_hostname(address: str) -> str | None:
    try:
        return socket.gethostbyaddr(address)[0]
    except (socket.herror, socket.gaierror, OSError):
        return None


def discover_local_subnet(
    local_ip: str,
    subnet_mask: str,
    gateway: str | None = None,
    scan_ports: bool = False,
) -> list[dict]:
    try:
        network = ipaddress.IPv4Network(f"{local_ip}/{subnet_mask}", strict=False)
    except ValueError:
        return []
    if network.num_addresses > 1024:
        return []

    hosts = [str(ip) for ip in network.hosts()]
    workers = min(64, max(8, len(hosts)))

    # Sweep first so Windows populates the ARP cache before we read it.
    with ThreadPoolExecutor(max_workers=workers) as pool:
        ping_ok = {ip for ip, alive in zip(hosts, pool.map(_ping_host, hosts)) if alive}

    arp = get_arp_table()
    self_mac = _local_interface_mac(local_ip)
    if self_mac:
        arp[local_ip] = self_mac
    ping_ok.add(local_ip)

    # Include hosts that answered ARP even if their firewall dropped ICMP echo.
    active_ips = sorted(
        ping_ok | {ip for ip in arp if ipaddress.IPv4Address(ip) in network and ip in set(hosts)},
        key=lambda item: ipaddress.IPv4Address(item),
    )

    with ThreadPoolExecutor(max_workers=min(16, max(4, len(active_ips)))) as pool:
        hostnames = dict(zip(active_ips, pool.map(_resolve_hostname, active_ips)))

    devices: list[dict] = []
    for address in active_ips:
        mac = arp.get(address) or "UNKNOWN"
        hostname = hostnames.get(address)
        if address == local_ip and not hostname:
            hostname = socket.gethostname()
        vendor = lookup_vendor(mac)
        open_ports = audit_device_ports(address) if scan_ports else None
        devices.append({
            "ip": address,
            "mac": mac,
            "hostname": hostname,
            "vendor": vendor,
            "device_type": classify_device(
                mac,
                hostname,
                vendor=vendor,
                is_gateway=(address == gateway),
                is_self=(address == local_ip),
            ),
            "status": "DEVICE ONLINE",
            "open_ports": open_ports,
        })
    return devices
