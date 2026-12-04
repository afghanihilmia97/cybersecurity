import argparse
import logging
import os
import socket
import time
from urllib.parse import urlparse

import requests

from .network_discovery import discover_local_subnet
from .wifi_monitor import get_wifi_info

log = logging.getLogger("agent")


def _session_for(base_url: str, api_key: str | None) -> requests.Session:
    session = requests.Session()
    if (urlparse(base_url).hostname or "").lower() in {"127.0.0.1", "localhost", "::1"}:
        # Never route local loopback API calls through system or corporate HTTP proxies.
        session.trust_env = False
    if api_key:
        session.headers["X-API-Key"] = api_key
    return session


def _remote_settings(session: requests.Session, base: str) -> dict:
    try:
        resp = session.get(f"{base}/api/settings", timeout=5)
        if resp.ok:
            return resp.json()
    except requests.RequestException:
        pass
    return {}


def run_once(
    api_url: str,
    api_key: str | None = None,
    force_port_scan: bool = False,
    node_name: str | None = None,
) -> dict:
    base = api_url.rstrip("/")
    resolved_node = (node_name or os.getenv("AI_SECURITY_NODE_NAME") or socket.gethostname() or "Default").strip()
    session = _session_for(base, api_key or os.getenv("AI_SECURITY_API_KEY"))
    settings = _remote_settings(session, base)
    if str(settings.get("monitoring_enabled", "true")).lower() == "false":
        log.info("Monitoring is paused in settings; skipping cycle.")
        return {"skipped": True}

    scan_ports = force_port_scan or str(settings.get("port_scan_enabled", "false")).lower() == "true"
    network = get_wifi_info()
    network["node_name"] = resolved_node
    session.post(f"{base}/api/networks", json=network, timeout=10).raise_for_status()

    discovered: list[dict] = []
    if network["status"] == "CONNECTED" and network["local_ip"] and network["subnet_mask"]:
        discovered = discover_local_subnet(
            network["local_ip"],
            network["subnet_mask"],
            gateway=network.get("gateway"),
            scan_ports=scan_ports,
        )
        scan_payload = {
            "node_name": resolved_node,
            "ssid": network.get("ssid"),
            "bssid": network.get("bssid"),
            "gateway": network.get("gateway"),
            "gateway_mac": network.get("gateway_mac"),
            "devices": discovered,
        }
        session.post(
            f"{base}/api/devices/scan",
            json=scan_payload,
            timeout=25,
        ).raise_for_status()

    log.info(
        "[%s] Reported %s (%s) with %d active devices",
        resolved_node,
        network.get("ssid") or network.get("interface_name") or "offline",
        network["status"],
        len(discovered),
    )
    return {"node_name": resolved_node, "network": network, "devices": len(discovered)}


def main() -> None:
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s [%(levelname)s] %(message)s",
        datefmt="%H:%M:%S",
    )
    parser = argparse.ArgumentParser(description="Local network & Wi-Fi security agent")
    parser.add_argument("--api-url", default=os.getenv("AI_SECURITY_API_URL", "http://127.0.0.1:8000"))
    parser.add_argument("--api-key", default=os.getenv("AI_SECURITY_API_KEY"))
    parser.add_argument("--node", default=os.getenv("AI_SECURITY_NODE_NAME", socket.gethostname()))
    parser.add_argument("--interval", type=int, default=30)
    parser.add_argument("--once", action="store_true")
    parser.add_argument("--scan-ports", action="store_true")
    args = parser.parse_args()

    if args.once:
        run_once(args.api_url, args.api_key, force_port_scan=args.scan_ports, node_name=args.node)
        return

    log.info("Starting agent loop (%s) against %s every %ds", args.node, args.api_url, args.interval)
    while True:
        try:
            run_once(args.api_url, args.api_key, force_port_scan=args.scan_ports, node_name=args.node)
        except requests.RequestException as exc:
            log.warning("API communication failed: %s", exc)
        except Exception:
            log.exception("Unexpected error during agent cycle")
        time.sleep(max(5, args.interval))


if __name__ == "__main__":
    main()
