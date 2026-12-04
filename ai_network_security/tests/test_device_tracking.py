from unittest.mock import patch

from fastapi.testclient import TestClient

from agent.network_discovery import (
    classify_device,
    discover_local_subnet,
    is_randomized_mac,
    lookup_vendor,
)
from backend.database import get_connection
from backend.main import app

client = TestClient(app)


def test_trusted_and_custom_name_persist_across_agent_scans():
    ssid = "OFFICE-WIFI"
    scan_one = {
        "ssid": ssid,
        "bssid": "aa:bb:cc:dd:ee:01",
        "gateway": "192.0.2.1",
        "gateway_mac": "14:cc:20:00:00:01",
        "devices": [{
            "ip": "192.0.2.10",
            "mac": "DC-A6-32-11-22-33",
            "hostname": "pi-sensor",
            "device_type": "IoT Device",
        }],
    }
    res = client.post("/api/devices/scan", json=scan_one)
    assert res.status_code == 200

    devices = client.get("/api/devices").json()
    target = next(d for d in devices if d["mac"] == "dc:a6:32:11:22:33")
    patched = client.patch(
        f"/api/devices/{target['id']}",
        json={"trusted": True, "custom_name": "Sensor Gudang"},
    )
    assert patched.status_code == 200

    # Agent resends the same device with hyphenated/lowercase MAC and no trust flag; trust must stay 1.
    scan_two = {
        **scan_one,
        "devices": [{
            "ip": "192.0.2.11",
            "mac": "dc:a6:32:11:22:33",
            "hostname": "pi-sensor",
            "device_type": "Unknown Device",
            "trusted": False,
        }],
    }
    client.post("/api/devices/scan", json=scan_two)
    after = next(d for d in client.get("/api/devices").json() if d["id"] == target["id"])
    assert after["trusted"] == 1
    assert after["custom_name"] == "Sensor Gudang"
    assert after["ip"] == "192.0.2.11"
    assert after["status"] == "DEVICE IP CHANGED"
    assert after["device_type"] == "IoT Device"


def test_unknown_mac_devices_do_not_merge():
    client.post("/api/devices", json={"ip": "198.51.100.20", "mac": "UNKNOWN", "ssid": "LAB"})
    client.post("/api/devices", json={"ip": "198.51.100.21", "mac": "UNKNOWN", "ssid": "LAB"})
    rows = [d for d in client.get("/api/devices").json() if d["ssid"] == "LAB"]
    assert len(rows) == 2
    assert {r["ip"] for r in rows} == {"198.51.100.20", "198.51.100.21"}


def test_reconcile_marks_offline_without_alert_spam():
    created = client.post(
        "/api/devices",
        json={"ip": "203.0.113.50", "mac": "00:1b:21:aa:bb:cc", "hostname": None, "ssid": "STALE-NET"},
    ).json()
    with get_connection() as conn:
        conn.execute(
            "UPDATE devices SET last_seen=datetime('now','-20 minutes') WHERE id=?",
            (created["id"],),
        )
    before_alerts = len(client.get("/api/alerts").json())
    first = client.post("/api/devices/reconcile").json()
    second = client.post("/api/devices/reconcile").json()
    assert first["offline_devices_updated"] >= 1
    assert second["offline_devices_updated"] == 0
    assert len(client.get("/api/alerts").json()) == before_alerts


def test_network_and_arp_spoofing_alerts_with_dedup():
    net_a = {
        "ssid": "CORP-NET",
        "bssid": "14:cc:20:11:22:33",
        "local_ip": "192.0.2.5",
        "subnet_mask": "255.255.255.0",
        "gateway": "192.0.2.1",
        "gateway_mac": "14:cc:20:00:00:01",
        "dns": "1.1.1.1",
        "status": "CONNECTED",
        "authentication": "Open",
        "cipher": "None",
    }
    client.post("/api/networks", json=net_a)
    client.post("/api/networks", json=net_a)  # Repeat should not duplicate snapshot or alert.

    # Simulate router MAC changing on the same gateway.
    net_spoof = dict(net_a, gateway_mac="aa:bb:cc:dd:ee:99")
    client.post("/api/networks", json=net_spoof)

    # Simulate another IP impersonating the router MAC during device scan.
    client.post("/api/devices/scan", json={
        "ssid": "CORP-NET",
        "gateway": "192.0.2.1",
        "gateway_mac": "aa:bb:cc:dd:ee:99",
        "devices": [
            {"ip": "192.0.2.1", "mac": "aa:bb:cc:dd:ee:99"},
            {"ip": "192.0.2.77", "mac": "aa:bb:cc:dd:ee:99"},
        ],
    })
    # Subsequent unknown device after baseline must raise a new-device alert.
    client.post("/api/devices/scan", json={
        "ssid": "CORP-NET",
        "gateway": "192.0.2.1",
        "gateway_mac": "aa:bb:cc:dd:ee:99",
        "devices": [{"ip": "192.0.2.88", "mac": "f2:11:22:33:44:55"}],
    })

    titles = [a["title"] for a in client.get("/api/alerts?status=open").json()]
    assert titles.count("Insecure Wi-Fi connection") == 1
    assert "Router MAC address changed" in titles
    assert "Device impersonating the router" in titles
    assert "New device joined the network" in titles


def test_discovery_excludes_dead_pings_and_detects_randomized_mac():
    assert is_randomized_mac("f2:22:22:22:22:22") is True
    assert is_randomized_mac("dc:a6:32:11:22:33") is False
    assert lookup_vendor("dc:a6:32:11:22:33") == "Raspberry Pi"
    assert classify_device("f2:22:22:22:22:22", None, is_gateway=True) == "Router"

    with (
        patch("agent.network_discovery._ping_host", side_effect=lambda ip: ip == "192.0.2.1"),
        patch("agent.network_discovery.get_arp_table", return_value={"192.0.2.1": "14:cc:20:aa:bb:cc"}),
        patch("agent.network_discovery._local_interface_mac", return_value="00:1b:21:11:22:33"),
        patch("agent.network_discovery._resolve_hostname", return_value=None),
    ):
        found = discover_local_subnet("192.0.2.2", "255.255.255.248", gateway="192.0.2.1")
    ips = [item["ip"] for item in found]
    assert ips == ["192.0.2.1", "192.0.2.2"]
    router = next(item for item in found if item["ip"] == "192.0.2.1")
    assert router["device_type"] == "Router"
    assert router["vendor"] == "TP-Link"
