from unittest.mock import patch

from fastapi.testclient import TestClient

from backend.main import app

client = TestClient(app)


def test_health_and_overview_shape():
    health = client.get("/api/health")
    assert health.status_code == 200
    assert health.json()["ok"] is True

    response = client.get("/api/overview")
    assert response.status_code == 200
    body = response.json()
    for field in ("network", "total_devices", "online_devices", "unknown_devices", "open_alerts"):
        assert field in body


def test_website_validation_and_duplicate_conflict():
    domain = "unit-test-site.invalid"
    created = client.post("/api/websites", json={"domain": f"https://{domain}/login"})
    assert created.status_code == 200
    assert created.json()["domain"] == domain

    dup = client.post("/api/websites", json={"domain": domain})
    assert dup.status_code == 409

    for forbidden in ("localhost", "127.0.0.1", "http://127.0.0.1:8000", "invalid_host"):
        rejected = client.post("/api/websites", json={"domain": forbidden})
        assert rejected.status_code == 422


def test_api_key_and_dns_rebinding_protection(monkeypatch):
    rebinding = client.get("/api/overview", headers={"Host": "evil.attacker.invalid"})
    assert rebinding.status_code == 400

    monkeypatch.setenv("AI_SECURITY_API_KEY", "secret-test-key")
    assert client.get("/api/overview").status_code == 401
    assert client.get("/api/overview", headers={"X-API-Key": "secret-test-key"}).status_code == 200
    assert client.get("/api/reports/network.csv?key=secret-test-key").status_code == 200
    monkeypatch.delenv("AI_SECURITY_API_KEY", raising=False)


def test_reports_json_csv_pdf():
    for kind in ("network", "websites", "alerts"):
        assert client.get(f"/api/reports/{kind}.json").status_code == 200
        csv_resp = client.get(f"/api/reports/{kind}.csv")
        assert csv_resp.status_code == 200
        assert csv_resp.headers["content-type"].startswith("text/csv")
        pdf_resp = client.get(f"/api/reports/{kind}.pdf")
        assert pdf_resp.status_code == 200
        assert pdf_resp.headers["content-type"].startswith("application/pdf")


def test_remediation_plan_lifecycle():
    site_resp = client.post("/api/websites", json={"domain": "remediation-check.invalid"})
    site_id = site_resp.json()["id"]

    initial_scan = {
        "domain": "remediation-check.invalid",
        "status": "ONLINE",
        "http_status": 200,
        "ssl_status": "VALID",
        "ssl_expires_at": "2027-01-01T00:00:00+00:00",
        "security_score": 90,
        "vulnerability_count": 1,
        "last_scan": "2026-11-27T00:00:00+00:00",
        "findings": [{
            "category": "Security Header",
            "title": "Missing Strict-Transport-Security",
            "severity": "Medium",
            "description": "HSTS missing",
            "recommendation": "Enable HSTS",
            "evidence": None,
        }],
        "content_fingerprint": "abc123",
        "error": None,
    }
    with patch("backend.main.scan_website", return_value=initial_scan):
        client.post(f"/api/websites/{site_id}/scan")

    findings = client.get(f"/api/websites/{site_id}/findings").json()
    assert len(findings) == 1

    plan = client.post(
        "/api/remediation/plans",
        json={"finding_id": findings[0]["id"], "change_plan": "Add HSTS header in nginx config"},
    )
    assert plan.status_code == 200
    plan_id = plan.json()["id"]

    assert client.post(f"/api/remediation/plans/{plan_id}/approve").status_code == 200

    fixed_scan = dict(initial_scan, findings=[], vulnerability_count=0, security_score=100)
    with patch("backend.main.scan_website", return_value=fixed_scan):
        verified = client.post(f"/api/remediation/plans/{plan_id}/verify")
        assert verified.status_code == 200
        assert verified.json()["status"] == "VERIFIED"


def test_settings_backup_and_purge():
    updated = client.put("/api/settings/monitoring_enabled", json={"value": "false"})
    assert updated.status_code == 200
    assert client.get("/api/settings").json()["monitoring_enabled"] == "false"
    client.put("/api/settings/monitoring_enabled", json={"value": "true"})

    backup = client.post("/api/maintenance/backup")
    assert backup.status_code == 200
    assert backup.json()["backup_path"].endswith(".db")

    purged = client.post("/api/maintenance/purge?days=30")
    assert purged.status_code == 200


def test_extended_settings_and_test_notifications():
    assert client.put("/api/settings/notify_min_severity", json={"value": "High"}).status_code == 200
    assert client.put("/api/settings/website_scan_minutes", json={"value": "10"}).status_code == 200
    assert client.put("/api/settings/port_scan_enabled", json={"value": "true"}).status_code == 200
    assert client.put("/api/settings/webhook_url", json={"value": "ftp://invalid"}).status_code == 422

    cfg = client.get("/api/settings").json()
    assert cfg["notify_min_severity"] == "High"
    assert cfg["website_scan_minutes"] == 10
    assert cfg["port_scan_enabled"] == "true"

    with patch("backend.main.show_desktop_notification", return_value=True):
        res = client.post("/api/notifications/test")
        assert res.status_code == 200
        assert res.json()["desktop"] is True


def test_website_history_dns_baseline_and_ai_endpoints():
    site_resp = client.post("/api/websites", json={"domain": "history-dns.invalid"})
    site_id = site_resp.json()["id"]

    scan_1 = {
        "domain": "history-dns.invalid",
        "status": "ONLINE",
        "http_status": 200,
        "ssl_status": "VALID",
        "ssl_expires_at": "2027-01-01T00:00:00+00:00",
        "security_score": 86,
        "vulnerability_count": 1,
        "last_scan": "2026-11-28T00:00:00+00:00",
        "findings": [{
            "category": "Security Header",
            "title": "Missing Content-Security-Policy",
            "severity": "Medium",
            "description": "CSP missing",
            "recommendation": "Add CSP",
            "evidence": None,
        }],
        "content_fingerprint": "fp-1",
        "dns_fingerprint": "dns-fp-1",
        "error": None,
    }
    scan_2 = dict(scan_1, security_score=96, dns_fingerprint="dns-fp-2")

    with patch("backend.main.scan_website", return_value=scan_1):
        assert client.post(f"/api/websites/{site_id}/scan").status_code == 200
    with patch("backend.main.scan_website", return_value=scan_2):
        assert client.post(f"/api/websites/{site_id}/scan").status_code == 200

    history = client.get(f"/api/websites/{site_id}/history").json()
    assert len(history) == 2
    assert history[0]["security_score"] == 96

    alerts = client.get("/api/alerts").json()
    dns_alert = next((a for a in alerts if a["title"] == "DNS records changed"), None)
    assert dns_alert is not None

    findings = client.get(f"/api/websites/{site_id}/findings").json()
    draft = client.post("/api/ai/remediation-draft", json={"finding_id": findings[0]["id"]})
    assert draft.status_code == 200
    assert "Content-Security-Policy" in draft.json()["change_plan"]

    explained = client.post("/api/ai/explain-alert", json={"alert_id": dns_alert["id"]})
    assert explained.status_code == 200
    assert len(explained.json()["immediate_actions"]) >= 1

    summary = client.get("/api/ai/summary")
    assert summary.status_code == 200
    assert "summary" in summary.json()


def test_device_port_audit_and_host_ports():
    created = client.post(
        "/api/devices",
        json={"ip": "192.168.10.50", "mac": "dc:a6:32:99:88:77", "hostname": "iot-cam", "ssid": "LabWiFi"},
    )
    device_id = created.json()["id"]

    fake_ports = [{"port": 23, "service": "Telnet", "risk": "High"}]
    with patch("backend.main.audit_device_ports", return_value=fake_ports):
        res = client.post(f"/api/devices/{device_id}/scan-ports")
        assert res.status_code == 200
        assert res.json()["open_ports"] == fake_ports

    devices = client.get("/api/devices").json()
    target = next(d for d in devices if d["id"] == device_id)
    assert target["open_ports"] == fake_ports

    alerts = client.get("/api/alerts").json()
    assert any(a["title"] == "Risky open port on local device" for a in alerts)

    host_ports = client.get("/api/host/ports")
    assert host_ports.status_code == 200
    assert isinstance(host_ports.json(), list)


def test_website_fix_bundle_and_auto_rollback(tmp_path):
    site_resp = client.post("/api/websites", json={"domain": "autofix-demo.invalid"})
    site_id = site_resp.json()["id"]

    initial_scan = {
        "domain": "autofix-demo.invalid",
        "status": "ONLINE",
        "http_status": 200,
        "ssl_status": "VALID",
        "ssl_expires_at": "2027-01-01T00:00:00+00:00",
        "security_score": 60,
        "vulnerability_count": 3,
        "last_scan": "2026-11-28T00:00:00+00:00",
        "findings": [
            {
                "category": "Security Header",
                "title": "Missing Strict-Transport-Security",
                "severity": "Medium",
                "description": "HSTS missing",
                "recommendation": "Enable HSTS",
                "evidence": None,
            },
            {
                "category": "Security Header",
                "title": "Missing X-Content-Type-Options",
                "severity": "Low",
                "description": "nosniff missing",
                "recommendation": "Add nosniff",
                "evidence": None,
            },
            {
                "category": "Email",
                "title": "DMARC record missing",
                "severity": "Low",
                "description": "DMARC missing",
                "recommendation": "Add DMARC",
                "evidence": None,
            },
        ],
        "content_fingerprint": "fp-auto",
        "dns_fingerprint": "dns-auto",
        "error": None,
    }
    with patch("backend.main.scan_website", return_value=initial_scan):
        assert client.post(f"/api/websites/{site_id}/scan").status_code == 200

    for target, expected in (
        ("htaccess", "Strict-Transport-Security"),
        ("nginx", "add_header Strict-Transport-Security"),
        ("wordpress", "add_action('send_headers'"),
    ):
        bundle = client.get(f"/api/websites/{site_id}/fix-bundle?target={target}")
        assert bundle.status_code == 200
        body = bundle.json()
        assert expected in body["content"]
        assert len(body["manual_items"]) == 1

    backup_file = tmp_path / "htaccess.bak"
    backup_file.write_text("# original\n", encoding="utf-8")
    broken_scan = dict(initial_scan, status="DOWN", http_status=500, security_score=0)

    with (
        patch("backend.main.apply_htaccess_remote", return_value=(backup_file, "# original\n")),
        patch("backend.main.restore_htaccess_remote") as mock_restore,
        patch("backend.main.scan_website", side_effect=[broken_scan, initial_scan]),
    ):
        applied = client.post(
            f"/api/websites/{site_id}/apply-fix",
            json={
                "protocol": "ftps",
                "host": "ftp.autofix-demo.invalid",
                "port": 21,
                "username": "u",
                "password": "p",
                "remote_path": "/public_html/.htaccess",
                "auto_rollback": True,
            },
        )
        assert applied.status_code == 200
        assert applied.json()["rolled_back"] is True
        mock_restore.assert_called_once()


def test_outbound_connections_block_device_subdomains_digest_and_executive_pdf():
    conns = client.get("/api/host/connections")
    assert conns.status_code == 200
    assert isinstance(conns.json(), list)

    created = client.post(
        "/api/devices",
        json={"ip": "192.168.10.91", "mac": "dc:a6:32:aa:bb:cc", "hostname": "guest-phone", "ssid": "LabWiFi"},
    )
    device_id = created.json()["id"]
    blocked = client.post(f"/api/devices/{device_id}/block")
    assert blocked.status_code == 200
    assert blocked.json()["device"]["blocked"] == 1

    # Re-seeing a blocked device must trigger a High alert.
    client.post(
        "/api/devices",
        json={"ip": "192.168.10.91", "mac": "dc:a6:32:aa:bb:cc", "hostname": "guest-phone", "ssid": "LabWiFi"},
    )
    alerts = client.get("/api/alerts").json()
    assert any(a["title"] == "Blocked device reconnected" and a["severity"] == "High" for a in alerts)

    unblocked = client.post(f"/api/devices/{device_id}/unblock")
    assert unblocked.status_code == 200
    assert unblocked.json()["device"]["blocked"] == 0

    site_resp = client.post("/api/websites", json={"domain": "sub-exec.invalid"})
    site_id = site_resp.json()["id"]
    with patch("backend.main.discover_subdomains", return_value=["shop.sub-exec.invalid", "mail.sub-exec.invalid"]):
        subs = client.get(f"/api/websites/{site_id}/subdomains")
        assert subs.status_code == 200
        assert subs.json()["count"] == 2

    digest = client.post("/api/reports/send-digest")
    assert digest.status_code == 200
    assert digest.json()["ok"] is True

    exec_pdf = client.get("/api/reports/executive.pdf")
    assert exec_pdf.status_code == 200
    assert exec_pdf.headers["content-type"].startswith("application/pdf")


def test_mini_soc_nodes_anomalies_firewall_threat_intel_and_webshell():
    client.post(
        "/api/networks",
        json={"ssid": "Kantor-WiFi", "local_ip": "10.0.0.5", "gateway": "10.0.0.1", "node_name": "Kantor"},
    )
    nodes = client.get("/api/nodes").json()
    assert any(n["node_name"] == "Kantor" for n in nodes)

    anomalies = client.get("/api/anomalies")
    assert anomalies.status_code == 200
    assert "anomalies" in anomalies.json()

    intel = client.get("/api/threat-intel/status")
    assert intel.status_code == 200
    assert "ip_count" in intel.json()

    with (
        patch("backend.main.apply_windows_firewall_block", return_value={"applied": True, "rule_name": "AINetSec-Block-203.0.113.9", "error": None}),
        patch("backend.main.remove_windows_firewall_block", return_value={"removed": True, "error": None}),
    ):
        blocked = client.post("/api/host/firewall/block", json={"ip": "203.0.113.9", "reason": "Test C2"})
        assert blocked.status_code == 200
        assert blocked.json()["ok"] is True
        block_id = blocked.json()["block"]["id"]
        assert any(b["ip"] == "203.0.113.9" for b in client.get("/api/host/firewall").json())
        assert client.delete(f"/api/host/firewall/{block_id}").status_code == 200

    site = client.post("/api/websites", json={"domain": "webshell-check.invalid"}).json()
    fake_ws = {
        "scanned_count": 2,
        "suspicious_count": 1,
        "files": [
            {"path": "/public_html/wp-content/uploads/x.php", "sha256": "aaa", "size": 50},
            {"path": "/public_html/index.php", "sha256": "bbb", "size": 100},
        ],
        "suspicious": [
            {"path": "/public_html/wp-content/uploads/x.php", "severity": "High", "reason": "PHP in uploads"}
        ],
    }
    with patch("backend.main.scan_remote_webshells", return_value=fake_ws):
        res = client.post(
            f"/api/websites/{site['id']}/scan-webshells",
            json={"protocol": "ftps", "host": "ftp.webshell-check.invalid", "port": 21, "username": "u", "password": "p"},
        )
        assert res.status_code == 200
        assert res.json()["suspicious_count"] == 1
        assert res.json()["baseline_initialized"] is True


def test_host_audit_incidents_live_events_and_multiuser_auth():
    audit = client.get("/api/host/audit")
    assert audit.status_code == 200
    assert 0 <= audit.json()["score"] <= 100
    assert isinstance(audit.json()["checks"], list)

    inc = client.post(
        "/api/incidents",
        json={"title": "Suspicious C2 traffic", "severity": "High", "summary": "Test case"},
    )
    assert inc.status_code == 200
    inc_id = inc.json()["id"]
    updated = client.patch(f"/api/incidents/{inc_id}", json={"status": "RESOLVED", "notes": "Blocked"})
    assert updated.status_code == 200
    assert updated.json()["status"] == "RESOLVED"

    exported = client.get(f"/api/incidents/{inc_id}/export")
    assert exported.status_code == 200
    assert exported.json()["incident"]["id"] == inc_id

    events = client.get("/api/events/recent")
    assert events.status_code == 200
    assert len(events.json()) >= 1

    # Multi-user auth lifecycle (cleaned up after test so other tests stay in local mode)
    from backend.database import get_connection
    try:
        setup = client.post("/api/auth/setup", json={"username": "socadmin", "password": "strongpassword"})
        assert setup.status_code == 200
        admin_token = setup.json()["token"]
        assert client.get("/api/overview").status_code == 401
        assert client.get("/api/overview", headers={"X-Session-Token": admin_token}).status_code == 200

        viewer_created = client.post(
            "/api/auth/users",
            headers={"X-Session-Token": admin_token},
            json={"username": "auditor", "password": "viewerpassword", "role": "viewer"},
        )
        assert viewer_created.status_code == 200
        viewer_login = client.post("/api/auth/login", json={"username": "auditor", "password": "viewerpassword"})
        viewer_token = viewer_login.json()["token"]
        assert client.get("/api/overview", headers={"X-Session-Token": viewer_token}).status_code == 200
        assert client.post(
            "/api/incidents",
            headers={"X-Session-Token": viewer_token},
            json={"title": "Should fail", "severity": "Low"},
        ).status_code == 403

        logs = client.get("/api/audit-logs", headers={"X-Session-Token": admin_token})
        assert logs.status_code == 200
        assert any(l["action"] == "AUTH_SETUP" for l in logs.json())
    finally:
        with get_connection() as conn:
            conn.execute("DELETE FROM sessions")
            conn.execute("DELETE FROM users")


def test_soar_mitre_compliance_defense_siem_and_audit_chain():
    assert client.get("/api/mitre/matrix").status_code == 200
    comp = client.get("/api/compliance/scorecard")
    assert comp.status_code == 200
    assert len(comp.json()["nist_csf_2"]) == 5

    verify = client.get("/api/audit-logs/verify")
    assert verify.status_code == 200
    assert verify.json()["valid"] is True

    sarif = client.get("/api/reports/siem.sarif")
    assert sarif.status_code == 200
    assert sarif.json()["version"] == "2.1.0"

    cef = client.get("/api/reports/siem.cef")
    assert cef.status_code == 200
    assert "CEF:0|AINetworkSecurity" in cef.text or cef.text == "\n"

    assert client.get("/api/defense/honeypot").status_code == 200
    assert client.get("/api/defense/processes").status_code == 200
    assert client.get("/api/defense/dns-cache").status_code == 200
    assert client.get("/api/defense/usb").status_code == 200

    from backend.telegram_bot import handle_telegram_command
    assert "Status SOC Lokal" in handle_telegram_command("/status")
    assert "Remote SOC Bot" in handle_telegram_command("/help")

    from scanners.advanced_web import _generate_lookalikes
    variants = _generate_lookalikes("jakartafotocopy.com")
    assert "jakartafotokopy.com" in variants
    assert "jakartafotocopy.net" in variants


def test_cloud_badge_status_cron_ai_chat_breach_and_ct_watch():
    site = client.post("/api/websites", json={"domain": "cloud-badge.invalid"}).json()
    site_id = site["id"]

    badge = client.get("/api/badge/cloud-badge.invalid.svg")
    assert badge.status_code == 200
    assert badge.headers["content-type"].startswith("image/svg+xml")
    assert "cloud-badge.invalid" in badge.text

    status = client.get("/api/status/cloud-badge.invalid")
    assert status.status_code == 200
    assert status.json()["domain"] == "cloud-badge.invalid"

    chat = client.post("/api/ai/chat", json={"question": "Kenapa skor website saya rendah?"})
    assert chat.status_code == 200
    assert "answer" in chat.json()

    fake_breach = {
        "email": "admin@cloud-badge.invalid",
        "status": "BREACHED",
        "breach_count": 2,
        "breaches": ["Canva", "LinkedIn"],
        "error": None,
    }
    with patch("backend.main.check_email_breaches", return_value=fake_breach):
        br = client.post("/api/breach/check", json={"email": "admin@cloud-badge.invalid"})
        assert br.status_code == 200
        assert br.json()["status"] == "BREACHED"
    assert any(b["email"] == "admin@cloud-badge.invalid" for b in client.get("/api/breach/history").json())

    with patch("backend.main.discover_subdomains", side_effect=[["www.cloud-badge.invalid"], ["www.cloud-badge.invalid", "rogue.cloud-badge.invalid"]]):
        first = client.post(f"/api/websites/{site_id}/ct-watch")
        assert first.status_code == 200
        assert first.json()["baseline_initialized"] is True
        second = client.post(f"/api/websites/{site_id}/ct-watch")
        assert second.status_code == 200
        assert "rogue.cloud-badge.invalid" in second.json()["new_subdomains"]

    with patch("backend.main.scan_registered_website", return_value={"status": "ONLINE", "security_score": 92}):
        cron = client.get("/api/cron/scan-websites")
        assert cron.status_code == 200
        assert cron.json()["ok"] is True
