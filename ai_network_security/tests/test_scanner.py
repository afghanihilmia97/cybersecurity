from email.message import Message
from unittest.mock import patch

from backend.database import get_connection
from scanners.change_detector import compare_baseline, fingerprint
from scanners.website_scanner import scan_website


def test_scanner_unreachable_domain_returns_structured_down():
    result = scan_website("nxdomain-check.invalid", check_email=False)
    assert result["domain"] == "nxdomain-check.invalid"
    assert result["status"] == "DOWN"
    assert result["vulnerability_count"] >= 1
    assert isinstance(result["findings"][0], dict)


def test_scanner_treats_http_403_as_online_and_checks_headers():
    headers = Message()
    headers["Server"] = "nginx/1.24.0"
    headers["Set-Cookie"] = "sid=xyz; Path=/"

    with (
        patch("socket.getaddrinfo", return_value=[(2, 1, 6, "", ("93.184.216.34", 0))]),
        patch(
            "scanners.website_scanner._fetch",
            return_value=(403, "https://protected.example/", headers, b"<html>Forbidden</html>"),
        ),
        patch(
            "scanners.website_scanner._certificate",
            return_value=("VALID", "2027-06-01T00:00:00+00:00", "TLSv1.3", None),
        ),
    ):
        result = scan_website("protected.example", check_email=False)

    assert result["status"] == "ONLINE"
    assert result["http_status"] == 403
    assert result["ssl_status"] == "VALID"
    titles = {f["title"] for f in result["findings"]}
    assert "Missing Strict-Transport-Security" in titles
    assert "Missing Permissions-Policy" in titles
    assert "Server version disclosed" in titles
    assert "Cookies without Secure flag" in titles
    assert "Cookies without SameSite attribute" in titles


def test_scanner_detects_exposed_env_and_dns_fingerprint():
    from scanners.dns_scanner import dns_baseline_fingerprint
    from scanners.website_scanner import _check_exposed_files

    fp1 = dns_baseline_fingerprint({"A": ["1.1.1.1"], "AAAA": [], "NS": ["ns1.example"], "MX": []})
    fp2 = dns_baseline_fingerprint({"A": ["2.2.2.2"], "AAAA": [], "NS": ["ns1.example"], "MX": []})
    assert fp1 and fp2 and fp1 != fp2

    def fake_fetch(url, **kwargs):
        hdrs = Message()
        hdrs["Content-Type"] = "text/plain"
        if url.endswith("/.env"):
            return 200, url, hdrs, b"DB_PASSWORD=supersecret\nAPP_ENV=prod\n"
        return 404, url, hdrs, b"Not Found"

    with patch("scanners.website_scanner._fetch", side_effect=fake_fetch):
        found = _check_exposed_files("https://example.test")
    assert any(f["title"] == "Exposed .env file" and f["severity"] == "High" for f in found)


def test_wordpress_passive_checks_and_remediator_rules():
    from backend.remediator import generate_fix_bundle
    from scanners.website_scanner import _check_wordpress_findings

    def fake_fetch(url, **kwargs):
        hdrs = Message()
        if url.endswith("/xmlrpc.php"):
            return 405, url, hdrs, b"XML-RPC server accepts POST requests only."
        if url.endswith("/wp-json/wp/v2/users"):
            hdrs["Content-Type"] = "application/json"
            return 200, url, hdrs, b'[{"id": 1, "slug": "admin"}]'
        if url.endswith("/readme.html"):
            return 200, url, hdrs, b"<html><title>WordPress ReadMe</title></html>"
        if url.endswith("/wp-content/uploads/"):
            return 200, url, hdrs, b"<html><title>Index of /wp-content/uploads/</title></html>"
        return 404, url, hdrs, b""

    with patch("scanners.website_scanner._fetch", side_effect=fake_fetch):
        wp_findings = _check_wordpress_findings(
            "https://wp-site.test", '<html><link href="/wp-content/themes/a/style.css"></html>'
        )
    titles = {f["title"] for f in wp_findings}
    assert "WordPress XML-RPC enabled" in titles
    assert "WordPress user enumeration exposed" in titles
    assert "WordPress readme.html exposed" in titles
    assert "WordPress uploads directory listing enabled" in titles

    ht = generate_fix_bundle("wp-site.test", wp_findings, target="htaccess")
    assert "Options -Indexes" in ht["content"]
    assert "<Files xmlrpc.php>" in ht["content"]
    wp_plugin = generate_fix_bundle("wp-site.test", wp_findings, target="wordpress")
    assert "xmlrpc_enabled" in wp_plugin["content"]
    assert "/wp/v2/users" in wp_plugin["content"]


def test_integrity_scanner_detects_webshell_and_spam_and_secrets():
    from scanners.integrity_scanner import analyze_php_content, scan_public_js_and_spam

    hits = analyze_php_content(
        "/public_html/wp-content/uploads/shell.php",
        "<?php eval(base64_decode($_POST['cmd'])); ?>",
    )
    assert len(hits) >= 1 and hits[0]["severity"] == "High"

    html = "<html><body>Promo slot gacor maxwin AKIA1234567890ABCDEF</body></html>"
    findings = scan_public_js_and_spam("https://victim.test/", html, max_scripts=0)
    titles = {f["title"] for f in findings}
    assert any("spam/gambling" in t.lower() for t in titles)
    assert any("aws access key" in t.lower() for t in titles)


def test_change_detector_ignores_dynamic_tokens_and_advances_baseline():
    html_a = '<html><script>window.t=1;</script><input type="hidden" name="csrf" value="111"><p>Hello</p></html>'
    html_b = '<html><script>window.t=2;</script><input type="hidden" name="csrf" value="999"><p>Hello</p></html>'
    html_c = "<html><p>Defaced content</p></html>"
    assert fingerprint(html_a) == fingerprint(html_b)

    with get_connection() as conn:
        first = compare_baseline(conn, 901, fingerprint(html_a))
        assert first == {"baseline_created": True, "changed": False}
        same = compare_baseline(conn, 901, fingerprint(html_b))
        assert same["changed"] is False
        changed = compare_baseline(conn, 901, fingerprint(html_c))
        assert changed["changed"] is True
        # Repeating the new content should not trigger another change alert.
        repeated = compare_baseline(conn, 901, fingerprint(html_c))
        assert repeated["changed"] is False
