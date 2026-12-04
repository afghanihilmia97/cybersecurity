"""Generate combined website remediation bundles and optionally apply .htaccess over FTP/FTPS/SFTP."""
import ftplib
import io
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Literal

from backend.database import DB_PATH

MARKER_START = "# BEGIN AI-NETWORK-SECURITY"
MARKER_END = "# END AI-NETWORK-SECURITY"
MARKER_RE = re.compile(
    rf"{re.escape(MARKER_START)}.*?{re.escape(MARKER_END)}\r?\n?",
    re.DOTALL,
)

FixTarget = Literal["htaccess", "nginx", "wordpress"]


def _finding_titles(findings: list[dict]) -> set[str]:
    return {str(f.get("title") or "") for f in findings}


def _manual_items(findings: list[dict]) -> list[dict]:
    """Findings that require DNS registrar or hosting TLS changes rather than web server headers."""
    manual: list[dict] = []
    for f in findings:
        cat = str(f.get("category") or "")
        if cat in {"Email", "DNS", "TLS", "Availability"}:
            manual.append({
                "title": f.get("title"),
                "category": cat,
                "severity": f.get("severity"),
                "recommendation": f.get("recommendation"),
            })
    return manual


def generate_fix_bundle(domain: str, findings: list[dict], target: FixTarget = "htaccess") -> dict:
    titles = _finding_titles(findings)
    applied_rules: list[str] = []

    need_hsts = "Missing Strict-Transport-Security" in titles
    need_csp = "Missing Content-Security-Policy" in titles
    need_frame = "Clickjacking protection missing" in titles
    need_nosniff = "Missing X-Content-Type-Options" in titles
    need_referrer = "Missing Referrer-Policy" in titles
    need_permissions = "Missing Permissions-Policy" in titles
    need_hide_powered = "X-Powered-By header disclosed" in titles
    need_hide_server = "Server version disclosed" in titles
    need_https_redirect = "HTTP does not redirect to HTTPS" in titles
    need_dotfile_block = (
        "Exposed .env file" in titles or "Exposed .git repository metadata" in titles
    )
    need_cookie_hardening = (
        "Cookies without Secure flag" in titles
        or "Cookies without HttpOnly flag" in titles
        or "Cookies without SameSite attribute" in titles
    )
    need_wp_xmlrpc = "WordPress XML-RPC enabled" in titles
    need_wp_users = "WordPress user enumeration exposed" in titles
    need_wp_readme = "WordPress readme.html exposed" in titles
    need_wp_indexes = "WordPress uploads directory listing enabled" in titles

    if target == "htaccess":
        lines = [
            MARKER_START,
            f"# Generated for {domain} by AI Network Security",
        ]
        if need_wp_indexes:
            applied_rules.append("Matikan directory listing (Options -Indexes)")
            lines.append("Options -Indexes")
        if need_wp_xmlrpc:
            applied_rules.append("Blokir /xmlrpc.php WordPress")
            lines.extend([
                '<Files xmlrpc.php>',
                "  Require all denied",
                "</Files>",
            ])
        if need_wp_readme:
            applied_rules.append("Blokir /readme.html WordPress")
            lines.extend([
                '<Files readme.html>',
                "  Require all denied",
                "</Files>",
            ])
        if need_https_redirect:
            applied_rules.append("Redirect HTTP -> HTTPS (301)")
            lines.extend([
                "<IfModule mod_rewrite.c>",
                "  RewriteEngine On",
                "  RewriteCond %{HTTPS} !=on",
                "  RewriteCond %{HTTP:X-Forwarded-Proto} !https [NC]",
                "  RewriteRule ^ https://%{HTTP_HOST}%{REQUEST_URI} [L,R=301]",
                "</IfModule>",
            ])
        if need_dotfile_block:
            applied_rules.append("Blokir akses publik ke .env dan .git")
            lines.extend([
                '<FilesMatch "^\\.(env|git|htaccess|htpasswd)">',
                "  Require all denied",
                "</FilesMatch>",
                "RedirectMatch 404 /\\.git",
            ])
        header_lines: list[str] = []
        if need_hsts:
            applied_rules.append("Header Strict-Transport-Security (HSTS)")
            header_lines.append('  Header always set Strict-Transport-Security "max-age=31536000; includeSubDomains"')
        if need_csp:
            applied_rules.append("Header Content-Security-Policy (kompatibel WordPress/Analytics)")
            header_lines.append(
                "  Header always set Content-Security-Policy "
                "\"upgrade-insecure-requests; frame-ancestors 'self'; object-src 'none'; base-uri 'self'\""
            )
        if need_frame:
            applied_rules.append("Header X-Frame-Options (Anti-Clickjacking)")
            header_lines.append('  Header always set X-Frame-Options "SAMEORIGIN"')
        if need_nosniff:
            applied_rules.append("Header X-Content-Type-Options (nosniff)")
            header_lines.append('  Header always set X-Content-Type-Options "nosniff"')
        if need_referrer:
            applied_rules.append("Header Referrer-Policy")
            header_lines.append('  Header always set Referrer-Policy "strict-origin-when-cross-origin"')
        if need_permissions:
            applied_rules.append("Header Permissions-Policy")
            header_lines.append('  Header always set Permissions-Policy "camera=(), microphone=(), geolocation=()"')
        if need_hide_powered:
            applied_rules.append("Hapus header X-Powered-By")
            header_lines.append("  Header always unset X-Powered-By")
            header_lines.append("  Header unset X-Powered-By")
        if need_hide_server:
            applied_rules.append("Sembunyikan tanda tangan server")
            lines.append("ServerSignature Off")
        if need_cookie_hardening:
            applied_rules.append("Tambahkan atribut Secure, HttpOnly, SameSite pada cookie")
            header_lines.append('  Header edit Set-Cookie ^(.*)$ "$1; HttpOnly; Secure; SameSite=Lax"')

        if header_lines:
            lines.append("<IfModule mod_headers.c>")
            lines.extend(header_lines)
            lines.append("</IfModule>")
        lines.append(MARKER_END)
        content = "\n".join(lines) + "\n"
        filename = f"{domain}-htaccess-security.txt"

    elif target == "nginx":
        lines = [
            MARKER_START,
            f"# Tempel di dalam blok server {{ }} untuk {domain}",
        ]
        if need_hide_server:
            applied_rules.append("server_tokens off")
            lines.append("server_tokens off;")
        if need_hide_powered:
            applied_rules.append("Sembunyikan X-Powered-By")
            lines.append("fastcgi_hide_header X-Powered-By;")
            lines.append("proxy_hide_header X-Powered-By;")
        if need_hsts:
            applied_rules.append("Header Strict-Transport-Security")
            lines.append('add_header Strict-Transport-Security "max-age=31536000; includeSubDomains" always;')
        if need_csp:
            applied_rules.append("Header Content-Security-Policy")
            lines.append(
                "add_header Content-Security-Policy "
                "\"upgrade-insecure-requests; frame-ancestors 'self'; object-src 'none'; base-uri 'self'\" always;"
            )
        if need_frame:
            applied_rules.append("Header X-Frame-Options")
            lines.append('add_header X-Frame-Options "SAMEORIGIN" always;')
        if need_nosniff:
            applied_rules.append("Header X-Content-Type-Options")
            lines.append('add_header X-Content-Type-Options "nosniff" always;')
        if need_referrer:
            applied_rules.append("Header Referrer-Policy")
            lines.append('add_header Referrer-Policy "strict-origin-when-cross-origin" always;')
        if need_permissions:
            applied_rules.append("Header Permissions-Policy")
            lines.append('add_header Permissions-Policy "camera=(), microphone=(), geolocation=()" always;')
        if need_dotfile_block:
            applied_rules.append("Blokir akses dotfile (/.env, /.git)")
            lines.extend([
                "location ~ /\\.(?!well-known) {",
                "    deny all;",
                "    return 404;",
                "}",
            ])
        if need_wp_xmlrpc:
            applied_rules.append("Blokir /xmlrpc.php WordPress")
            lines.extend(["location = /xmlrpc.php { deny all; return 403; }"])
        if need_wp_readme:
            applied_rules.append("Blokir /readme.html WordPress")
            lines.extend(["location = /readme.html { deny all; return 404; }"])
        if need_wp_indexes:
            applied_rules.append("Matikan autoindex")
            lines.append("autoindex off;")
        lines.append(MARKER_END)
        content = "\n".join(lines) + "\n"
        filename = f"{domain}-nginx-security.conf"

    else:  # wordpress MU-plugin
        php_headers: list[str] = []
        extra_php: list[str] = []
        if need_hsts:
            applied_rules.append("Header Strict-Transport-Security")
            php_headers.append("    header('Strict-Transport-Security: max-age=31536000; includeSubDomains');")
        if need_csp:
            applied_rules.append("Header Content-Security-Policy")
            php_headers.append(
                "    header(\"Content-Security-Policy: upgrade-insecure-requests; frame-ancestors 'self'; object-src 'none'; base-uri 'self'\");"
            )
        if need_frame:
            applied_rules.append("Header X-Frame-Options")
            php_headers.append("    header('X-Frame-Options: SAMEORIGIN');")
        if need_nosniff:
            applied_rules.append("Header X-Content-Type-Options")
            php_headers.append("    header('X-Content-Type-Options: nosniff');")
        if need_referrer:
            applied_rules.append("Header Referrer-Policy")
            php_headers.append("    header('Referrer-Policy: strict-origin-when-cross-origin');")
        if need_permissions:
            applied_rules.append("Header Permissions-Policy")
            php_headers.append("    header('Permissions-Policy: camera=(), microphone=(), geolocation=()');")
        if need_hide_powered:
            applied_rules.append("Hapus header X-Powered-By")
            php_headers.append("    if (function_exists('header_remove')) { header_remove('X-Powered-By'); }")
        if need_wp_xmlrpc:
            applied_rules.append("Nonaktifkan XML-RPC WordPress")
            extra_php.append("add_filter('xmlrpc_enabled', '__return_false');")
        if need_wp_users:
            applied_rules.append("Batasi REST API /wp/v2/users hanya untuk pengguna login")
            extra_php.append(
                "add_filter('rest_endpoints', function ($endpoints) {\n"
                "    if (!is_user_logged_in()) {\n"
                "        unset($endpoints['/wp/v2/users']);\n"
                "        unset($endpoints['/wp/v2/users/(?P<id>[\\\\d]+)']);\n"
                "    }\n"
                "    return $endpoints;\n"
                "});"
            )

        body = "\n".join(php_headers) if php_headers else "    // Tidak ada header tambahan yang diperlukan."
        extra = ("\n\n" + "\n\n".join(extra_php)) if extra_php else ""
        content = (
            "<?php\n"
            "/**\n"
            f" * Plugin Name: AI Network Security Hardening ({domain})\n"
            " * Description: Pasang di wp-content/mu-plugins/ai-security-hardening.php\n"
            " * Version: 1.1.0\n"
            " */\n"
            "if (!defined('ABSPATH')) { exit; }\n\n"
            "add_action('send_headers', function () {\n"
            f"{body}\n"
            "}, 1);"
            f"{extra}\n"
        )
        filename = "ai-security-hardening.php"

    return {
        "domain": domain,
        "target": target,
        "filename": filename,
        "applied_rules": applied_rules,
        "manual_items": _manual_items(findings),
        "content": content,
    }


def merge_htaccess(existing: str, block: str) -> str:
    cleaned = MARKER_RE.sub("", existing or "").lstrip("\r\n")
    block_clean = block.strip()
    if not cleaned:
        return block_clean + "\n"
    return f"{block_clean}\n\n{cleaned}"


def _save_htaccess_backup(domain: str, content: str) -> Path:
    backup_dir = DB_PATH.parent / "backups"
    backup_dir.mkdir(parents=True, exist_ok=True)
    safe_domain = re.sub(r"[^a-zA-Z0-9.-]", "_", domain)
    stamp = datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S")
    path = backup_dir / f"htaccess-{safe_domain}-{stamp}.bak"
    path.write_text(content, encoding="utf-8")
    return path


def _ftp_read_write(
    protocol: Literal["ftp", "ftps"],
    host: str,
    port: int,
    username: str,
    password: str,
    remote_path: str,
    new_content: str | None = None,
    read_only: bool = False,
) -> str:
    cls = ftplib.FTP_TLS if protocol == "ftps" else ftplib.FTP
    ftp = cls()
    try:
        ftp.connect(host, port, timeout=15)
        ftp.login(username, password)
        if protocol == "ftps":
            ftp.prot_p()
        buf = io.BytesIO()
        try:
            ftp.retrbinary(f"RETR {remote_path}", buf.write)
            original = buf.getvalue().decode("utf-8", errors="replace")
        except ftplib.error_perm:
            original = ""
        if not read_only and new_content is not None:
            ftp.storbinary(f"STOR {remote_path}", io.BytesIO(new_content.encode("utf-8")))
        return original
    finally:
        try:
            ftp.quit()
        except Exception:
            try:
                ftp.close()
            except Exception:
                pass


def _sftp_read_write(
    host: str,
    port: int,
    username: str,
    password: str,
    remote_path: str,
    new_content: str | None = None,
    read_only: bool = False,
) -> str:
    try:
        import paramiko
    except ImportError as exc:
        raise RuntimeError(
            "Dukungan SFTP membutuhkan paket 'paramiko'. Gunakan protokol FTPS/FTP atau jalankan 'pip install paramiko'."
        ) from exc

    client = paramiko.SSHClient()
    client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
    try:
        client.connect(hostname=host, port=port, username=username, password=password, timeout=15)
        sftp = client.open_sftp()
        try:
            try:
                with sftp.open(remote_path, "r") as fh:
                    original = fh.read().decode("utf-8", errors="replace")
            except FileNotFoundError:
                original = ""
            if not read_only and new_content is not None:
                with sftp.open(remote_path, "w") as fh:
                    fh.write(new_content.encode("utf-8"))
            return original
        finally:
            sftp.close()
    finally:
        client.close()


def apply_htaccess_remote(
    *,
    domain: str,
    protocol: Literal["ftp", "ftps", "sftp"],
    host: str,
    port: int,
    username: str,
    password: str,
    remote_path: str,
    block: str,
) -> tuple[Path, str]:
    """Download existing .htaccess, save local backup, and upload merged .htaccess."""
    if protocol in {"ftp", "ftps"}:
        original = _ftp_read_write(protocol, host, port, username, password, remote_path, read_only=True)
        backup_path = _save_htaccess_backup(domain, original)
        merged = merge_htaccess(original, block)
        _ftp_read_write(protocol, host, port, username, password, remote_path, new_content=merged)
        return backup_path, original

    original = _sftp_read_write(host, port, username, password, remote_path, read_only=True)
    backup_path = _save_htaccess_backup(domain, original)
    merged = merge_htaccess(original, block)
    _sftp_read_write(host, port, username, password, remote_path, new_content=merged)
    return backup_path, original


def restore_htaccess_remote(
    *,
    protocol: Literal["ftp", "ftps", "sftp"],
    host: str,
    port: int,
    username: str,
    password: str,
    remote_path: str,
    original_content: str,
) -> None:
    if protocol in {"ftp", "ftps"}:
        _ftp_read_write(protocol, host, port, username, password, remote_path, new_content=original_content)
        return
    _sftp_read_write(host, port, username, password, remote_path, new_content=original_content)
