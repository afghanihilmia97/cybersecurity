"""Webshell, backdoor, spam injection, and public JS secret exposure scanner."""
import ftplib
import hashlib
import io
import re
import urllib.error
import urllib.request
from typing import Literal
from urllib.parse import urljoin, urlparse

SECRET_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("AWS Access Key", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("Google API Key", re.compile(r"\bAIza[0-9A-Za-z\-_]{35}\b")),
    ("Stripe Live Secret Key", re.compile(r"\bsk_live_[0-9a-zA-Z]{20,}\b")),
    ("Private Key Block", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----")),
]

SPAM_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    (
        "Hidden spam/gambling keywords",
        re.compile(r"\b(slot\s*gacor|judol|situs\s*slot|togel\s*online|maxwin|pragmatic\s*play)\b", re.I),
    ),
]

WEBSHELL_SIGNATURES: list[tuple[str, re.Pattern[str]]] = [
    ("eval(base64_decode(...))", re.compile(r"eval\s*\(\s*base64_decode\s*\(", re.I)),
    ("gzinflate(base64_decode(...))", re.compile(r"gzinflate\s*\(\s*base64_decode\s*\(", re.I)),
    ("Direct shell_exec/system from request", re.compile(r"\b(shell_exec|system|passthru|exec)\s*\(\s*\$_(GET|POST|REQUEST|COOKIE)", re.I)),
    ("assert from request input", re.compile(r"\bassert\s*\(\s*\$_(GET|POST|REQUEST)", re.I)),
    ("Dynamic file_put_contents webshell", re.compile(r"file_put_contents\s*\([^)]*\$_(GET|POST|REQUEST)", re.I)),
]

SCRIPT_SRC_RE = re.compile(r'<script[^>]+src=["\']([^"\']+)["\']', re.I)


def scan_public_js_and_spam(url: str, html: str, max_scripts: int = 5) -> list[dict]:
    """Passively scan homepage HTML and same-origin JS bundles for exposed secrets or spam injections."""
    findings: list[dict] = []
    parsed_root = urlparse(url)

    for label, pattern in SPAM_PATTERNS:
        match = pattern.search(html)
        if match:
            findings.append({
                "category": "Integrity",
                "title": f"Suspicious spam/gambling content detected ({label})",
                "severity": "High",
                "description": "Homepage HTML contains keywords commonly injected by SEO spam or gambling defacements.",
                "recommendation": "Inspect theme files, active plugins, and database posts for unauthorized injections.",
                "evidence": match.group(0)[:80],
            })

    for label, pattern in SECRET_PATTERNS:
        match = pattern.search(html)
        if match:
            findings.append({
                "category": "Secret Exposure",
                "title": f"Exposed {label} in HTML",
                "severity": "High",
                "description": f"A pattern matching {label} was found publicly in the homepage source.",
                "recommendation": "Revoke and rotate the exposed key immediately, and move secrets server-side.",
                "evidence": match.group(0)[:14] + "...",
            })

    seen_urls: set[str] = set()
    script_urls: list[str] = []
    for raw_src in SCRIPT_SRC_RE.findall(html):
        full = urljoin(url, raw_src)
        parsed = urlparse(full)
        if parsed.hostname != parsed_root.hostname or full in seen_urls:
            continue
        seen_urls.add(full)
        script_urls.append(full)
        if len(script_urls) >= max_scripts:
            break

    for js_url in script_urls:
        try:
            req = urllib.request.Request(js_url, headers={"User-Agent": "AI-Network-Security/1.4 (passive)"})
            with urllib.request.urlopen(req, timeout=6) as resp:
                js_body = resp.read(300_000).decode("utf-8", errors="ignore")
        except (urllib.error.URLError, OSError, ValueError):
            continue
        for label, pattern in SECRET_PATTERNS:
            match = pattern.search(js_body)
            if match:
                findings.append({
                    "category": "Secret Exposure",
                    "title": f"Exposed {label} in public JavaScript",
                    "severity": "High",
                    "description": f"A pattern matching {label} was found in public script {urlparse(js_url).path}.",
                    "recommendation": "Rotate the leaked credential and remove secrets from frontend bundles.",
                    "evidence": f"{urlparse(js_url).path}: {match.group(0)[:14]}...",
                })
                break

    return findings


def analyze_php_content(path: str, content: str) -> list[dict]:
    """Inspect PHP file contents for webshell/backdoor indicators."""
    hits: list[dict] = []
    lower_path = path.lower().replace("\\", "/")
    if "/uploads/" in lower_path and lower_path.endswith((".php", ".phtml", ".php5")):
        hits.append({
            "path": path,
            "severity": "High",
            "reason": "Executable PHP file found inside uploads directory (common webshell location).",
        })
    for label, pattern in WEBSHELL_SIGNATURES:
        if pattern.search(content):
            hits.append({
                "path": path,
                "severity": "High",
                "reason": f"Webshell signature matched: {label}",
            })
            break
    return hits


def scan_remote_webshells(
    *,
    protocol: Literal["ftps", "ftp", "sftp"],
    host: str,
    port: int,
    username: str,
    password: str,
    root_path: str = "/public_html",
    max_files: int = 80,
) -> dict:
    """Connect via authorized FTP/FTPS/SFTP to scan PHP files for webshells and compute SHA-256 hashes."""
    scanned_files: list[dict] = []
    suspicious: list[dict] = []

    if protocol in {"ftp", "ftps"}:
        cls = ftplib.FTP_TLS if protocol == "ftps" else ftplib.FTP
        ftp = cls()
        try:
            ftp.connect(host, port, timeout=15)
            ftp.login(username, password)
            if protocol == "ftps":
                ftp.prot_p()

            target_dirs = [
                root_path.rstrip("/"),
                f"{root_path.rstrip('/')}/wp-content/uploads",
                f"{root_path.rstrip('/')}/wp-content/mu-plugins",
            ]
            visited: set[str] = set()
            for directory in target_dirs:
                if len(scanned_files) >= max_files:
                    break
                try:
                    names = ftp.nlst(directory)
                except ftplib.error_perm:
                    continue
                for name in names:
                    full = name if name.startswith("/") else f"{directory}/{name}"
                    if full in visited or not full.lower().endswith((".php", ".phtml", ".php5")):
                        continue
                    visited.add(full)
                    buf = io.BytesIO()
                    try:
                        ftp.retrbinary(f"RETR {full}", buf.write)
                    except ftplib.error_perm:
                        continue
                    raw = buf.getvalue()
                    sha = hashlib.sha256(raw).hexdigest()
                    text = raw[:200_000].decode("utf-8", errors="ignore")
                    scanned_files.append({"path": full, "sha256": sha, "size": len(raw)})
                    suspicious.extend(analyze_php_content(full, text))
                    if len(scanned_files) >= max_files:
                        break
        finally:
            try:
                ftp.quit()
            except Exception:
                try:
                    ftp.close()
                except Exception:
                    pass
    else:
        try:
            import paramiko
        except ImportError as exc:
            raise RuntimeError("SFTP membutuhkan paket 'paramiko'. Gunakan FTPS/FTP atau pip install paramiko.") from exc
        client = paramiko.SSHClient()
        client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
        try:
            client.connect(hostname=host, port=port, username=username, password=password, timeout=15)
            sftp = client.open_sftp()
            try:
                target_dirs = [
                    root_path.rstrip("/"),
                    f"{root_path.rstrip('/')}/wp-content/uploads",
                    f"{root_path.rstrip('/')}/wp-content/mu-plugins",
                ]
                for directory in target_dirs:
                    if len(scanned_files) >= max_files:
                        break
                    try:
                        entries = sftp.listdir(directory)
                    except OSError:
                        continue
                    for name in entries:
                        if not name.lower().endswith((".php", ".phtml", ".php5")):
                            continue
                        full = f"{directory}/{name}"
                        try:
                            with sftp.open(full, "r") as fh:
                                raw = fh.read(200_000)
                        except OSError:
                            continue
                        sha = hashlib.sha256(raw).hexdigest()
                        text = raw.decode("utf-8", errors="ignore")
                        scanned_files.append({"path": full, "sha256": sha, "size": len(raw)})
                        suspicious.extend(analyze_php_content(full, text))
                        if len(scanned_files) >= max_files:
                            break
            finally:
                sftp.close()
        finally:
            client.close()

    return {
        "scanned_count": len(scanned_files),
        "suspicious_count": len(suspicious),
        "files": scanned_files,
        "suspicious": suspicious,
    }
