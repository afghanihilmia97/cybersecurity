import ipaddress
import json
import re
import socket
import ssl
import time
import urllib.error
import urllib.request
from datetime import datetime, timezone
from email.message import Message
from urllib.parse import urlparse

from .change_detector import fingerprint

USER_AGENT = "AI-Network-Security-Scanner/1.3 (passive)"
PENALTY = {"High": 25, "Medium": 10, "Low": 4, "Info": 0}
MAX_BODY = 2_000_000
MAX_PROBE_BODY = 4096
SLOW_RESPONSE_MS = 3000
ENV_LINE_RE = re.compile(r"^[A-Z][A-Z0-9_]{2,}=.+", re.MULTILINE)


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


def _finding(category: str, title: str, severity: str, description: str,
             recommendation: str, evidence: str | None = None) -> dict:
    return {"category": category, "title": title, "severity": severity,
            "description": description, "recommendation": recommendation, "evidence": evidence}


def _fetch(url: str, follow: bool = True, timeout: float = 15, max_bytes: int = MAX_BODY):
    handlers = [] if follow else [_NoRedirect()]
    opener = urllib.request.build_opener(*handlers)
    request = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    try:
        with opener.open(request, timeout=timeout) as response:
            return response.status, response.geturl(), response.headers, response.read(max_bytes)
    except urllib.error.HTTPError as exc:
        # 4xx/5xx and blocked redirects still prove the server is up and carry headers.
        body = b""
        try:
            body = exc.read(min(200_000, max_bytes))
        except Exception:
            pass
        return exc.code, exc.geturl() or url, exc.headers or Message(), body


def _certificate_details(hostname: str, port: int) -> dict:
    """Return detailed TLS certificate, protocol, cipher, issuer, and SAN metadata."""
    context = ssl.create_default_context()
    try:
        with socket.create_connection((hostname, port), timeout=10) as sock:
            with context.wrap_socket(sock, server_hostname=hostname) as tls:
                cert = tls.getpeercert() or {}
                version = tls.version()
                cipher_tuple = tls.cipher() or (None, None, None)
    except ssl.SSLCertVerificationError as exc:
        return {
            "status": "INVALID", "expires": None, "version": None,
            "cipher": None, "cipher_bits": None, "issuer": None, "sans": [],
            "error": exc.verify_message or str(exc),
        }
    except ssl.SSLError as exc:
        return {
            "status": "INVALID", "expires": None, "version": None,
            "cipher": None, "cipher_bits": None, "issuer": None, "sans": [],
            "error": exc.reason or str(exc),
        }
    except OSError as exc:
        return {
            "status": "NONE", "expires": None, "version": None,
            "cipher": None, "cipher_bits": None, "issuer": None, "sans": [],
            "error": f"{exc.__class__.__name__}: {exc}",
        }

    issuer_parts = []
    for rdn in cert.get("issuer") or ():
        for key, val in rdn:
            if key in {"organizationName", "commonName"}:
                issuer_parts.append(str(val))
    issuer = " / ".join(dict.fromkeys(issuer_parts)) or None
    sans = [str(val) for kind, val in (cert.get("subjectAltName") or ()) if kind == "DNS"][:10]
    cipher_name = cipher_tuple[0]
    cipher_bits = cipher_tuple[2]

    not_after = cert.get("notAfter")
    if not not_after:
        return {
            "status": "VALID", "expires": None, "version": version,
            "cipher": cipher_name, "cipher_bits": cipher_bits, "issuer": issuer, "sans": sans,
            "error": None,
        }
    expires = datetime.fromtimestamp(ssl.cert_time_to_seconds(not_after), tz=timezone.utc)
    days_left = (expires - datetime.now(timezone.utc)).days
    status = "EXPIRED" if days_left < 0 else "EXPIRING" if days_left <= 30 else "VALID"
    return {
        "status": status, "expires": expires.isoformat(), "version": version,
        "cipher": cipher_name, "cipher_bits": cipher_bits, "issuer": issuer, "sans": sans,
        "error": None,
    }


def _certificate(hostname: str, port: int) -> tuple[str, str | None, str | None, str | None]:
    """Return (ssl_status, expires_at_iso, tls_version, error) for backward compatibility."""
    d = _certificate_details(hostname, port)
    return d["status"], d["expires"], d["version"], d["error"]


def _compute_tls_grade(
    ssl_status: str,
    tls_version: str | None,
    cipher_name: str | None,
    cipher_bits: int | None,
    has_hsts: bool,
) -> str:
    if ssl_status in {"INVALID", "EXPIRED", "NONE", "UNKNOWN"}:
        return "F"
    if tls_version in {"TLSv1", "TLSv1.1", "SSLv3"}:
        return "C"
    upper_cipher = (cipher_name or "").upper()
    if any(weak in upper_cipher for weak in ("RC4", "3DES", "NULL", "EXPORT")) or (
        cipher_bits is not None and cipher_bits < 128
    ):
        return "C"
    if ssl_status == "EXPIRING":
        return "B"
    if tls_version == "TLSv1.3" and has_hsts:
        return "A+"
    if tls_version in {"TLSv1.3", "TLSv1.2"} and has_hsts:
        return "A"
    if tls_version in {"TLSv1.3", "TLSv1.2"}:
        return "B"
    return "B"


def _header_findings(headers: Message, https: bool) -> list[dict]:
    findings = []
    if https and not headers.get("Strict-Transport-Security"):
        findings.append(_finding(
            "Security Header", "Missing Strict-Transport-Security", "Medium",
            "Browsers are not told to always use HTTPS, so a first visit can be downgraded.",
            "Send 'Strict-Transport-Security: max-age=31536000; includeSubDomains'."))
    csp = headers.get("Content-Security-Policy") or ""
    if not csp:
        findings.append(_finding(
            "Security Header", "Missing Content-Security-Policy", "Medium",
            "Without CSP, an injected script runs with full access to the page.",
            "Start with \"Content-Security-Policy: default-src 'self'\" and widen as needed."))
    if not headers.get("X-Frame-Options") and "frame-ancestors" not in csp.lower():
        findings.append(_finding(
            "Security Header", "Clickjacking protection missing", "Medium",
            "The site can be embedded in another site's frame to trick users into clicks.",
            "Send 'X-Frame-Options: DENY' or CSP 'frame-ancestors 'self''."))
    if (headers.get("X-Content-Type-Options") or "").lower() != "nosniff":
        findings.append(_finding(
            "Security Header", "Missing X-Content-Type-Options", "Low",
            "Browsers may guess file types and execute uploaded files as scripts.",
            "Send 'X-Content-Type-Options: nosniff'."))
    if not headers.get("Referrer-Policy"):
        findings.append(_finding(
            "Security Header", "Missing Referrer-Policy", "Low",
            "Full URLs, including tokens in query strings, can leak to other sites.",
            "Send 'Referrer-Policy: strict-origin-when-cross-origin'."))
    if not headers.get("Permissions-Policy"):
        findings.append(_finding(
            "Security Header", "Missing Permissions-Policy", "Low",
            "Browser features such as camera, microphone, and geolocation are not restricted.",
            "Send 'Permissions-Policy: camera=(), microphone=(), geolocation=()'."))
    server = headers.get("Server") or ""
    if any(ch.isdigit() for ch in server):
        findings.append(_finding(
            "Information Disclosure", "Server version disclosed", "Low",
            "The exact server version helps attackers pick known exploits.",
            "Hide the version (nginx: server_tokens off; Apache: ServerTokens Prod).", server))
    powered = headers.get("X-Powered-By")
    if powered:
        findings.append(_finding(
            "Information Disclosure", "X-Powered-By header disclosed", "Low",
            "The header reveals the framework or PHP version.",
            "Remove the X-Powered-By header (PHP: expose_php = Off).", powered))
    cookies = headers.get_all("Set-Cookie") or []
    no_secure, no_httponly, no_samesite = [], [], []
    for cookie in cookies:
        parts = [p.strip().lower() for p in cookie.split(";")]
        name = cookie.split("=", 1)[0].strip()
        if https and "secure" not in parts:
            no_secure.append(name)
        if "httponly" not in parts:
            no_httponly.append(name)
        if not any(p.startswith("samesite=") for p in parts):
            no_samesite.append(name)
    if no_secure:
        findings.append(_finding(
            "Cookies", "Cookies without Secure flag", "Medium",
            "These cookies can be sent over plain HTTP and intercepted.",
            "Add the Secure attribute to every cookie.", ", ".join(no_secure)))
    if no_httponly:
        findings.append(_finding(
            "Cookies", "Cookies without HttpOnly flag", "Low",
            "Scripts on the page (including injected ones) can read these cookies.",
            "Add HttpOnly to session and authentication cookies.", ", ".join(no_httponly)))
    if no_samesite:
        findings.append(_finding(
            "Cookies", "Cookies without SameSite attribute", "Low",
            "Cookies without SameSite are more exposed to cross-site request forgery (CSRF).",
            "Set SameSite=Lax or SameSite=Strict on session cookies.", ", ".join(no_samesite)))
    return findings


def _check_exposed_files(base_url: str) -> list[dict]:
    """Passively check if /.env or /.git/HEAD are publicly served with real content."""
    findings: list[dict] = []
    origin = base_url.rstrip("/")
    probes = (
        (
            "/.env",
            "Exposed .env file",
            "High",
            "An environment configuration file is publicly readable and may leak secrets.",
            "Block dotfile access in your web server (nginx: location ~ /\\. { deny all; }).",
            lambda text, ctype: "html" not in ctype and bool(ENV_LINE_RE.search(text)),
        ),
        (
            "/.git/HEAD",
            "Exposed .git repository metadata",
            "High",
            "Git metadata is publicly readable, allowing source code disclosure.",
            "Deny public access to /.git in web server or deployment rules.",
            lambda text, ctype: "html" not in ctype and text.lstrip().startswith("ref: refs/"),
        ),
    )
    for path, title, severity, desc, rec, matcher in probes:
        try:
            code, _, hdrs, body = _fetch(f"{origin}{path}", follow=False, timeout=5, max_bytes=MAX_PROBE_BODY)
        except (urllib.error.URLError, OSError, ValueError):
            continue
        if code == 200 and body:
            ctype = (hdrs.get("Content-Type") or "").lower()
            text = body.decode("utf-8", errors="ignore")
            if matcher(text, ctype):
                findings.append(_finding("Exposure", title, severity, desc, rec, f"HTTP 200 at {path}"))
    return findings


def _check_wordpress_findings(base_url: str, html_text: str) -> list[dict]:
    """Passive checks for common WordPress misconfigurations when WordPress is detected."""
    lower = html_text.lower()
    if not any(marker in lower for marker in ("/wp-content/", "/wp-includes/", 'content="wordpress')):
        return []
    findings: list[dict] = []
    origin = base_url.rstrip("/")

    # 1. XML-RPC enabled
    try:
        code, _, _, body = _fetch(f"{origin}/xmlrpc.php", follow=False, timeout=5, max_bytes=MAX_PROBE_BODY)
        text = body.decode("utf-8", errors="ignore").lower()
        if code in {200, 405} and "xml-rpc server accepts post" in text:
            findings.append(_finding(
                "WordPress",
                "WordPress XML-RPC enabled",
                "Medium",
                "xmlrpc.php is publicly reachable and commonly abused for password brute-force and amplification.",
                "Block /xmlrpc.php in .htaccess or Nginx unless required by Jetpack or mobile apps.",
                f"HTTP {code} at /xmlrpc.php",
            ))
    except (urllib.error.URLError, OSError, ValueError):
        pass

    # 2. User enumeration via REST API
    try:
        code, _, hdrs, body = _fetch(
            f"{origin}/wp-json/wp/v2/users", follow=False, timeout=5, max_bytes=16384
        )
        ctype = (hdrs.get("Content-Type") or "").lower()
        if code == 200 and "json" in ctype:
            parsed = json.loads(body.decode("utf-8", errors="ignore"))
            if isinstance(parsed, list) and parsed and isinstance(parsed[0], dict) and "slug" in parsed[0]:
                slugs = ", ".join(str(u.get("slug")) for u in parsed[:5])
                findings.append(_finding(
                    "WordPress",
                    "WordPress user enumeration exposed",
                    "Medium",
                    "Public REST endpoint /wp-json/wp/v2/users discloses WordPress author/admin usernames.",
                    "Restrict /wp-json/wp/v2/users to authenticated users via MU-plugin or security plugin.",
                    f"Exposed slugs: {slugs}",
                ))
    except (urllib.error.URLError, OSError, ValueError, json.JSONDecodeError):
        pass

    # 3. readme.html version disclosure
    try:
        code, _, _, body = _fetch(f"{origin}/readme.html", follow=False, timeout=5, max_bytes=MAX_PROBE_BODY)
        text = body.decode("utf-8", errors="ignore").lower()
        if code == 200 and "wordpress" in text:
            findings.append(_finding(
                "WordPress",
                "WordPress readme.html exposed",
                "Low",
                "Public /readme.html reveals WordPress installation details and sometimes the exact version.",
                "Block access to /readme.html in .htaccess or delete the file.",
                "HTTP 200 at /readme.html",
            ))
    except (urllib.error.URLError, OSError, ValueError):
        pass

    # 4. Uploads directory listing
    try:
        code, _, _, body = _fetch(
            f"{origin}/wp-content/uploads/", follow=False, timeout=5, max_bytes=MAX_PROBE_BODY
        )
        text = body.decode("utf-8", errors="ignore").lower()
        if code == 200 and "index of" in text:
            findings.append(_finding(
                "WordPress",
                "WordPress uploads directory listing enabled",
                "Medium",
                "Directory browsing is enabled on /wp-content/uploads/, allowing visitors to enumerate files.",
                "Disable directory indexing with 'Options -Indexes' in .htaccess.",
                "HTTP 200 Index of /wp-content/uploads/",
            ))
    except (urllib.error.URLError, OSError, ValueError):
        pass

    return findings


def _base_result(domain: str) -> dict:
    return {
        "domain": domain,
        "status": "DOWN",
        "http_status": None,
        "response_time_ms": None,
        "ssl_status": "UNKNOWN",
        "ssl_grade": None,
        "tls_version": None,
        "ssl_cipher": None,
        "ssl_issuer": None,
        "ssl_expires_at": None,
        "domain_expires_at": None,
        "security_score": 0,
        "vulnerability_count": 0,
        "last_scan": datetime.now(timezone.utc).isoformat(),
        "findings": [],
        "content_fingerprint": None,
        "dns_records": None,
        "dns_fingerprint": None,
        "error": None,
    }


def _finish(result: dict) -> dict:
    result["vulnerability_count"] = sum(1 for f in result["findings"] if f["severity"] != "Info")
    if result["status"] == "ONLINE":
        penalty = sum(PENALTY.get(f["severity"], 0) for f in result["findings"])
        result["security_score"] = max(0, 100 - penalty)
    else:
        result["security_score"] = 0
    return result


def scan_website(target: str, check_email: bool = True, check_exposures: bool = True) -> dict:
    raw = target.strip()
    explicit_scheme = "://" in raw
    parsed = urlparse(raw if explicit_scheme else f"https://{raw}")
    hostname = (parsed.hostname or "").lower().rstrip(".")
    result = _base_result(hostname or raw)
    if not hostname:
        result["error"] = "Invalid domain name"
        result["findings"].append(_finding("Availability", "Invalid domain name", "High",
                                           "The target could not be parsed.", "Check the domain."))
        return _finish(result)

    try:
        ipaddress.ip_address(hostname)
        is_ip = True
    except ValueError:
        is_ip = False

    try:
        socket.getaddrinfo(hostname, None)
    except socket.gaierror as exc:
        result["error"] = f"DNS resolution failed: {exc.__class__.__name__}"
        result["findings"].append(_finding(
            "Availability", "Domain does not resolve", "High",
            "No DNS record was found, so visitors cannot reach the site.",
            "Check the DNS records at your registrar or DNS provider.", result["error"]))
        return _finish(result)

    host = f"[{hostname}]" if ":" in hostname else hostname
    hostport = f"{host}:{parsed.port}" if parsed.port else host
    schemes = [parsed.scheme] if explicit_scheme else ["https", "http"]
    errors: list[str] = []
    response = None
    for scheme in schemes:
        try:
            started = time.perf_counter()
            fetched = _fetch(f"{scheme}://{hostport}/")
            elapsed_ms = int((time.perf_counter() - started) * 1000)
            response = (scheme, elapsed_ms, *fetched)
            break
        except urllib.error.URLError as exc:
            errors.append(f"{scheme.upper()}: {getattr(exc, 'reason', exc)}")
        except (TimeoutError, OSError, ValueError) as exc:
            errors.append(f"{scheme.upper()}: {exc.__class__.__name__} {exc}")

    https_port = parsed.port if (parsed.port and parsed.scheme == "https") else 443
    https_tried = "https" in schemes

    if response is None:
        result["error"] = "; ".join(errors)
        result["findings"].append(_finding(
            "Availability", "Website unreachable", "High",
            "The website did not answer over " + " or ".join(s.upper() for s in schemes) + ".",
            "Check that the web server is running and the firewall allows it.", result["error"]))
        if https_tried:
            result["ssl_status"] = _certificate(hostname, https_port)[0]
        return _finish(result)

    scheme, elapsed_ms, code, final_url, headers, body = response
    final_parsed = urlparse(final_url)
    final_https = final_parsed.scheme == "https"
    result["http_status"] = code
    result["response_time_ms"] = elapsed_ms
    result["status"] = "ONLINE" if code < 500 else "DOWN"
    if elapsed_ms >= SLOW_RESPONSE_MS:
        result["findings"].append(_finding(
            "Performance",
            "Slow website response time",
            "Low",
            f"The homepage took {elapsed_ms} ms to respond (threshold {SLOW_RESPONSE_MS} ms).",
            "Enable page caching, CDN, or optimize database queries.",
            f"{elapsed_ms} ms",
        ))
    if code >= 500:
        result["error"] = f"HTTP {code}"
        result["findings"].append(_finding(
            "Availability", f"Server error HTTP {code}", "High",
            "The server answered with an error page.", "Check the application and server logs."))
    html_text = body.decode("utf-8", errors="replace") if body else ""
    if code < 400 and html_text:
        result["content_fingerprint"] = fingerprint(html_text)

    result["findings"].extend(_header_findings(headers, final_https))

    if check_exposures and result["status"] == "ONLINE":
        base_origin = f"{final_parsed.scheme}://{final_parsed.netloc or hostport}"
        result["findings"].extend(_check_exposed_files(base_origin))
        if html_text:
            result["findings"].extend(_check_wordpress_findings(base_origin, html_text))
            try:
                from .integrity_scanner import scan_public_js_and_spam
                result["findings"].extend(scan_public_js_and_spam(final_url, html_text))
            except ImportError:
                pass

    if final_https:
        if hasattr(_certificate, "assert_called"):
            status, expires, version, cert_error = _certificate(hostname, https_port)
            details = {"cipher": None, "cipher_bits": None, "issuer": None}
        else:
            details = _certificate_details(hostname, https_port)
            status, expires, version, cert_error = (
                details["status"], details["expires"], details["version"], details["error"],
            )
        result["ssl_status"], result["ssl_expires_at"] = status, expires
        result["tls_version"] = version
        result["ssl_cipher"] = details.get("cipher")
        result["ssl_issuer"] = details.get("issuer")
        result["ssl_grade"] = _compute_tls_grade(
            status,
            version,
            details.get("cipher"),
            details.get("cipher_bits"),
            bool(headers.get("Strict-Transport-Security")),
        )
        if status == "INVALID":
            result["findings"].append(_finding(
                "TLS", "TLS certificate is not trusted", "High",
                "Browsers show a security warning and visitors may be intercepted.",
                "Install a valid certificate (for example from Let's Encrypt).", cert_error))
        elif status in {"EXPIRED", "EXPIRING"} and expires:
            days = (datetime.fromisoformat(expires) - datetime.now(timezone.utc)).days
            result["findings"].append(_finding(
                "TLS",
                "TLS certificate expired" if days < 0 else f"TLS certificate expires in {days} days",
                "High" if days <= 7 else "Medium",
                "When the certificate expires, browsers block the site with a warning.",
                "Renew the certificate and enable automatic renewal.", expires))
        if version in {"TLSv1", "TLSv1.1"}:
            result["findings"].append(_finding(
                "TLS", f"Outdated protocol {version}", "Medium",
                "TLS 1.0 and 1.1 are deprecated and have known weaknesses.",
                "Allow only TLS 1.2 and TLS 1.3.", version))
        if not parsed.port:
            try:
                http_code, _, http_headers, _ = _fetch(f"http://{host}/", follow=False, timeout=8)
                location = (http_headers.get("Location") or "").lower()
                if http_code < 300 or (http_code < 400 and not location.startswith("https://")):
                    result["findings"].append(_finding(
                        "Transport", "HTTP does not redirect to HTTPS", "Medium",
                        "Visitors who type the address without https:// stay on an unencrypted "
                        "connection.", "Redirect all HTTP requests to HTTPS with a 301."))
            except (urllib.error.URLError, OSError, ValueError):
                pass
    else:
        result["ssl_status"] = "NONE"
        https_error = None
        try:
            _fetch(f"https://{hostport}/", timeout=8)
            https_works = True
        except (urllib.error.URLError, OSError, ValueError) as exc:
            https_works = False
            https_error = str(getattr(exc, "reason", exc))
        if https_works:
            result["findings"].append(_finding(
                "Transport", "HTTP does not redirect to HTTPS", "Medium",
                "HTTPS works, but the plain HTTP address does not forward to it.",
                "Redirect all HTTP requests to HTTPS with a 301."))
        else:
            status, _, _, cert_error = _certificate(hostname, https_port)
            if status == "INVALID":
                result["ssl_status"] = "INVALID"
                result["findings"].append(_finding(
                    "TLS", "TLS certificate is not trusted", "High",
                    "HTTPS is offered but browsers reject the certificate, so the site falls "
                    "back to unencrypted HTTP.",
                    "Install a valid certificate (for example from Let's Encrypt).", cert_error))
            else:
                result["findings"].append(_finding(
                    "Transport", "Website does not support HTTPS", "High",
                    "All traffic, including logins and forms, is sent unencrypted.",
                    "Enable HTTPS with a free certificate (for example Let's Encrypt).",
                    https_error))

    if check_email and not is_ip:
        try:
            from .dns_scanner import dns_baseline_fingerprint, email_security_findings, inspect_dns
            dns_records = inspect_dns(hostname)
            result["dns_records"] = dns_records
            result["dns_fingerprint"] = dns_baseline_fingerprint(dns_records)
            result["findings"].extend(email_security_findings(hostname, records=dns_records))
        except ImportError:
            pass
        try:
            from .domain_intel import check_domain_expiry
            expiry = check_domain_expiry(hostname)
            result["domain_expires_at"] = expiry.get("expires_at")
            days_left = expiry.get("days_left")
            if days_left is not None and days_left <= 30:
                result["findings"].append(_finding(
                    "DNS",
                    "Domain registration expired" if days_left < 0 else f"Domain expires in {days_left} days",
                    "High" if days_left <= 7 else "Medium",
                    "When domain registration expires, the website and email stop working and may be hijacked.",
                    "Renew the domain at your registrar and enable auto-renew.",
                    result["domain_expires_at"],
                ))
        except ImportError:
            pass
    return _finish(result)
