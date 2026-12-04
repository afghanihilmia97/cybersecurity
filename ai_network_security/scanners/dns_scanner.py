import hashlib
import json

import dns.resolver


def _resolver() -> dns.resolver.Resolver:
    resolver = dns.resolver.Resolver()
    resolver.timeout = 3
    resolver.lifetime = 5
    return resolver


def _records(resolver: dns.resolver.Resolver, name: str, record_type: str) -> list[str]:
    try:
        return [str(answer).strip('"') for answer in resolver.resolve(name, record_type)]
    except Exception:
        return []


def inspect_dns(domain: str) -> dict[str, list[str]]:
    resolver = _resolver()
    records = {t: _records(resolver, domain, t) for t in ("A", "AAAA", "MX", "NS", "TXT", "CAA")}
    records["DMARC"] = _records(resolver, f"_dmarc.{domain}", "TXT")
    return records


def dns_baseline_fingerprint(records: dict[str, list[str]]) -> str | None:
    """Hash core routing records (A, AAAA, NS, MX) to detect unexpected DNS hijacking."""
    tracked = {
        key: sorted(records.get(key) or [])
        for key in ("A", "AAAA", "NS", "MX")
    }
    if not any(tracked.values()):
        return None
    canonical = json.dumps(tracked, sort_keys=True)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def email_security_findings(domain: str, records: dict[str, list[str]] | None = None) -> list[dict]:
    """Check SPF, DMARC (for mail domains), and CAA records."""
    if records is None:
        resolver = _resolver()
        mx = _records(resolver, domain, "MX")
        txt_list = _records(resolver, domain, "TXT")
        dmarc_list = _records(resolver, f"_dmarc.{domain}", "TXT")
        caa_list = _records(resolver, domain, "CAA")
    else:
        mx = records.get("MX") or []
        txt_list = records.get("TXT") or []
        dmarc_list = records.get("DMARC") or []
        caa_list = records.get("CAA") or []

    findings: list[dict] = []
    if not caa_list:
        findings.append({
            "category": "DNS",
            "title": "CAA record missing",
            "severity": "Info",
            "description": "No Certification Authority Authorization (CAA) record restricts which "
                           "certificate authorities may issue TLS certificates for this domain.",
            "recommendation": "Publish a CAA record such as '0 issue \"letsencrypt.org\"'.",
            "evidence": None,
        })

    if not mx:
        return findings

    txt = " ".join(txt_list).replace('" "', "")
    if "v=spf1" not in txt.lower():
        findings.append({
            "category": "Email",
            "title": "SPF record missing",
            "severity": "Low",
            "description": "The domain receives mail but publishes no SPF record, so others can "
                           "send email that appears to come from it.",
            "recommendation": "Publish a TXT record such as 'v=spf1 include:<mail-provider> -all'.",
            "evidence": None,
        })

    dmarc = " ".join(dmarc_list).lower()
    if "v=dmarc1" not in dmarc:
        findings.append({
            "category": "Email",
            "title": "DMARC record missing",
            "severity": "Low",
            "description": "Without DMARC, mail servers have no policy for rejecting spoofed "
                           "email from this domain.",
            "recommendation": "Publish _dmarc TXT 'v=DMARC1; p=quarantine; rua=mailto:<you>'.",
            "evidence": None,
        })
    elif "p=none" in dmarc:
        findings.append({
            "category": "Email",
            "title": "DMARC policy is monitoring-only (p=none)",
            "severity": "Info",
            "description": "DMARC is present with p=none, which only reports spoofing without "
                           "quarantining or rejecting spoofed emails.",
            "recommendation": "After reviewing reports, tighten DMARC policy to p=quarantine or p=reject.",
            "evidence": dmarc_list[0] if dmarc_list else None,
        })
    return findings
