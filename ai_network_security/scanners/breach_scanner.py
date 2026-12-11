"""Passive email data breach lookup using the free public XposedOrNot API."""
import re
from urllib.parse import quote

import requests

EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")


def check_email_breaches(email: str, timeout: float = 10.0) -> dict:
    clean = email.strip().lower()
    if not EMAIL_RE.match(clean):
        raise ValueError("Masukkan alamat email yang valid (contoh: admin@domain.com).")

    url = f"https://api.xposedornot.com/v1/check-email/{quote(clean)}"
    try:
        resp = requests.get(
            url,
            headers={"User-Agent": "AI-Network-Security/1.6 (defensive)"},
            timeout=timeout,
        )
    except requests.RequestException as exc:
        return {
            "email": clean,
            "status": "ERROR",
            "breach_count": 0,
            "breaches": [],
            "error": f"Gagal menghubungi API XposedOrNot: {exc}",
        }

    if resp.status_code == 404:
        return {
            "email": clean,
            "status": "CLEAN",
            "breach_count": 0,
            "breaches": [],
            "error": None,
        }

    if not resp.ok:
        return {
            "email": clean,
            "status": "ERROR",
            "breach_count": 0,
            "breaches": [],
            "error": f"XposedOrNot HTTP {resp.status_code}",
        }

    try:
        data = resp.json()
    except ValueError:
        return {
            "email": clean,
            "status": "ERROR",
            "breach_count": 0,
            "breaches": [],
            "error": "Respons tidak valid dari layanan breach lookup.",
        }

    raw_breaches = data.get("breaches")
    names: list[str] = []
    if isinstance(raw_breaches, list):
        for entry in raw_breaches:
            if isinstance(entry, list):
                names.extend(str(item) for item in entry if item)
            elif entry:
                names.append(str(entry))

    unique = sorted(set(names))
    return {
        "email": clean,
        "status": "BREACHED" if unique else "CLEAN",
        "breach_count": len(unique),
        "breaches": unique[:50],
        "error": None,
    }
