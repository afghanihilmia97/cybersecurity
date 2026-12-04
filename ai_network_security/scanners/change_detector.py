import hashlib
import re
import sqlite3

# Parts of a page that change on every request (scripts, nonces, CSRF tokens) and
# would otherwise make every scan look like a modification.
_VOLATILE = [
    re.compile(r"<script\b[^>]*>.*?</script>", re.S | re.I),
    re.compile(r"<style\b[^>]*>.*?</style>", re.S | re.I),
    re.compile(r"<!--.*?-->", re.S),
    re.compile(r"\b(nonce|integrity|data-nonce|csrf[-_]?token|_token|__requestverificationtoken)"
               r"\s*=\s*(\"[^\"]*\"|'[^']*')", re.I),
    re.compile(r"<input\b[^>]*type=[\"']hidden[\"'][^>]*>", re.I),
]


def normalize_html(html: str) -> str:
    for pattern in _VOLATILE:
        html = pattern.sub(" ", html)
    return re.sub(r"\s+", " ", html).strip()


def fingerprint(text: str) -> str:
    return hashlib.sha256(normalize_html(text).encode("utf-8")).hexdigest()


def compare_baseline(connection: sqlite3.Connection, website_id: int, current: str) -> dict:
    """Compare a page fingerprint with the stored one and move the baseline forward.

    Moving the baseline means one alert per change instead of one alert per scan.
    """
    key = f"website_baseline_{website_id}"
    row = connection.execute("SELECT value FROM settings WHERE key=?", (key,)).fetchone()
    if row and row["value"] == current:
        return {"baseline_created": False, "changed": False}
    connection.execute("INSERT OR REPLACE INTO settings(key,value) VALUES(?,?)", (key, current))
    if not row:
        return {"baseline_created": True, "changed": False}
    return {"baseline_created": False, "changed": True, "previous": row["value"]}
