"""Optional 2-way interactive Telegram Bot for remote SOC commands (/status, /alerts, /scan, /block)."""
import logging
import os
import threading
import time

import requests

from backend.database import get_connection
from backend.host_firewall import apply_windows_firewall_block, validate_block_ip

log = logging.getLogger("telegram_bot")


def _telegram_cfg() -> tuple[str | None, str | None, bool]:
    with get_connection() as connection:
        rows = connection.execute(
            "SELECT key, value FROM settings WHERE key IN ('telegram_bot_token','telegram_chat_id','telegram_bot_enabled')"
        ).fetchall()
    cfg = {r["key"]: r["value"] for r in rows}
    token = cfg.get("telegram_bot_token") or os.getenv("AI_SECURITY_TELEGRAM_TOKEN")
    chat_id = cfg.get("telegram_chat_id") or os.getenv("AI_SECURITY_TELEGRAM_CHAT_ID")
    enabled = cfg.get("telegram_bot_enabled", "false").lower() == "true"
    return token, chat_id, enabled


def _reply(token: str, chat_id: str, text: str) -> None:
    try:
        requests.post(
            f"https://api.telegram.org/bot{token}/sendMessage",
            json={"chat_id": chat_id, "text": text[:3900]},
            timeout=10,
        )
    except requests.RequestException:
        pass


def handle_telegram_command(text: str) -> str:
    parts = text.strip().split()
    if not parts:
        return "Perintah: /status, /alerts, /block <ip>, /help"
    cmd = parts[0].lower()

    if cmd in {"/help", "/start"}:
        return (
            "AI Network Security Remote SOC Bot\n"
            "/status - Ringkasan perangkat, website & peringatan\n"
            "/alerts - 5 peringatan terbuka terbaru\n"
            "/block <ip> - Karantina IP di Windows Firewall"
        )

    if cmd == "/status":
        with get_connection() as conn:
            dev_online = conn.execute("SELECT COUNT(*) FROM devices WHERE status!='DEVICE OFFLINE'").fetchone()[0]
            dev_total = conn.execute("SELECT COUNT(*) FROM devices").fetchone()[0]
            web_online = conn.execute("SELECT COUNT(*) FROM websites WHERE status='ONLINE'").fetchone()[0]
            web_total = conn.execute("SELECT COUNT(*) FROM websites").fetchone()[0]
            open_alerts = conn.execute("SELECT COUNT(*) FROM alerts WHERE acknowledged=0").fetchone()[0]
        return (
            f"Status SOC Lokal:\n"
            f"- Perangkat aktif: {dev_online}/{dev_total}\n"
            f"- Website online: {web_online}/{web_total}\n"
            f"- Peringatan terbuka: {open_alerts}"
        )

    if cmd == "/alerts":
        with get_connection() as conn:
            rows = conn.execute(
                "SELECT severity, title, created_at FROM alerts WHERE acknowledged=0 ORDER BY id DESC LIMIT 5"
            ).fetchall()
        if not rows:
            return "Tidak ada peringatan terbuka saat ini."
        lines = [f"[{r['severity']}] {r['title']} ({r['created_at']})" for r in rows]
        return "Peringatan Terbuka:\n" + "\n".join(lines)

    if cmd == "/block" and len(parts) >= 2:
        try:
            ip = validate_block_ip(parts[1])
        except ValueError as exc:
            return f"IP tidak valid: {exc}"
        fw = apply_windows_firewall_block(ip)
        with get_connection() as conn:
            conn.execute(
                "INSERT INTO firewall_blocks(ip,reason,rule_name,applied) VALUES(?,?,?,?) "
                "ON CONFLICT(ip) DO UPDATE SET applied=excluded.applied",
                (ip, "Blocked via Telegram Bot", fw["rule_name"], int(fw["applied"])),
            )
        return f"IP {ip} {'diblokir di Windows Firewall' if fw['applied'] else 'dicatat (butuh Administrator)'}."

    return "Perintah tidak dikenali. Ketik /help untuk daftar perintah."


def _poll_loop() -> None:
    offset = 0
    while True:
        token, allowed_chat, enabled = _telegram_cfg()
        if not enabled or not token or not allowed_chat:
            time.sleep(15)
            continue
        try:
            resp = requests.get(
                f"https://api.telegram.org/bot{token}/getUpdates",
                params={"timeout": 20, "offset": offset},
                timeout=25,
            )
            if not resp.ok:
                time.sleep(10)
                continue
            for upd in resp.json().get("result") or []:
                offset = max(offset, int(upd.get("update_id", 0)) + 1)
                msg = upd.get("message") or {}
                chat = str((msg.get("chat") or {}).get("id") or "")
                text = str(msg.get("text") or "").strip()
                # Strictly accept commands only from the authorized owner chat_id.
                if chat == str(allowed_chat) and text.startswith("/"):
                    _reply(token, chat, handle_telegram_command(text))
        except Exception as exc:
            log.debug("Telegram bot poll retry: %s", exc)
            time.sleep(10)


def start_telegram_bot_thread() -> None:
    threading.Thread(target=_poll_loop, daemon=True).start()
