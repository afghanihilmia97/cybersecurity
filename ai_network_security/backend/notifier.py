import logging
import os
import subprocess
import sys
import threading

import requests

log = logging.getLogger(__name__)

# Title and message travel through environment variables so alert text can never
# be interpreted as PowerShell code.
_TOAST_SCRIPT = (
    "Add-Type -AssemblyName System.Windows.Forms;"
    "Add-Type -AssemblyName System.Drawing;"
    "$n=New-Object System.Windows.Forms.NotifyIcon;"
    "$n.Icon=[System.Drawing.SystemIcons]::Warning;"
    "$n.Visible=$true;"
    "$n.ShowBalloonTip(10000,$env:AI_SEC_TITLE,$env:AI_SEC_MESSAGE,'Warning');"
    "Start-Sleep -Seconds 10;"
    "$n.Dispose()"
)


def show_desktop_notification(title: str, message: str) -> bool:
    if sys.platform != "win32":
        return False
    env = dict(os.environ, AI_SEC_TITLE=title[:63], AI_SEC_MESSAGE=message[:255] or " ")
    try:
        subprocess.Popen(
            ["powershell.exe", "-NoProfile", "-NonInteractive", "-WindowStyle", "Hidden",
             "-Command", _TOAST_SCRIPT],
            env=env,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )
        return True
    except OSError as exc:
        log.warning("Desktop notification failed: %s", exc)
        return False


def send_telegram(
    title: str,
    message: str,
    severity: str,
    token: str | None = None,
    chat_id: str | None = None,
) -> bool:
    bot_token = token or os.getenv("AI_SECURITY_TELEGRAM_TOKEN")
    target_chat = chat_id or os.getenv("AI_SECURITY_TELEGRAM_CHAT_ID")
    if not bot_token or not target_chat:
        return False
    try:
        response = requests.post(
            f"https://api.telegram.org/bot{bot_token}/sendMessage",
            json={"chat_id": target_chat, "text": f"[{severity}] {title}\n{message}"},
            timeout=10,
        )
        return response.ok
    except requests.RequestException as exc:
        log.warning("Telegram notification failed: %s", exc)
        return False


def send_webhook(
    title: str,
    message: str,
    severity: str,
    webhook_url: str | None = None,
) -> bool:
    url = (webhook_url or os.getenv("AI_SECURITY_WEBHOOK_URL") or "").strip()
    if not url or not url.startswith(("https://", "http://")):
        return False
    text = f"[{severity}] {title}\n{message}"
    # Discord expects `content`, Slack/generic webhooks accept `text`.
    payload = {"content": text, "text": text, "severity": severity, "title": title, "message": message}
    try:
        response = requests.post(url, json=payload, timeout=10)
        return response.ok
    except requests.RequestException as exc:
        log.warning("Webhook notification failed: %s", exc)
        return False


def notify_async(
    title: str,
    message: str,
    severity: str,
    *,
    telegram_token: str | None = None,
    telegram_chat_id: str | None = None,
    webhook_url: str | None = None,
) -> None:
    if os.getenv("AI_SECURITY_NOTIFY", "1") != "1":
        return

    def _send() -> None:
        show_desktop_notification(f"[{severity}] {title}", message)
        send_telegram(title, message, severity, token=telegram_token, chat_id=telegram_chat_id)
        send_webhook(title, message, severity, webhook_url=webhook_url)

    threading.Thread(target=_send, daemon=True).start()
