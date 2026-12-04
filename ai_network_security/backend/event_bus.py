"""Lightweight thread-safe in-process event bus for real-time Server-Sent Events (SSE)."""
import json
import queue
import threading
from collections import deque
from datetime import datetime, timezone

_lock = threading.Lock()
_recent: deque[dict] = deque(maxlen=50)
_subscribers: set[queue.Queue[dict]] = set()
_seq = 0


def publish_event(event_type: str, title: str, severity: str = "Info", detail: str = "") -> dict:
    global _seq
    with _lock:
        _seq += 1
        event = {
            "id": _seq,
            "type": event_type,
            "severity": severity,
            "title": title,
            "detail": detail,
            "timestamp": datetime.now(timezone.utc).isoformat(),
        }
        _recent.appendleft(event)
        dead: list[queue.Queue[dict]] = []
        for sub in _subscribers:
            try:
                sub.put_nowait(event)
            except queue.Full:
                dead.append(sub)
        for sub in dead:
            _subscribers.discard(sub)
    return event


def get_recent_events(limit: int = 30) -> list[dict]:
    with _lock:
        return list(_recent)[:limit]


def subscribe() -> queue.Queue[dict]:
    q: queue.Queue[dict] = queue.Queue(maxsize=100)
    with _lock:
        _subscribers.add(q)
    return q


def unsubscribe(q: queue.Queue[dict]) -> None:
    with _lock:
        _subscribers.discard(q)


def format_sse(event: dict) -> str:
    return f"id: {event['id']}\nevent: soc_event\ndata: {json.dumps(event)}\n\n"
