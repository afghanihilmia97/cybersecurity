import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from backend.database import get_connection


with get_connection() as connection:
    connection.execute(
        "DELETE FROM website_findings WHERE website_id IN "
        "(SELECT id FROM websites WHERE domain IN (?, ?))",
        ("unit-test-example.invalid", "localhost.invalid"),
    )
    connection.execute(
        "DELETE FROM websites WHERE domain IN (?, ?)",
        ("unit-test-example.invalid", "localhost.invalid"),
    )
    connection.execute(
        "DELETE FROM device_history WHERE device_id IN "
        "(SELECT id FROM devices WHERE LOWER(mac) IN (?, ?))",
        ("00:11:22:33:44:55", "f2:22:22:22:22:22"),
    )
    connection.execute(
        "DELETE FROM devices WHERE LOWER(mac) IN (?, ?)",
        ("00:11:22:33:44:55", "f2:22:22:22:22:22"),
    )
print("Cleaned synthetic test records")
