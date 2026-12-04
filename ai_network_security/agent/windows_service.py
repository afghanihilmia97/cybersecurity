"""Register or remove the local agent in Windows Task Scheduler.

Plain Python scripts cannot answer the Windows Service Control Manager directly,
so `schtasks.exe` at user logon is the reliable zero-dependency way to run the
agent in the background without NSSM or a pywin32 service wrapper.
"""
import argparse
import subprocess
import sys
from pathlib import Path

TASK_NAME = "AINetworkSecurityAgent"


def main() -> None:
    parser = argparse.ArgumentParser(description="Manage background scheduled task for the agent")
    parser.add_argument("--action", choices=["install", "uninstall"], required=True)
    parser.add_argument("--python", default=sys.executable, help="Path to python.exe")
    parser.add_argument("--api-url", default="http://127.0.0.1:8000")
    parser.add_argument("--interval", type=int, default=30)
    args = parser.parse_args()

    root = Path(__file__).resolve().parent.parent
    if args.action == "install":
        task_cmd = (
            f'cmd.exe /c cd /d "{root}" && '
            f'"{args.python}" -m agent.main --interval {args.interval} --api-url {args.api_url}'
        )
        command = [
            "schtasks.exe", "/Create", "/F",
            "/TN", TASK_NAME,
            "/SC", "ONLOGON",
            "/TR", task_cmd,
        ]
    else:
        command = ["schtasks.exe", "/Delete", "/F", "/TN", TASK_NAME]

    raise SystemExit(subprocess.run(command, check=False).returncode)


if __name__ == "__main__":
    main()
