"""Запуск локальной панели из PowerShell и Visual Studio."""

import subprocess
import sys
from pathlib import Path


def main() -> int:
    root = Path(__file__).resolve().parent
    try:
        return subprocess.call(
            [sys.executable, "-m", "streamlit", "run", "dashboard.py",
             "--server.address=127.0.0.1"],
            cwd=root,
        )
    except KeyboardInterrupt:
        return 0


if __name__ == "__main__":
    raise SystemExit(main())
