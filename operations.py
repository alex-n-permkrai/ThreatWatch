"""Структурированный журнал и безопасный retention отчётов."""

from __future__ import annotations

import json
import logging
import re
import shutil
import time
from datetime import datetime, timezone
from pathlib import Path


class JsonFormatter(logging.Formatter):
    def format(self, record):
        return json.dumps({
            "ts": datetime.fromtimestamp(record.created, timezone.utc).isoformat(),
            "level": record.levelname,
            "event": getattr(record, "event", "message"),
            "message": record.getMessage(),
            "fields": getattr(record, "fields", {}),
        }, ensure_ascii=False, allow_nan=False)


def prune_reports(root: Path, *, days=30, clock=time.time):
    if type(days) is not int or days < 1:
        raise ValueError("Retention должен быть положительным.")
    cutoff = clock() - days * 86400
    removed = 0
    for mode in ("demo", "live"):
        parent = root / mode
        if parent.is_symlink() or not parent.is_dir():
            continue
        for run in parent.iterdir():
            if not re.fullmatch(r"[0-9a-f]{32}", run.name):
                continue
            if run.is_symlink() or not run.is_dir():
                continue
            report = run / "report.json"
            if report.is_symlink() or not report.is_file():
                continue
            try:
                if report.stat().st_mtime < cutoff:
                    shutil.rmtree(run)
                    removed += 1
            except FileNotFoundError:
                pass  # Другой локальный процесс уже удалил этот отчёт.
    return removed
