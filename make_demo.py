"""Генерация воспроизводимого тестового набора событий Suricata EVE."""

from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Iterator

BASE = datetime(2026, 12, 1, 9, 0, tzinfo=timezone.utc)
DATA_DIR = Path(__file__).resolve().parent / "data"
DEFAULT_PATH = DATA_DIR / "test_dataset.eve.jsonl"


def event(
    second: int,
    client: int,
    kind: str,
    destination: str,
    **details: object,
) -> dict[str, object]:
    return {
        "timestamp": (BASE + timedelta(seconds=second)).isoformat(),
        "event_type": kind,
        "src_ip": f"10.20.0.{client}",
        "dest_ip": destination,
        **details,
    }


def events() -> Iterator[dict[str, object]]:
    """Вернуть фоновые события, серии DNS-запросов и предупреждения."""
    for turn in range(100):
        for client in range(1, 101):
            yield event(
                turn * 120 + client % 30,
                client,
                "dns",
                "1.1.1.1",
                dns={"type": "query", "rrname": "portal.example"},
            )

    for client in range(1, 101):
        yield event(12_000, client, "flow", "10.20.1.1")
        yield event(
            12_001,
            client,
            "dns",
            "10.20.1.1",
            dns={"type": "answer", "rrname": "portal.example"},
        )

    for client in range(1, 11):
        for offset in range(8):
            yield event(
                13_000 + offset,
                client,
                "dns",
                "1.1.1.1",
                dns={"type": "query", "rrname": "lab.example"},
            )
        yield event(
            13_010,
            client,
            "alert",
            "203.0.113.42",
            alert={
                "severity": 1 if client <= 3 else 2,
                "signature_id": 900100 + client,
                "signature": "Synthetic IDS alert",
            },
        )


def build(path: Path = DEFAULT_PATH) -> int:
    """Записать набор в JSONL и вернуть фактическое число записей."""
    path.parent.mkdir(parents=True, exist_ok=True)
    count = 0
    with path.open("w", encoding="utf-8", newline="\n") as stream:
        for row in events():
            stream.write(json.dumps(row, separators=(",", ":")) + "\n")
            count += 1
    return count


if __name__ == "__main__":
    print(f"Создано записей: {build()}. Файл: {DEFAULT_PATH}")
