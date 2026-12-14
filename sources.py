"""Ограниченное чтение Suricata EVE JSON и отчётов VirusTotal."""

from __future__ import annotations

import json
from dataclasses import dataclass
from datetime import datetime, timezone
from ipaddress import IPv4Address
from pathlib import Path

from domain import Event, InputError, Reputation
from state import digest

MAX_LOG_BYTES = 16 * 1024 * 1024
MAX_LINE_BYTES = 64 * 1024
MAX_EVENTS = 50_000
MAX_API_BYTES = 2 * 1024 * 1024
VT_ENDPOINT = "https://www.virustotal.com/api/v3/ip_addresses"


def as_object(value: object, label: str) -> dict:
    """Принимать объект JSON, но не список, строку или null."""
    if not isinstance(value, dict):
        raise InputError(f"{label}: ожидался объект JSON.")
    return value


def integer(value: object, label: str, minimum: int = 0) -> int:
    """Не принимать bool: в Python он является подклассом int."""
    if type(value) is not int or value < minimum:
        raise InputError(f"{label}: некорректное целое число.")
    return value


def ipv4(value: object) -> str:
    """Вернуть канонический IPv4; не принимать числа вместо строк."""
    if not isinstance(value, str):
        raise InputError("IP должен быть строкой.")
    try:
        return str(IPv4Address(value))
    except ValueError:
        raise InputError("Ожидался корректный IPv4.") from None


def public_ipv4(value: str) -> str:
    """Не разрешать запросы о внутренних и multicast-адресах."""
    address = IPv4Address(ipv4(value))
    if not address.is_global or address.is_multicast:
        raise InputError("Для live требуется публичный unicast IPv4.")
    return str(address)


def parse_time(value: object) -> datetime:
    """Привести время к UTC; не угадывать часовой пояс."""
    if not isinstance(value, str):
        raise InputError("В журнале отсутствует строка timestamp.")
    try:
        normalized = value
        if normalized.endswith("Z"):
            normalized = normalized[:-1] + "+00:00"
        elif (
            len(normalized) >= 5
            and normalized[-5] in "+-"
            and normalized[-4:].isascii()
            and normalized[-4:].isdigit()
        ):
            normalized = normalized[:-2] + ":" + normalized[-2:]
        result = datetime.fromisoformat(normalized)
    except ValueError:
        raise InputError("Некорректный timestamp.") from None
    if result.tzinfo is None:
        raise InputError("В timestamp не указан часовой пояс.")
    return result.astimezone(timezone.utc)


@dataclass(frozen=True)
class LogBatch:
    """Статистика чтения. Повреждённые строки не считаются фоновыми."""

    events: list[Event]
    records: int
    ignored: int
    damaged: int = 0
    truncated: bool = False


class EveReader:
    """Читает ограниченное IPv4-подмножество формата EVE JSON."""

    def read(self, path: Path, *, recover: bool = False) -> LogBatch:
        events: list[Event] = []
        records = ignored = damaged = total = 0
        truncated = False

        with path.open("rb") as stream:
            while raw := stream.readline(MAX_LINE_BYTES + 1):
                total += len(raw)
                if (
                    len(raw) > MAX_LINE_BYTES
                    or total > MAX_LOG_BYTES
                    or records >= MAX_EVENTS
                ):
                    if not recover:
                        raise InputError("Превышен лимит строки или журнала.")
                    # Не читаем хвост чрезмерно длинной строки как новый JSON.
                    truncated = True
                    break

                records += 1
                try:
                    row = as_object(json.loads(raw), "EVE")
                    event = self._parse_event(row)
                except (ValueError, RecursionError, OverflowError) as exc:
                    if not recover:
                        raise InputError(
                            f"Некорректная запись EVE, строка {records}."
                        ) from exc
                    damaged += 1
                    continue

                if event is None:
                    ignored += 1
                else:
                    events.append(event)

        return LogBatch(events, records, ignored, damaged, truncated)

    @staticmethod
    def _parse_event(row: dict) -> Event | None:
        kind = row.get("event_type")
        if not isinstance(kind, str):
            raise InputError("Не указан event_type.")
        if kind not in {"alert", "dns"}:
            return None

        priority = signature_id = 0
        if kind == "dns":
            dns = as_object(row.get("dns"), "dns")
            message_type = dns.get("type")
            if message_type in ("answer", "response"):
                return None
            if message_type not in ("query", "request"):
                raise InputError("Неизвестный тип DNS-сообщения.")
        else:
            alert = as_object(row.get("alert"), "alert")
            priority = integer(alert.get("severity"), "severity", 1)
            signature_id = integer(
                alert.get("signature_id"), "signature_id", 1
            )

        return Event(
            time=parse_time(row.get("timestamp")),
            kind=kind,
            src=ipv4(row.get("src_ip")),
            dst=ipv4(row.get("dest_ip")),
            priority=priority,
            signature_id=signature_id,
            event_id=digest(row),
        )


def parse_reputation(raw: bytes, expected_ip: str) -> Reputation:
    """Убедиться, что получен отчёт о нужном IP, а не просто HTTP 200."""
    try:
        root = as_object(json.loads(raw), "Ответ VT")
    except (ValueError, UnicodeError, RecursionError):
        raise InputError("Ответ VirusTotal не является объектом JSON.") from None

    data = as_object(root.get("data"), "data")
    if data.get("type") != "ip_address" or data.get("id") != expected_ip:
        raise InputError("Тип или адрес объекта VirusTotal не совпадает.")

    attrs = as_object(data.get("attributes"), "attributes")
    stats = as_object(attrs.get("last_analysis_stats"), "last_analysis_stats")
    votes = integer(stats.get("malicious"), "malicious")
    return Reputation(expected_ip, votes)


class FixtureSource:
    """Офлайн-источник; его данные всегда маркируются как учебные."""

    def __init__(self, path: Path) -> None:
        self.path = path

    def lookup(self, ip: str) -> Reputation:
        with self.path.open("rb") as stream:
            raw = stream.read(MAX_API_BYTES + 1)
        if len(raw) > MAX_API_BYTES:
            raise InputError("Учебный ответ превышает лимит.")
        return parse_reputation(raw, ip)
