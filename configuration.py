"""Загрузка открытых настроек и локальных секретов проекта."""

from __future__ import annotations

import json
import os
from dataclasses import dataclass
from pathlib import Path

from dotenv import load_dotenv

from domain import InputError, Policy
from integrations import normalize_ids
from service import ROOT, Secrets, Settings
from sources import ipv4


@dataclass(frozen=True)
class Configuration:
    log: Path
    output: Path
    settings: Settings


def read_secrets() -> Secrets:
    load_dotenv(ROOT / ".env", override=False)
    return Secrets(
        vt=os.getenv("VT_API_KEY", ""),
        vulners=os.getenv("VULNERS_API_KEY", ""),
        telegram=os.getenv("TELEGRAM_BOT_TOKEN", ""),
        chat=os.getenv("TELEGRAM_CHAT_ID", ""),
    )


def positive(data: dict, name: str, maximum: int) -> int:
    value = data.get(name)
    if type(value) is not int or not 1 <= value <= maximum:
        raise InputError(f"{name}: ожидается целое от 1 до {maximum}.")
    return value


def id_list(data: dict, name: str) -> tuple[str, ...]:
    values = data.get(name)
    if not isinstance(values, list) or not all(
        isinstance(value, str) for value in values
    ):
        raise InputError(f"{name}: ожидается список строк.")
    if name == "priority_cves" and not values:
        return ()
    return normalize_ids(values)


def read_config(path: Path | None = None) -> Configuration:
    if path is None:
        local = ROOT / "config.json"
        path = local if local.is_file() else ROOT / "config.example.json"

    try:
        with path.open("rb") as stream:
            raw = stream.read(65_537)
        if len(raw) > 65_536:
            raise InputError("Файл настроек больше 64 КиБ.")
        data = json.loads(raw)
    except (OSError, UnicodeError, json.JSONDecodeError, RecursionError):
        raise InputError("Не удалось прочитать JSON настроек.") from None

    if not isinstance(data, dict):
        raise InputError("Настройки должны быть объектом JSON.")

    paths = []
    for name in ("log", "output"):
        value = data.get(name)
        if not isinstance(value, str) or not value.strip() or "\0" in value:
            raise InputError(f"Проверьте путь в поле {name}.")
        paths.append(path.parent / value)

    cvss = data.get("cvss_min")
    if type(cvss) not in (int, float) or not 0 <= cvss <= 10:
        raise InputError("cvss_min: ожидается число от 0 до 10.")

    settings = Settings(
        ip=ipv4(data.get("demo_ip")),
        cves=id_list(data, "cves"),
        priority_cves=id_list(data, "priority_cves"),
        policy=Policy(
            positive(data, "dns_count", 50_000),
            positive(data, "window_seconds", 86_400),
            positive(data, "malicious_count", 1_000),
        ),
        cvss_min=float(cvss),
    )
    return Configuration(paths[0], paths[1], settings)
