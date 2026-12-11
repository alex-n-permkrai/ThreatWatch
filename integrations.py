"""Внешние интеграции. справочник CVE и сводные уведомления."""

from __future__ import annotations

import json
import math
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Protocol

from domain import InputError
from sources import MAX_API_BYTES, as_object

DEFAULT_CVES = ("CVE-2021-44228", "CVE-2021-45046", "CVE-2021-45105")
CVE_PATTERN = re.compile(r"CVE-[0-9]{4}-[0-9]{4,19}")
VULNERS_URL = "https://vulners.com/api/v3/search/id/"


def normalize_ids(values: list[str] | tuple[str, ...]) -> tuple[str, ...]:
    """Нормализовать и убрать повторы с сохранением порядка."""
    ids = tuple(dict.fromkeys(v.strip().upper() for v in values if v.strip()))
    if not 1 <= len(ids) <= 25:
        raise InputError("Укажите от 1 до 25 различных CVE.")
    if any(not CVE_PATTERN.fullmatch(v) for v in ids):
        raise InputError("Ожидаются идентификаторы вида CVE-2021-44228.")
    return ids


@dataclass(frozen=True)
class Bulletin:
    """Нет оценки - неизвестно, а не нулевой риск."""

    cve: str
    score: float | None
    status: str


class BulletinSource(Protocol):
    def lookup(self, ids: tuple[str, ...]) -> list[Bulletin]: ...


def parse_bulletins(raw: bytes, ids: tuple[str, ...]) -> list[Bulletin]:
    try:
        root = as_object(json.loads(raw), "Ответ Vulners")
    except (ValueError, UnicodeError, RecursionError):
        raise InputError("Vulners: ожидался объект JSON.") from None

    if root.get("result") != "OK":
        raise InputError("Vulners не подтвердил успешный запрос.")
    data = as_object(root.get("data"), "Vulners.data")
    docs = as_object(data.get("documents"), "Vulners.documents")
    result = []

    for cve in ids:
        if cve not in docs:
            result.append(Bulletin(cve, None, "not_returned"))
            continue

        doc = as_object(docs[cve], "Карточка CVE")
        if doc.get("id") != cve:
            raise InputError("Vulners: ID внутри карточки не совпадает.")

        metric = doc.get("cvss")
        score = None if metric is None else as_object(metric, "cvss").get("score")
        if score is None:
            result.append(Bulletin(cve, None, "no_score"))
        elif (
            type(score) not in (int, float)
            or not 0 <= score <= 10
            or not math.isfinite(score)
        ):
            raise InputError("Vulners: CVSS должен быть числом от 0 до 10.")
        else:
            result.append(Bulletin(cve, float(score), "rated"))
    return result


class FixtureBulletins:
    """Читает локальный пример в той же форме, что и сетевой адаптер."""

    def __init__(self, path: Path):
        self.path = path

    def lookup(self, ids: tuple[str, ...]) -> list[Bulletin]:
        with self.path.open("rb") as stream:
            raw = stream.read(MAX_API_BYTES + 1)
        if len(raw) > MAX_API_BYTES:
            raise InputError("Файл учебных карточек слишком большой.")
        return parse_bulletins(raw, ids)
