"""Политика оценки риска как данные, а не как константы в коде."""

from __future__ import annotations

import json
from bisect import bisect_right
from dataclasses import asdict, dataclass
from pathlib import Path

from domain import InputError


@dataclass(frozen=True)
class Scoring:
    version: int
    thresholds: tuple[int, int, int]
    ids_first: int
    ids_other: int
    activity_cap: int
    match_weight: int
    match_cap: int
    dns_weight: int
    dns_cap: int
    vt_weight: int
    vt_cap: int
    contact_weight: int
    contact_cap: int
    cvss_weight: int
    watch_bonus: int

    def __post_init__(self):
        if type(self.version) is not int or self.version != 1:
            raise InputError("Неизвестная версия scoring policy.")
        ts = self.thresholds
        if (
            len(ts) != 3 or any(type(x) is not int for x in ts)
            or not 0 < ts[0] < ts[1] < ts[2] <= 100
        ):
            raise InputError("Границы риска должны строго возрастать.")
        for key, value in asdict(self).items():
            if key not in ("thresholds", "version"):
                if type(value) is not int or not 0 <= value <= 100:
                    raise InputError(f"Некорректный вес: {key}.")
        if self.ids_first < self.ids_other:
            raise InputError("Приоритет IDS 1 не должен весить меньше 2.")

    def level_index(self, score):
        if type(score) is not int or not 0 <= score <= 100:
            raise InputError("Балл должен быть целым от 0 до 100.")
        return bisect_right(self.thresholds, score)

    @classmethod
    def load(cls, path: Path):
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
            data["thresholds"] = tuple(data["thresholds"])
            return cls(**data)
        except (KeyError, TypeError, ValueError, OSError) as exc:
            raise InputError("Не удалось загрузить scoring policy.") from exc
