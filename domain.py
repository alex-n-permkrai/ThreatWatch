"""Предметная модель и правила обнаружения ThreatWatch."""

from __future__ import annotations

from collections import defaultdict, deque
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Protocol


class InputError(ValueError):
    """Входные данные не соответствуют контракту приложения."""


@dataclass(frozen=True)
class Event:
    """Нормализованное событие; время всегда содержит часовой пояс."""

    time: datetime
    kind: str
    src: str
    dst: str
    priority: int = 0
    signature_id: int = 0
    event_id: str = ""


@dataclass(frozen=True)
class Reputation:
    """Результат одной проверки IP, а не характеристика всего узла."""

    ip: str
    malicious: int


@dataclass(frozen=True)
class Finding:
    """Сигнал и минимальные данные для его ручной проверки."""

    rule: str
    subject: str
    severity: str
    evidence: dict[str, str | int | float]


class ReputationSource(Protocol):
    """Общий контракт для учебного и сетевого источников."""

    def lookup(self, ip: str) -> Reputation:
        """Получить статистику именно для переданного IP."""
        ...


@dataclass(frozen=True)
class Policy:
    """Явные пороги анализа; сохраняются вместе с результатом."""

    dns_count: int = 5
    window_seconds: int = 60
    malicious_count: int = 3

    def __post_init__(self) -> None:
        if min(self.dns_count, self.window_seconds, self.malicious_count) < 1:
            raise ValueError("Пороги должны быть положительными.")


class Detector:
    """Применяет независимые правила к одному набору событий."""

    def __init__(self, policy: Policy) -> None:
        self.policy = policy

    def analyze(
        self,
        events: list[Event],
        reputation: Reputation | None,
    ) -> list[Finding]:
        """Вернуть находки; отсутствие находок является нормальным исходом."""
        findings = []
        dns_times: dict[str, list[datetime]] = defaultdict(list)

        for event in events:
            if event.kind == "dns":
                dns_times[event.src].append(event.time)
            elif event.kind == "alert" and event.priority <= 2:
                findings.append(
                    Finding(
                        rule="IDS_ALERT",
                        subject=event.src,
                        severity="high" if event.priority == 1 else "medium",
                        evidence={
                            "destination": event.dst,
                            "timestamp": event.time.isoformat(),
                            "signature_id": event.signature_id,
                            "event_id": event.event_id,
                            "suricata_priority": event.priority,
                        },
                    )
                )

        for src, times in sorted(dns_times.items()):
            finding = self._dns_peak(src, times)
            if finding is not None:
                findings.append(finding)

        if (
            reputation is not None
            and reputation.malicious >= self.policy.malicious_count
        ):
            findings.append(
                Finding(
                    rule="IP_REPUTATION",
                    subject=reputation.ip,
                    severity="high",
                    evidence={
                        "malicious_votes": reputation.malicious,
                        "threshold": self.policy.malicious_count,
                    },
                )
            )

        return findings

    def _dns_peak(self, src: str, times: list[datetime]) -> Finding | None:
        """Найти самый плотный интервал (t - window, t] для одного IP.

        Упорядочиваем события: строки реального журнала могут прийти
        не по времени. Один клиент даёт не более одной DNS-находки.
        При равных максимумах сохраняется первый интервал.
        """
        window: deque[datetime] = deque()
        span = timedelta(seconds=self.policy.window_seconds)
        peak = 0
        first = last = min(times)

        for current in sorted(times):
            while window and current - window[0] >= span:
                window.popleft()
            window.append(current)

            if len(window) > peak:
                peak = len(window)
                first, last = window[0], current

        if peak < self.policy.dns_count:
            return None

        return Finding(
            rule="DNS_BURST",
            subject=src,
            severity="medium",
            evidence={
                "peak_requests": peak,
                "window_seconds": self.policy.window_seconds,
                "first_request": first.isoformat(),
                "last_request": last.isoformat(),
            },
        )
