"""Журнал запуска, реакция оператора и сохранение артефактов."""

from __future__ import annotations

import json
import logging
from collections import Counter
from pathlib import Path
from tempfile import TemporaryDirectory
from threading import Lock
from uuid import uuid4

from matplotlib.backends.backend_agg import FigureCanvasAgg
from matplotlib.figure import Figure
from matplotlib.ticker import MaxNLocator

from risk import LEVELS, Assessment

RULE_NAMES = {
    "IDS_ALERT": "Предупреждение IDS",
    "DNS_BURST": "Всплеск DNS-запросов",
    "IP_REPUTATION": "Репутация IP",
    "HIGH_CVSS": "Высокая оценка CVSS",
}
RULES = tuple(RULE_NAMES)
PLOT_LOCK = Lock()


class ConsoleResponder:
    """Все действия локальные; правила сети и ОС не меняются."""

    def notify(self, items: list[Assessment], logger: logging.Logger) -> None:
        for item in items:
            message = (
                f"{item.severity.upper()} | {RULE_NAMES[item.rule]} | "
                f"{item.subject} | {item.risk_score}/100 | {item.action}"
            )
            if item.block_candidate:
                message += f" | IP для имитации: {item.block_candidate}"
            logger.info(
                "Находка оценена",
                extra={"event": "finding.assessed", "fields": {
                    "rule": item.rule, "severity": item.severity,
                    "risk_score": item.risk_score,
                }},
            )

            if item.severity in ("высокий", "критический"):
                print(message)


class ReportWriter:
    def __init__(self, root: Path) -> None:
        self.root = root

    def write(self, report: dict, journal: str) -> Path:
        parent = self.root / report["mode"]
        parent.mkdir(parents=True, exist_ok=True)
        final = parent / uuid4().hex

        with TemporaryDirectory(dir=parent) as tmp:
            stage = Path(tmp) / "run"
            stage.mkdir()
            counts = report["counts_by_rule"]
            levels = Counter(row["severity"] for row in report["findings"])

            with PLOT_LOCK:
                self._chart(
                    stage / "chart.png",
                    "Причины обнаружения",
                    {RULE_NAMES[key]: counts[key] for key in RULES},
                    ["#355c88", "#15847b", "#8261a8", "#b36838"],
                )
                self._chart(
                    stage / "risk.png",
                    "Распределение находок по уровню риска",
                    {level: levels[level] for level in LEVELS},
                    ["#45866c", "#ab8729", "#c56532", "#aa384a"],
                )

            text = json.dumps(
                report, ensure_ascii=False, indent=2, allow_nan=False
            )
            (stage / "report.json").write_text(text + "\n", encoding="utf-8")
            (stage / "monitor.log").write_text(journal, encoding="utf-8")
            (stage / "metrics.json").write_text(
                json.dumps(report["metrics"], ensure_ascii=False,
                           indent=2, allow_nan=False) + "\n",
                encoding="utf-8",
            )
            stage.rename(final)
        return final

    @staticmethod
    def _chart(
        path: Path,
        title: str,
        counts: dict[str, int],
        colors: list[str],
    ) -> None:
        labels = list(counts)
        values = list(counts.values())
        figure = Figure(figsize=(9, 4.5), constrained_layout=True)
        FigureCanvasAgg(figure)
        axis = figure.subplots()
        bars = axis.barh(labels, values, color=colors)
        axis.bar_label(bars, padding=5)
        axis.invert_yaxis()
        axis.set_xlim(0, max(1, max(values, default=0)) * 1.2 + 0.5)
        axis.xaxis.set_major_locator(MaxNLocator(integer=True))
        axis.set_xlabel("Количество находок, шт.")
        axis.set_title(title, loc="left", fontweight="bold")
        figure.suptitle("Итоговая работа по Python · Носков А.А.")
        figure.savefig(path, dpi=150)
