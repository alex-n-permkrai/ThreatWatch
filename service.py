"""Прикладной сценарий пассивного мониторинга угроз."""

from __future__ import annotations

import io
import logging
from collections import Counter
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path

from composition import Dependencies
from contracts import validate
from domain import Detector, Finding, InputError, Policy, Reputation
from integrations import DEFAULT_CVES, normalize_ids
from operations import JsonFormatter, prune_reports
from reporting import RULES, ConsoleResponder
from risk import RiskEngine
from sources import LogBatch, ipv4, public_ipv4
from state import digest

ROOT = Path(__file__).resolve().parent
DATA = ROOT / "data"
DEMO_IP = "203.0.113.42"


@dataclass(frozen=True)
class Settings:
    mode: str = "demo"
    ip: str = DEMO_IP
    cves: tuple[str, ...] = DEFAULT_CVES
    policy: Policy = field(default_factory=Policy)
    cvss_min: float = 7.0
    priority_cves: tuple[str, ...] = ()


@dataclass(frozen=True)
class Secrets:
    vt: str = field(default="", repr=False)
    vulners: str = field(default="", repr=False)
    telegram: str = field(default="", repr=False)
    chat: str = field(default="", repr=False)


@dataclass(frozen=True)
class RunResult:
    directory: Path
    report: dict


class MonitorService:
    def __init__(self, deps: Dependencies) -> None:
        self.deps = deps
        self.writer = deps.writer

    def run(
        self,
        log: Path,
        settings: Settings,
        secrets: Secrets = Secrets(),
        *,
        telegram: bool = False,
        display_name: str | None = None,
        stream_id: str | None = None,
    ) -> RunResult:
        if settings.mode not in ("demo", "live"):
            raise InputError("Неизвестный режим.")
        if not 0 <= settings.cvss_min <= 10:
            raise InputError("Порог CVSS должен быть от 0 до 10.")

        deps = self.deps
        if not 1 <= settings.policy.window_seconds <= 86400:
            raise InputError("Окно должно находиться в диапазоне 1–86400 с.")
        if stream_id is not None and not 1 <= len(stream_id.strip()) <= 200:
            raise InputError("Имя потока должно содержать 1–200 символов.")
        scope = digest([
            settings.mode,
            ["sensor", stream_id.strip()] if stream_id is not None
            else ["path", str(log.resolve())],
        ])

        ids = normalize_ids(settings.cves)
        live = settings.mode == "live"
        target = public_ipv4(settings.ip) if live else ipv4(settings.ip)

        # Отдельный журнал для каждого запуска, включая сеансы веб-панели.
        buffer = io.StringIO()
        logger = logging.Logger("мониторинг", level=logging.INFO)
        handler = logging.StreamHandler(buffer)
        handler.setFormatter(JsonFormatter())
        logger.addHandler(handler)
        logger.info("Начало анализа. Режим: %s.", settings.mode)
        warnings: list[str] = []
        sources: dict[str, str] = {}

        def warn(message: str) -> None:
            warnings.append(message)
            logger.warning(message)

        batch = LogBatch([], 0, 0)
        try:
            batch = deps.reader.read(log, recover=True)
            sources["suricata"] = "partial" if (
                batch.damaged or batch.truncated
            ) else "ok"
            if batch.damaged:
                warn(f"Suricata: пропущено повреждённых строк: {batch.damaged}.")
            if batch.truncated:
                warn("Suricata: достигнут лимит чтения; анализ неполный.")
        except OSError:
            sources["suricata"] = "unavailable"
            warn("Suricata: журнал отсутствует или недоступен для чтения.")

        reputation: Reputation | None = None
        present = any(target in (e.src, e.dst) for e in batch.events)
        if not present:
            sources["virustotal"] = "not_checked"
            warn("VirusTotal: выбранный IP не найден в прочитанных событиях.")
        else:
            try:
                reputation, sources["virustotal"] = deps.vt(
                    settings.mode, target, secrets,
                )
            except InputError as exc:
                sources["virustotal"] = "unavailable"
                warn(str(exc))
            except OSError:
                sources["virustotal"] = "unavailable"
                warn("VirusTotal: файл демонстрационных данных недоступен.")

        bulletins = []
        try:
            bulletins, sources["vulners"] = deps.vulners(
                settings.mode, ids, secrets,
            )
        except InputError as exc:
            sources["vulners"] = "unavailable"
            warn(str(exc))
        except OSError:
            sources["vulners"] = "unavailable"
            warn("Vulners: файл демонстрационных данных недоступен.")

        with deps.store.transaction() as db:
            snapshot, metrics = deps.store.merge(db, scope, batch.events)
            if metrics["too_old"]:
                warn(f"Вне горизонта состояния: {metrics['too_old']} событий.")
            if sources["suricata"] == "unavailable":
                # Недоступность файла не выдаём за свежие IDS/DNS-сигналы.
                snapshot = []

            findings = Detector(settings.policy).analyze(snapshot, reputation)
            for bulletin in bulletins:
                if bulletin.score is not None and bulletin.score >= settings.cvss_min:
                    findings.append(Finding(
                        "HIGH_CVSS", bulletin.cve, "", {
                            "cvss": bulletin.score,
                            "threshold": settings.cvss_min,
                            "scope": "Список наблюдения; наличие ПО не доказано.",
                        },
                    ))

            engine = RiskEngine(
                snapshot, reputation, settings.priority_cves, deps.scoring,
            )
            items = sorted(
                (engine.assess(f) for f in findings),
                key=lambda i: (-i.risk_score, i.rule, i.subject),
            )
            new_urgent = deps.store.reconcile(
                db, scope, items, int(deps.clock()),
            )
            metrics.update(snapshot_events=len(snapshot), new_urgent=new_urgent)

        ConsoleResponder().notify(items, logger)
        urgent = sum(i.severity in ("высокий", "критический") for i in items)

        delivery = "disabled"
        if telegram:
            delivery = "not_needed"
            if new_urgent:
                try:
                    deps.notify(new_urgent, settings.mode, secrets)
                    delivery = "sent"
                except InputError as exc:
                    delivery = "failed"
                    warn(str(exc))

        counts = Counter(item.rule for item in items)

        report = {
            "schema_version": 4,
            "title": "Итоговая работа по Python. Мониторинг угроз",
            "author": "Носков А.А.",
            "generated_at_utc": datetime.now(timezone.utc).isoformat(),
            "mode": settings.mode,
            "sources": sources,
            "log_name": Path(display_name or log.name).name,
            "warnings": warnings,
            "policy": {
                **asdict(settings.policy),
                "cvss_min": settings.cvss_min,
                "priority_cves": list(settings.priority_cves),
                "requested_cves": list(ids),
                "selected_ip": target,
            },
            "input": {
                "records": batch.records,
                "analyzed": len(batch.events),
                "ignored": batch.ignored,
                "source_ips_analyzed": len({e.src for e in batch.events}),
            },
            "coverage": {
                "damaged_lines": batch.damaged,
                "truncated": batch.truncated,
            },
            "reputation_check": asdict(reputation) if reputation else None,
            "cve_checks": [asdict(bulletin) for bulletin in bulletins],
            "response": {
                "telegram": delivery,
                "urgent_findings": urgent,
                "network_blocking": False,
            },
            "finding_count": len(items),
            "counts_by_rule": {rule: counts[rule] for rule in RULES},
            "findings": [item.to_dict() for item in items],
            "metrics": metrics,
            "scoring_policy": {
                **asdict(deps.scoring),
                "thresholds": list(deps.scoring.thresholds),
            },
        }
        validate(report)
        logger.info("Анализ завершён", extra={
            "event": "run.completed", "fields": metrics,
        })
        directory = self.writer.write(report, buffer.getvalue())
        try:
            prune_reports(self.writer.root, clock=deps.clock)
        except OSError:
            # Отчёт уже опубликован. Ошибка housekeeping не должна его отменить.
            logging.getLogger(__name__).warning("report_retention_failed")
        return RunResult(directory, report)
