"""Объяснимая оценка риска и выбор безопасной реакции."""

from __future__ import annotations

from collections import Counter
from dataclasses import asdict, dataclass

from domain import Event, Finding, Reputation
from scoring import Scoring

LEVELS = ("низкий", "средний", "высокий", "критический")


def risk_level(score: int, scoring: Scoring) -> str:
    return LEVELS[scoring.level_index(score)]


@dataclass(frozen=True)
class Assessment:
    """Оценка с расшифровкой; сумма компонентов ограничена 100."""

    rule: str
    subject: str
    severity: str
    risk_score: int
    factors: dict[str, int]
    evidence: dict
    action: str
    block_candidate: str | None

    def to_dict(self) -> dict:
        return asdict(self)


class RiskEngine:
    """Оценивает уже обнаруженные сигналы, а не весь сетевой трафик."""

    def __init__(
        self,
        events: list[Event],
        reputation: Reputation | None,
        priority_cves: tuple[str, ...],
        scoring: Scoring,
    ) -> None:
        self.reputation = reputation
        self.priority_cves = frozenset(priority_cves)
        self.scoring = scoring
        self.originated = Counter(event.src for event in events)
        self.contacts: Counter[str] = Counter()

        for event in events:
            # При src == dst одно событие учитывается один раз.
            self.contacts.update({event.src, event.dst})

    def assess(self, finding: Finding) -> Assessment:
        p = self.scoring
        evidence = dict(finding.evidence)
        subject = finding.subject
        rule = finding.rule
        block_ip = None

        if rule == "HIGH_CVSS":
            priority = subject in self.priority_cves
            factors = {
                "Техническая тяжесть CVSS": round(p.cvss_weight * evidence["cvss"]),
                "Приоритет списка наблюдения": p.watch_bonus if priority else 0,
            }
            evidence["priority_watchlist"] = priority
        else:
            peers = {subject}
            if rule == "IDS_ALERT":
                peers.add(str(evidence["destination"]))

            rep = self.reputation
            matched = rep is not None and rep.ip in peers
            votes = rep.malicious if matched and rep is not None else None
            evidence["matched_vt_ip"] = rep.ip if matched and rep else None
            evidence["matched_vt_votes"] = votes

            if rule == "IDS_ALERT":
                priority = evidence["suricata_priority"]
                factors = {
                    "Приоритет предупреждения IDS":
                        p.ids_first if priority == 1 else p.ids_other,
                    "Активность источника":
                        min(p.activity_cap, self.originated[subject]),
                    "Вердикты по совпавшему IP":
                        min(p.match_cap, p.match_weight * (votes or 0)),
                }
            elif rule == "DNS_BURST":
                peak = int(evidence["peak_requests"])
                factors = {
                    "Пик DNS-запросов": min(p.dns_cap, p.dns_weight * peak),
                    "Активность источника":
                        min(p.activity_cap, self.originated[subject]),
                    "Вердикты по совпавшему IP":
                        min(p.match_cap, p.match_weight * (votes or 0)),
                }
            elif rule == "IP_REPUTATION":
                factors = {
                    "Вердикты VirusTotal": min(p.vt_cap, p.vt_weight * (votes or 0)),
                    "События с этим IP":
                        min(p.contact_cap, p.contact_weight * self.contacts[subject]),
                }
            else:
                raise ValueError(f"Неизвестное правило: {rule}")

            evidence["local_event_count"] = (
                self.contacts[subject] if rule == "IP_REPUTATION"
                else self.originated[subject]
            )
            if votes and rep is not None:
                block_ip = rep.ip

        score = min(100, sum(factors.values()))
        level = LEVELS[p.level_index(score)]

        if level == "критический" and block_ip is not None:
            action = "Уведомить; имитировать блокировку указанного IP"
        elif level == "критический":
            action = "Срочно уведомить; передать на ручную проверку"
        elif level == "высокий":
            action = "Уведомить оператора"
        elif level == "средний":
            action = "Добавить в очередь проверки"
        else:
            action = "Записать в журнал"

        return Assessment(
            rule=rule,
            subject=subject,
            severity=level,
            risk_score=score,
            factors=factors,
            evidence=evidence,
            action=action,
            block_candidate=block_ip if level == "критический" else None,
        )
