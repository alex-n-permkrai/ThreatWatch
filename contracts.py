"""Контракт отчёта: JSON Schema и семантические проверки."""

from __future__ import annotations

import copy
import json
from collections import Counter
from pathlib import Path

from jsonschema import Draft202012Validator

from domain import InputError
from reporting import RULES
from risk import LEVELS


def obj(properties, *, extra=False):
    return {
        "type": "object", "properties": properties,
        "required": list(properties), "additionalProperties": extra,
    }


def arr(item):
    return {"type": "array", "items": item}


STR = {"type": "string"}
NAT = {"type": "integer", "minimum": 0}
BOOL = {"type": "boolean"}
NULL = {"type": "null"}
SCORE = {"type": "integer", "minimum": 0, "maximum": 100}
CVSS = {"type": "number", "minimum": 0, "maximum": 10}
SOURCE = {"enum": ["live_api", "cache", "synthetic_fixture",
                   "unavailable", "not_checked"]}
FINDING = obj({
    "rule": {"enum": list(RULES)}, "subject": STR,
    "severity": {"enum": list(LEVELS)}, "risk_score": SCORE,
    "factors": {"type": "object", "minProperties": 1, "additionalProperties": NAT},
    "evidence": {"type": "object"}, "action": STR,
    "block_candidate": {"type": ["string", "null"]},
})
METRICS = obj({k: NAT for k in (
    "inserted", "duplicates", "too_old", "snapshot_events", "new_urgent",
)})
SCHEMA = {
    "$schema": "https://json-schema.org/draft/2020-12/schema",
    **obj({
        "schema_version": {"const": 4},
        "title": STR, "author": STR, "generated_at_utc": STR,
        "mode": {"enum": ["demo", "live"]}, "log_name": STR,
        "warnings": arr(STR),
        "sources": obj({
            "suricata": {"enum": ["ok", "partial", "unavailable"]},
            "virustotal": SOURCE, "vulners": SOURCE,
        }),
        "input": obj({k: NAT for k in (
            "records", "analyzed", "ignored", "source_ips_analyzed",
        )}),
        "coverage": obj({"damaged_lines": NAT, "truncated": BOOL}),
        "policy": obj({
            "dns_count": NAT, "window_seconds": NAT, "malicious_count": NAT,
            "cvss_min": CVSS, "priority_cves": arr(STR),
            "requested_cves": arr(STR), "selected_ip": STR,
        }),
        "reputation_check": {"anyOf": [NULL, obj({"ip": STR, "malicious": NAT})]},
        "cve_checks": arr(obj({
            "cve": STR, "score": {"anyOf": [NULL, CVSS]},
            "status": {"enum": ["rated", "no_score", "not_returned"]},
        })),
        "response": obj({
            "telegram": {"enum": ["disabled", "not_needed", "sent", "failed"]},
            "urgent_findings": NAT, "network_blocking": {"const": False},
        }),
        "finding_count": NAT,
        "counts_by_rule": obj({rule: NAT for rule in RULES}),
        "findings": arr(FINDING),
        "metrics": {"anyOf": [NULL, METRICS]},
        "scoring_policy": {"type": ["object", "null"]},
    }),
}
VALIDATOR = Draft202012Validator(SCHEMA)


def validate(report):
    error = next(VALIDATOR.iter_errors(report), None)
    if error:
        # Не включаем весь объект или evidence в текст ошибки.
        raise InputError(f"Нарушен контракт отчёта: {error.json_path}.")
    rows = report["findings"]
    counts = Counter(r["rule"] for r in rows)
    if report["finding_count"] != len(rows) or any(
        counts[k] != report["counts_by_rule"][k] for k in RULES
    ):
        raise InputError("Не совпали счётчики находок.")
    if report["response"]["urgent_findings"] != sum(
        r["severity"] in LEVELS[2:] for r in rows
    ):
        raise InputError("Не совпал счётчик срочных находок.")
    for row in rows:
        if min(100, sum(row["factors"].values())) != row["risk_score"]:
            raise InputError("Балл не совпал с факторами.")
        ip = row["block_candidate"]
        if ip is not None and not (
            row["severity"] == LEVELS[3]
            and row["rule"] != "HIGH_CVSS"
            and row["evidence"].get("matched_vt_ip") == ip
            and (row["evidence"].get("matched_vt_votes") or 0) > 0
        ):
            raise InputError("Неверный кандидат имитации блокировки.")


def migrate(document):
    result = copy.deepcopy(document)
    if not isinstance(result, dict):
        raise InputError("Отчёт должен быть объектом.")
    version = result.get("schema_version")
    if type(version) is not int or version not in (3, 4):
        raise InputError("Неподдерживаемая версия отчёта.")
    if version == 3:
        result.update(schema_version=4, metrics=None, scoring_policy=None)
    validate(result)
    return result


if __name__ == "__main__":
    path = Path(__file__).resolve().parent / "schemas/report-v4.json"
    path.parent.mkdir(exist_ok=True)
    path.write_text(json.dumps(SCHEMA, ensure_ascii=False, indent=2) + "\n",
                    encoding="utf-8")
