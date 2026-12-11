#!/usr/bin/env python3
"""Применение изменений ThreatWatch v3 -> v4.

Запуск из корня проекта:
    python apply_changes.py --dry-run      # только показать план
    python apply_changes.py                # применить
    python apply_changes.py --tests        # применить и прогнать pytest
    python apply_changes.py --publish      # применить и перегенерировать examples/demo

Скрипт идемпотентен: повторный запуск не дублирует правки.
Перед изменением каждого файла создаётся резервная копия в
.threatwatch-backup-<UTC>/. Файлы, содержимое которых не совпадает
с ожидаемым (нет файла-маркера), по умолчанию не перезаписываются.
"""

from __future__ import annotations

import argparse
import py_compile
import shutil
import subprocess
import sys
import time
from pathlib import Path

STAMP = time.strftime("%Y%m%dT%H%M%SZ", time.gmtime())


# --------------------------------------------------------------------------
# Новые файлы
# --------------------------------------------------------------------------

NEW_FILES: dict[str, str] = {}

NEW_FILES["state.py"] = r'''"""Локальное состояние одного экземпляра ThreatWatch. Python 3.11."""

from __future__ import annotations

import hashlib
import json
import sqlite3
from contextlib import closing, contextmanager
from datetime import datetime, timezone
from pathlib import Path

from domain import Event, InputError


def canonical(value) -> str:
    return json.dumps(
        value, ensure_ascii=False, sort_keys=True,
        separators=(",", ":"), allow_nan=False,
    )


def digest(value) -> str:
    return hashlib.sha256(canonical(value).encode("utf-8")).hexdigest()


DDL = """
CREATE TABLE IF NOT EXISTS streams (
    scope TEXT PRIMARY KEY,
    watermark INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS events (
    scope TEXT NOT NULL,
    eid TEXT NOT NULL,
    ts INTEGER NOT NULL,
    body TEXT NOT NULL,
    PRIMARY KEY(scope, eid)
);
CREATE INDEX IF NOT EXISTS events_time ON events(scope, ts);

CREATE TABLE IF NOT EXISTS incidents (
    scope TEXT NOT NULL,
    iid TEXT NOT NULL,
    first_seen INTEGER NOT NULL,
    last_seen INTEGER NOT NULL,
    max_score INTEGER NOT NULL,
    last_body TEXT NOT NULL,
    PRIMARY KEY(scope, iid)
);

CREATE TABLE IF NOT EXISTS cache (
    provider TEXT NOT NULL,
    key TEXT NOT NULL,
    expires REAL NOT NULL,
    body BLOB NOT NULL,
    PRIMARY KEY(provider, key)
);
CREATE INDEX IF NOT EXISTS cache_expiry ON cache(expires);

CREATE TABLE IF NOT EXISTS gates (
    provider TEXT PRIMARY KEY,
    tokens REAL NOT NULL,
    updated REAL NOT NULL,
    failures INTEGER NOT NULL,
    blocked_until REAL NOT NULL,
    epoch INTEGER NOT NULL
);
"""

EPOCH = datetime(1970, 1, 1, tzinfo=timezone.utc)


def micros(t: datetime) -> int:
    delta = t - EPOCH
    return (delta.days * 86400 + delta.seconds) * 1_000_000 + delta.microseconds


def incident_key(item) -> str:
    ev = item.evidence
    if item.rule == "IDS_ALERT":
        detail = (
            ev["timestamp"], ev["destination"], ev["signature_id"],
            ev.get("event_id"),
        )
    elif item.rule == "DNS_BURST":
        # Очередь ведётся по клиенту; новое наблюдение обновляет карточку.
        detail = ()
    else:
        # Одна карточка на наблюдаемый IP или CVE в данном потоке.
        detail = ()
    return digest([item.rule, item.subject, detail])


class Store:
    def __init__(self, path: Path):
        self.path = path
        path.parent.mkdir(parents=True, exist_ok=True)
        with closing(self.connect()) as db:
            db.execute("PRAGMA journal_mode=WAL")
            db.executescript(DDL)

    def connect(self):
        return sqlite3.connect(self.path, timeout=15, isolation_level=None)

    @contextmanager
    def transaction(self):
        with closing(self.connect()) as db:
            db.execute("BEGIN IMMEDIATE")
            try:
                yield db
                db.commit()
            except BaseException:
                db.rollback()
                raise

    def merge(self, db, scope, batch, *, horizon=86400, limit=100_000):
        """Снимок event-time за последние horizon секунд данного потока.

        Вход может быть неупорядочен. Записи ровно на левой границе
        исключены. Старый файл не может отодвинуть watermark назад.
        """
        row = db.execute(
            "SELECT watermark FROM streams WHERE scope=?", (scope,)
        ).fetchone()
        latest = max(
            (micros(e.time) for e in batch),
            default=None,
        )
        watermark = row[0] if row else latest
        if watermark is None:
            return [], {"inserted": 0, "duplicates": 0, "too_old": 0}

        if latest is not None:
            watermark = max(watermark, latest)
        cutoff = watermark - horizon * 1_000_000
        db.execute(
            "INSERT INTO streams VALUES (?,?) ON CONFLICT(scope) "
            "DO UPDATE SET watermark=excluded.watermark",
            (scope, watermark),
        )
        db.execute("DELETE FROM events WHERE scope=? AND ts<=?", (scope, cutoff))

        inserted = duplicates = too_old = 0
        for e in batch:
            ts = micros(e.time)
            if ts <= cutoff:
                too_old += 1
                continue
            data = [
                e.time.isoformat(), e.kind, e.src, e.dst,
                e.priority, e.signature_id, e.event_id,
            ]
            cur = db.execute(
                "INSERT OR IGNORE INTO events VALUES (?,?,?,?)",
                (scope, e.event_id or digest(data), ts, canonical(data)),
            )
            inserted += cur.rowcount
            duplicates += 1 - cur.rowcount

        count = db.execute(
            "SELECT count(*) FROM events WHERE scope=?", (scope,)
        ).fetchone()[0]
        if count > limit:
            raise InputError("Переполнен буфер событий потока; состояние не изменено.")

        snapshot = []
        for (raw,) in db.execute(
            "SELECT body FROM events WHERE scope=? ORDER BY ts,eid", (scope,)
        ):
            stamp, *fields = json.loads(raw)
            snapshot.append(Event(datetime.fromisoformat(stamp), *fields))
        return snapshot, {
            "inserted": inserted, "duplicates": duplicates, "too_old": too_old,
        }

    @staticmethod
    def reconcile(db, scope, items, now):
        """Новые/эскалировавшие срочные карточки, а не все строки отчёта."""
        fresh_urgent = 0
        for item in items:
            iid = incident_key(item)
            prev = db.execute(
                "SELECT max_score FROM incidents WHERE scope=? AND iid=?",
                (scope, iid),
            ).fetchone()
            # Проверяем уровень, а не магическое число баллов из policy.
            # max_score хранится для истории; last_body — для переходов.
            old = db.execute(
                "SELECT last_body FROM incidents WHERE scope=? AND iid=?",
                (scope, iid),
            ).fetchone() if prev else None
            old_level = json.loads(old[0])["severity"] if old else None
            urgent = item.severity in ("высокий", "критический")
            escalated = (
                urgent and old_level not in ("высокий", "критический")
            ) or (item.severity == "критический" and old_level == "высокий")
            fresh_urgent += int(escalated)
            db.execute(
                "INSERT INTO incidents VALUES (?,?,?,?,?,?) "
                "ON CONFLICT(scope,iid) DO UPDATE SET "
                "last_seen=excluded.last_seen, "
                "max_score=max(incidents.max_score,excluded.max_score), "
                "last_body=excluded.last_body",
                (scope, iid, now, now, item.risk_score, canonical(item.to_dict())),
            )
        return fresh_urgent
'''

NEW_FILES["http_policy.py"] = r'''"""Единый транспорт с TTL-кэшем, token bucket и circuit breaker."""

from __future__ import annotations

import hashlib
import time
from dataclasses import dataclass

import requests

from domain import InputError
from state import digest


@dataclass(frozen=True)
class HttpPolicy:
    capacity: int
    per_second: float
    ttl: int
    failures: int = 3
    cooldown: int = 60
    max_bytes: int = 2 * 1024 * 1024

    def __post_init__(self):
        if min(self.capacity, self.per_second, self.failures,
               self.cooldown, self.max_bytes) <= 0 or self.ttl < 0:
            raise ValueError("Некорректная HTTP policy.")


# Это локальные бюджеты приложения, а не обещание квот провайдеров.
POLICIES = {
    "VirusTotal": HttpPolicy(2, 1 / 20, 3600),
    "Vulners": HttpPolicy(2, 1 / 10, 1800),
    "Telegram": HttpPolicy(1, 1, 0, max_bytes=64 * 1024),
}


class HttpClient:
    def __init__(self, store, request, *, clock=time.time, policies=None):
        self.store = store
        self.request = request
        self.clock = clock
        self.policies = POLICIES if policies is None else policies

    def _admit(self, provider, key, p):
        with self.store.transaction() as db:
            now = self.clock()
            db.execute("DELETE FROM cache WHERE expires<=?", (now,))
            hit = db.execute(
                "SELECT body FROM cache WHERE provider=? AND key=?",
                (provider, key),
            ).fetchone() if p.ttl else None
            if hit is not None:
                return hit[0], None

            row = db.execute(
                "SELECT tokens,updated,failures,blocked_until,epoch "
                "FROM gates WHERE provider=?", (provider,),
            ).fetchone()
            tokens, updated, n, until, epoch = row or (p.capacity, now, 0, 0, 0)
            if now < until:
                raise InputError(f"{provider}: circuit breaker открыт.")

            tokens = min(p.capacity, tokens + max(0, now - updated) * p.per_second)
            if tokens < 1:
                raise InputError(f"{provider}: локальный лимит запросов.")
            if n >= p.failures:
                # Half-open: одна проба; после падения процесса lease истечёт.
                epoch += 1
                until = now + p.cooldown
            db.execute(
                "INSERT OR REPLACE INTO gates VALUES (?,?,?,?,?,?)",
                (provider, tokens - 1, max(now, updated), n, until, epoch),
            )
            return None, epoch

    def _finish(self, provider, epoch, p, outcome, key, body=None):
        with self.store.transaction() as db:
            now = self.clock()
            current, n = db.execute(
                "SELECT epoch,failures FROM gates WHERE provider=?", (provider,)
            ).fetchone()
            if current != epoch:
                return  # Старый in-flight ответ не закрывает новый breaker.
            if outcome == "success":
                if p.ttl:
                    db.execute(
                        "INSERT OR REPLACE INTO cache VALUES (?,?,?,?)",
                        (provider, key, now + p.ttl, body),
                    )
                n, until = 0, 0
            elif outcome == "permanent":
                # 401/403/404 не считаются временной аварией сервиса.
                n, until = 0, 0
            else:
                n = p.failures if outcome == "quota" else n + 1
                until = now + p.cooldown if n >= p.failures else 0
                if until:
                    epoch += 1
            db.execute(
                "UPDATE gates SET failures=?,blocked_until=?,epoch=? "
                "WHERE provider=?", (n, until, epoch, provider),
            )

    def call(self, provider, method, url, *, identity, query, parse, **kwargs):
        p = self.policies[provider]
        # Ответ одного credential не используется для другого. В БД нет ключа.
        principal = hashlib.sha256(identity.encode()).hexdigest()
        key = digest([principal, query])
        body, epoch = self._admit(provider, key, p)
        if body is not None:
            return parse(body), "cache"

        outcome, body = "transient", None
        try:
            with self.request(
                method, url, timeout=(4, 12), stream=True,
                allow_redirects=False, **kwargs,
            ) as response:
                status = response.status_code
                if status != 200:
                    if status == 429:
                        outcome = "quota"
                        raise InputError(f"{provider}: HTTP 429, квота/лимит.")
                    if 400 <= status < 500 and status != 408:
                        outcome = "permanent"
                    raise InputError(f"{provider}: HTTP {status}.")

                chunks = bytearray()
                for chunk in response.iter_content(8192):
                    if len(chunks) + len(chunk) > p.max_bytes:
                        raise InputError(f"{provider}: превышен лимит ответа.")
                    chunks.extend(chunk)
                body = bytes(chunks)
            result = parse(body)
            outcome = "success"
            return result, "live_api"
        except requests.RequestException:
            # В исходном исключении Telegram может находиться полный URL с токеном.
            raise InputError(f"{provider}: не удалось подключиться или тайм-аут.") from None
        finally:
            self._finish(provider, epoch, p, outcome, key, body)
'''

NEW_FILES["adapters.py"] = r'''"""Единственный путь сетевого доступа к VT, Vulners и Telegram."""

from __future__ import annotations

import json
import re

from domain import InputError
from integrations import VULNERS_URL, normalize_ids, parse_bulletins
from sources import VT_ENDPOINT, as_object, parse_reputation, public_ipv4


class LiveAdapters:
    def __init__(self, http):
        self.http = http

    def vt(self, ip, secrets):
        ip = public_ipv4(ip)
        key = secrets.vt.strip()
        if not key:
            raise InputError("VirusTotal: не задан ключ.")
        return self.http.call(
            "VirusTotal", "GET", f"{VT_ENDPOINT}/{ip}",
            identity=key, query=ip,
            headers={"Accept": "application/json", "x-apikey": key},
            parse=lambda raw: parse_reputation(raw, ip),
        )

    def vulners(self, ids, secrets):
        ids = normalize_ids(ids)
        key = secrets.vulners.strip()
        if not key:
            raise InputError("Vulners: не задан ключ.")
        ordered = sorted(ids)
        rows, source = self.http.call(
            "Vulners", "POST", VULNERS_URL,
            identity=key, query=ordered,
            headers={"Accept": "application/json", "X-Api-Key": key},
            json={"id": ordered, "fields": ["id", "cvss"], "references": False},
            parse=lambda raw: parse_bulletins(raw, tuple(ordered)),
        )
        indexed = {r.cve: r for r in rows}
        return [indexed[cve] for cve in ids], source

    def notify(self, count, mode, secrets):
        token, chat = secrets.telegram.strip(), secrets.chat.strip()
        if not re.fullmatch(r"[0-9]+:[A-Za-z0-9_-]+", token):
            raise InputError("Telegram: неверный токен.")
        if not re.fullmatch(r"-?[0-9]+", chat):
            raise InputError("Telegram: неверный chat_id.")

        def confirmed(raw):
            try:
                doc = json.loads(raw)
            except (ValueError, UnicodeError, RecursionError):
                raise InputError("Telegram: некорректный JSON.") from None
            if as_object(doc, "Telegram").get("ok") is not True:
                raise InputError("Telegram не подтвердил доставку.")
            return True

        self.http.call(
            "Telegram", "POST", f"https://api.telegram.org/bot{token}/sendMessage",
            identity=token, query=None, parse=confirmed,
            json={
                "chat_id": chat,
                "text": f"ThreatWatch [{mode}]: новых или повышенных срочных карточек — {count}.",
            },
        )
'''

NEW_FILES["scoring.json"] = r'''{
  "version": 1,
  "thresholds": [25, 50, 75],
  "ids_first": 50,
  "ids_other": 30,
  "activity_cap": 15,
  "match_weight": 5,
  "match_cap": 35,
  "dns_weight": 4,
  "dns_cap": 60,
  "vt_weight": 10,
  "vt_cap": 70,
  "contact_weight": 5,
  "contact_cap": 30,
  "cvss_weight": 7,
  "watch_bonus": 15
}
'''

NEW_FILES["scoring.py"] = r'''"""Политика оценки риска как данные, а не как константы в коде."""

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
'''

NEW_FILES["contracts.py"] = r'''"""Контракт отчёта: JSON Schema и семантические проверки."""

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
'''

NEW_FILES["operations.py"] = r'''"""Структурированный журнал и безопасный retention отчётов."""

from __future__ import annotations

import json
import logging
import re
import shutil
import time
from datetime import datetime, timezone
from pathlib import Path


class JsonFormatter(logging.Formatter):
    def format(self, record):
        return json.dumps({
            "ts": datetime.fromtimestamp(record.created, timezone.utc).isoformat(),
            "level": record.levelname,
            "event": getattr(record, "event", "message"),
            "message": record.getMessage(),
            "fields": getattr(record, "fields", {}),
        }, ensure_ascii=False, allow_nan=False)


def prune_reports(root: Path, *, days=30, clock=time.time):
    if type(days) is not int or days < 1:
        raise ValueError("Retention должен быть положительным.")
    cutoff = clock() - days * 86400
    removed = 0
    for mode in ("demo", "live"):
        parent = root / mode
        if parent.is_symlink() or not parent.is_dir():
            continue
        for run in parent.iterdir():
            if not re.fullmatch(r"[0-9a-f]{32}", run.name):
                continue
            if run.is_symlink() or not run.is_dir():
                continue
            report = run / "report.json"
            if report.is_symlink() or not report.is_file():
                continue
            try:
                if report.stat().st_mtime < cutoff:
                    shutil.rmtree(run)
                    removed += 1
            except FileNotFoundError:
                pass  # Другой локальный процесс уже удалил этот отчёт.
    return removed
'''

NEW_FILES["composition.py"] = r'''"""Явная сборка зависимостей: единственный composition root."""

from __future__ import annotations

import time
from dataclasses import dataclass
from pathlib import Path
from typing import Callable

import requests

from adapters import LiveAdapters
from http_policy import HttpClient
from integrations import FixtureBulletins
from reporting import ReportWriter
from scoring import Scoring
from sources import EveReader, FixtureSource
from state import Store

ROOT = Path(__file__).resolve().parent


@dataclass(frozen=True)
class Dependencies:
    store: Store
    reader: EveReader
    writer: ReportWriter
    scoring: Scoring
    vt: Callable
    vulners: Callable
    notify: Callable
    clock: Callable


def build_dependencies(output, *, request=requests.request, clock=time.time):
    output = Path(output)
    store = Store(output / ".state" / "monitor.sqlite3")
    live = LiveAdapters(HttpClient(store, request, clock=clock))
    demo_vt = FixtureSource(ROOT / "data/demo.vt.json")
    demo_vulners = FixtureBulletins(ROOT / "data/demo.vulners.json")

    def vt(mode, ip, secrets):
        if mode == "demo":
            return demo_vt.lookup(ip), "synthetic_fixture"
        return live.vt(ip, secrets)

    def vulners(mode, ids, secrets):
        if mode == "demo":
            return demo_vulners.lookup(ids), "synthetic_fixture"
        return live.vulners(ids, secrets)

    return Dependencies(
        store, EveReader(), ReportWriter(output),
        Scoring.load(ROOT / "scoring.json"),
        vt, vulners, live.notify, clock,
    )
'''

NEW_FILES["service.py"] = r'''"""Прикладной сценарий пассивного мониторинга угроз."""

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
'''

NEW_FILES["risk.py"] = r'''"""Объяснимая оценка риска и выбор безопасной реакции."""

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
'''

NEW_FILES["pyproject.toml"] = r'''[project]
name = "threatwatch-coursework"
version = "4.0.0"
requires-python = ">=3.11,<3.12"
dependencies = [
    "requests>=2.32.4,<3",
    "python-dotenv>=1.0.1,<2",
    "matplotlib>=3.7.5,<4",
    "jsonschema>=4.23,<5",
]

[project.optional-dependencies]
dashboard = [
    "pandas>=2.2.3,<4",
    "streamlit>=1.45,<2",
]

[dependency-groups]
dev = [
    "pytest>=8,<10",
    "hypothesis>=6,<7",
    "pip-audit>=2.7,<3",
    "pillow>=10",
]

[tool.uv]
package = false
'''

NEW_FILES["THREAT_MODEL.md"] = r'''# ThreatWatch: краткая модель угроз

## Назначение и границы доверия
Локальная однопользовательская панель и CLI пассивно читают EVE JSONL.
Это не сканер, не межсетевой экран и не подтверждение наличия уязвимого ПО.
Входной журнал, загруженный файл и ответы внешних API недоверенные.
Конфигурация, scoring.json, каталог результатов и системные часы доверенные.

## Активы
API-ключи, токен Telegram, внутренние IP, временные метки, отчёты,
кэш обогащения и SQLite-база инцидентов. Хеш записи не анонимизирует журнал.

## Угрозы и меры
- Большой или повреждённый вход: лимиты байтов, строк и длины строки;
  частичный результат обозначается явно.
- Нежелательная передача данных: VT получает только явно выбранный публичный
  IPv4, присутствующий в текущем журнале; Vulners — список CVE; Telegram —
  режим и число новых/повышенных срочных карточек.
- Утечка токена через исключение: в пользовательский лог не переносится
  URL запроса, тело ответа или текст транспортного исключения.
- Подмена ответа: фиксированные endpoint, TLS, запрет redirect,
  проверка идентичности объекта VT и карточки CVE перед кэшированием.
- Повтор файла и ротация: идентификатор потока, дедуп событий и
  транзакционное сохранение состояния. Разные сенсоры получают разные stream_id.
- Шторм запросов: TTL, локальный token bucket, circuit breaker.
- Ошибка оценки: факторы сохраняются, политика сохраняется вместе с отчётом;
  имитация блокировки не меняет ОС или сетевые правила.
- Случайная публикация: запрет приватных путей в Git, retention отчётов.

## Остаточный риск
- Доступ к локальному аккаунту даёт доступ к незашифрованной базе и отчётам.
  Использовать приватный каталог с правами только оператора; не размещать
  output в общей или синхронизируемой папке.
- По имени потока нет аутентификации. Панель не предназначена для нескольких
  недоверяющих друг другу пользователей.
- Сильно будущая метка события сдвигает watermark своего потока.
  Не смешивать непроверенные загрузки с производственным потоком.
- Горизонт событий — 24 часа event-time, максимум 100 000 событий на поток.
  Архивы за более длинный период следует разбирать отдельно.
- Retention reports не удаляет всю историю инцидентов. Для полного удаления
  остановить приложение и удалить приватную БД вместе с WAL/SHM и копиями.
- Отправка Telegram и публикация файлов не атомарны с SQLite.
  При аварии возможна потеря уведомления; автоматической повторной отправки нет.
- Проверка зависимостей обнаруживает известные advisories, но не все угрозы.
'''

NEW_FILES["tests/test_v4.py"] = r'''"""Контракты v4: состояние, транспорт, схема, политика, панель."""

import copy
import json
from dataclasses import replace
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
from hypothesis import given, strategies as st

from composition import build_dependencies
from configuration import read_config
from contracts import SCHEMA, migrate, validate
from domain import Event, Finding, InputError, Reputation
from http_policy import HttpClient, HttpPolicy
from operations import prune_reports
from risk import LEVELS, RiskEngine
from scoring import Scoring
from service import MonitorService
from state import Store

ROOT = Path(__file__).resolve().parents[1]
POLICY = Scoring.load(ROOT / "scoring.json")
BASE = datetime(2026, 1, 1, tzinfo=timezone.utc)


def no_network(*args, **kwargs):
    raise AssertionError("Незапланированный HTTP-запрос")


class Response:
    def __init__(self, status=200, body=b"ok"):
        self.status_code = status
        self.body = body

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False

    def iter_content(self, size):
        yield self.body


@given(st.integers(0, 500), st.integers(0, 500), st.integers(0, 100))
def test_dns_monotone_capped_explained(peak, votes, extra):
    subject = "1.1.1.1"

    def assess(n):
        return RiskEngine([], Reputation(subject, n), (), POLICY).assess(
            Finding("DNS_BURST", subject, "", {"peak_requests": peak})
        )

    low, high = assess(votes), assess(votes + extra)
    assert 0 <= low.risk_score <= high.risk_score <= 100
    assert high.risk_score == min(100, sum(high.factors.values()))
    assert LEVELS.index(low.severity) <= LEVELS.index(high.severity)
    if high.block_candidate:
        assert high.block_candidate == subject
        assert high.severity == LEVELS[3]
        assert votes + extra > 0


@given(st.integers(0, 1000), st.integers(1, 100))
def test_unrelated_reputation_never_increases_dns_score(votes, peak):
    f = Finding("DNS_BURST", "10.0.0.1", "", {"peak_requests": peak})
    a = RiskEngine([], None, (), POLICY).assess(f)
    b = RiskEngine([], Reputation("1.1.1.1", votes), (), POLICY).assess(f)
    assert a.risk_score == b.risk_score
    assert b.block_candidate is None


@pytest.mark.parametrize("seconds,expected", [(59, 1), (60, 0)])
def test_cross_file_window_restart_replay(tmp_path, seconds, expected):
    cfg = read_config(ROOT / "config.example.json")
    settings = replace(cfg.settings, policy=replace(cfg.settings.policy, dns_count=2))
    output = tmp_path / "out"

    def run(second, name, scope="lab"):
        p = tmp_path / name
        p.write_text(json.dumps({
            "timestamp": (BASE + timedelta(seconds=second)).isoformat(),
            "event_type": "dns", "src_ip": "10.0.0.1", "dest_ip": "1.1.1.1",
            "dns": {"type": "query", "rrname": "demo.example"},
        }) + "\n", encoding="utf-8")
        # Новый Store и сервис на каждом вызове: не тест памяти одного объекта.
        deps = build_dependencies(output, request=no_network)
        return MonitorService(deps).run(p, settings, stream_id=scope).report

    run(0, "a.log")
    report = run(seconds, "b.log")
    assert report["counts_by_rule"]["DNS_BURST"] == expected
    repeat = run(seconds, "b.log")
    assert repeat["metrics"]["inserted"] == 0
    assert repeat["metrics"]["duplicates"] == 1
    assert repeat["metrics"]["snapshot_events"] == 2
    assert run(seconds, "b.log", "other")["counts_by_rule"]["DNS_BURST"] == 0


def test_cache_bucket_breaker_restart(tmp_path):
    now = [1000.0]
    statuses = iter([200, 503, 503, 200])
    requests_seen = []

    def request(*args, **kwargs):
        requests_seen.append(args)
        assert kwargs["allow_redirects"] is False
        assert kwargs["stream"] is True
        return Response(next(statuses))

    def client():
        return HttpClient(
            Store(tmp_path / "state.sqlite3"), request, clock=lambda: now[0],
            policies={"test": HttpPolicy(1, 1, 5, failures=2, cooldown=10)},
        )

    def call(key):
        return client().call("test", "GET", "https://example.invalid",
                             identity="dummy", query=key, parse=bytes)

    assert call("a") == (b"ok", "live_api")
    assert call("a") == (b"ok", "cache")
    with pytest.raises(InputError, match="локальный лимит"):
        call("b")
    now[0] += 5  # TTL на границе истёк; теперь реальный запрос.
    with pytest.raises(InputError, match="503"):
        call("a")
    now[0] += 1
    with pytest.raises(InputError, match="503"):
        call("a")
    now[0] += 1
    with pytest.raises(InputError, match="breaker"):
        call("b")
    now[0] += 9
    assert call("b") == (b"ok", "live_api")
    assert len(requests_seen) == 4


def test_demo_contract_and_notification_dedup(tmp_path):
    cfg = read_config(ROOT / "config.example.json")
    sent = []
    for _ in range(2):
        deps = replace(
            build_dependencies(tmp_path, request=no_network),
            notify=lambda n, mode, secrets: sent.append(n),
        )
        run = MonitorService(deps).run(cfg.log, cfg.settings, telegram=True)
        validate(run.report)
        assert [r["risk_score"] for r in run.report["findings"]] == [85, 76, 56, 45, 26]
        assert json.loads((run.directory / "metrics.json").read_text("utf-8")) == \
            run.report["metrics"]
        lines = (run.directory / "monitor.log").read_text("utf-8").splitlines()
        assert json.loads(lines[-1])["event"] == "run.completed"
    assert sent == [3]
    assert run.report["metrics"]["duplicates"] == 6
    assert run.report["response"]["telegram"] == "not_needed"


def test_migration_is_pure_and_rejects_bad_reports():
    old = json.loads((ROOT / "tests/fixtures/report-v3.json").read_text("utf-8"))
    before = copy.deepcopy(old)
    new = migrate(old)
    assert old == before
    assert new["schema_version"] == 4 and new["metrics"] is None
    assert migrate(new) == new
    for bad in (
        {**new, "schema_version": 99},
        {**new, "finding_count": 999},
        {**new, "response": {**new["response"], "network_blocking": True}},
    ):
        with pytest.raises(InputError):
            migrate(bad)


def test_published_schema_is_current():
    assert json.loads((ROOT / "schemas/report-v4.json").read_text("utf-8")) == SCHEMA


def test_retention_only_deletes_owned_layout(tmp_path):
    import os

    parent = tmp_path / "demo"
    old = parent / ("a" * 32)
    other = parent / "my-private-folder"
    for path in (old, other):
        path.mkdir(parents=True)
        marker = path / "report.json"
        marker.write_text("{}")
        os.utime(marker, (1000, 1000))
    assert prune_reports(tmp_path, days=1, clock=lambda: 100000) == 1
    assert not old.exists()
    assert other.exists()
'''

NEW_FILES["tests/dashboard_fixture.py"] = r'''"""Точка входа панели для AppTest: без patch и без сети."""

from dataclasses import replace
from pathlib import Path

import streamlit as st

from composition import build_dependencies
from configuration import read_config
from dashboard import main
from service import ROOT


def forbidden(*args, **kwargs):
    raise AssertionError("Неожиданный сетевой запрос панели")


def config():
    return replace(
        read_config(ROOT / "config.example.json"),
        output=Path(st.session_state["test_output"]),
    )


main(config, lambda out: build_dependencies(out, request=forbidden))
'''


# --------------------------------------------------------------------------
# Полные перезаписи существующих файлов (с проверкой маркера)
# --------------------------------------------------------------------------

REWRITES: dict[str, tuple[str, str]] = {}

REWRITES["tools/publish_demo.py"] = ("def check_control", r'''"""Публикация или проверка снимка штатного малого демозапуска."""

import argparse
import io
import json
import shutil
import sys
from pathlib import Path
from tempfile import TemporaryDirectory

from PIL import Image

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from composition import build_dependencies
from configuration import read_config
from service import MonitorService, Secrets

DEST = ROOT / "examples" / "demo"
FILES = ("report.json", "chart.png", "risk.png")


def require(condition, message):
    if not condition:
        raise ValueError(message)


def check_control(report):
    require(report["mode"] == "demo", "Ожидался режим demo.")
    require(report["sources"] == {
        "suricata": "ok",
        "virustotal": "synthetic_fixture",
        "vulners": "synthetic_fixture",
    }, "Демо должно использовать целый журнал и оба локальных ответа.")
    require(report["warnings"] == [], "В эталонном демо есть предупреждения.")
    require(report["input"] == {
        "records": 8, "analyzed": 6, "ignored": 2, "source_ips_analyzed": 1,
    }, "Изменились входные данные малого примера.")
    require(report["coverage"] == {
        "damaged_lines": 0, "truncated": False,
    }, "Журнал прочитан не полностью.")
    require(report["response"] == {
        "telegram": "disabled", "urgent_findings": 3, "network_blocking": False,
    }, "Изменился контракт безопасной реакции.")

    actual = [
        (item["rule"], item["subject"], item["risk_score"],
         item["severity"], item["block_candidate"])
        for item in report["findings"]
    ]
    expected = [
        ("HIGH_CVSS", "CVE-2021-44228", 85, "критический", None),
        ("IDS_ALERT", "10.0.0.15", 76, "критический", "203.0.113.42"),
        ("HIGH_CVSS", "CVE-2021-45046", 56, "высокий", None),
        ("IP_REPUTATION", "203.0.113.42", 45, "средний", None),
        ("DNS_BURST", "10.0.0.15", 26, "средний", None),
    ]
    require(actual == expected and report["finding_count"] == 5,
            "Не совпали контрольные находки.")
    ids = report["findings"][1]
    require(ids["evidence"]["matched_vt_ip"] == ids["evidence"]["destination"]
            == ids["block_candidate"], "Репутация IDS отнесена не к тому IP.")


def stable(report):
    # Время создания должно меняться; всё остальное сравниваем целиком.
    result = dict(report)
    del result["generated_at_utc"]
    return result


def verify_png(path):
    data = path.read_bytes()
    with Image.open(io.BytesIO(data)) as image:
        require(image.format == "PNG", "{}: ожидался PNG.".format(path))
        image.verify()
    with Image.open(io.BytesIO(data)) as image:
        image.load()
        require(min(image.size) >= 300, "{}: слишком малый график.".format(path))
        lo, hi = image.convert("L").getextrema()
        require(lo < hi, "{}: пустое изображение.".format(path))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true",
                        help="Проверить сохранённые файлы, не меняя их.")
    args = parser.parse_args()
    cfg = read_config(ROOT / "config.example.json")
    require(cfg.log.resolve() == (ROOT / "data/demo.eve.jsonl").resolve(),
            "Публиковать можно только штатный малый журнал.")

    with TemporaryDirectory() as temp:
        def forbidden_request(*args, **kwargs):
            raise AssertionError("Сеть в эталонном демо запрещена.")

        deps = build_dependencies(Path(temp), request=forbidden_request)
        result = MonitorService(deps).run(
            cfg.log, cfg.settings, Secrets(), telegram=False,
        )
        report = json.loads((result.directory / FILES[0]).read_text("utf-8"))
        check_control(report)
        for name in FILES[1:]:
            verify_png(result.directory / name)

        if args.check:
            published = json.loads((DEST / FILES[0]).read_text("utf-8"))
            require(stable(published) == stable(report),
                    "Опубликованный JSON устарел. Обновите examples/demo.")
            for name in FILES[1:]:
                verify_png(DEST / name)
        else:
            DEST.mkdir(parents=True, exist_ok=True)
            for name in FILES:
                shutil.copyfile(result.directory / name, DEST / name)

    print("Снимок проверен." if args.check else "Снимок записан в examples/demo/.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
''')

REWRITES[".github/workflows/tests.yml"] = ("publication:", r'''name: ThreatWatch
on: [push, pull_request, workflow_dispatch]

permissions:
  contents: read

env:
  PYTHONUTF8: "1"
  MPLBACKEND: Agg

jobs:
  publication:
    name: Политика публикации
    runs-on: ubuntu-22.04
    steps:
      - uses: actions/checkout@v4
        with:
          persist-credentials: false
      - run: python3 tools/check_env_example.py
      - name: Проверить индекс Git, а не только .gitignore
        shell: bash
        run: |
          set -euo pipefail
          python3 - <<'PY'
          import subprocess
          from pathlib import PurePosixPath
          names = subprocess.check_output(["git", "ls-files", "-z"]).split(b"\0")
          for raw in filter(None, names):
              p = PurePosixPath(raw.decode("utf-8", "surrogateescape"))
              if p.as_posix() == ".env.example":
                  continue
              if (p.name == ".env" or p.name.startswith(".env.")
                  or p.name == "config.json"
                  or {"reports", "private-data", ".state"}.intersection(p.parts)
                  or (p.match("data/*.jsonl")
                      and p.as_posix() != "data/demo.eve.jsonl")):
                  raise SystemExit("В индексе Git найден запрещённый рабочий файл.")
          PY
          git ls-files --error-unmatch -- .env.example examples/demo/report.json examples/demo/chart.png examples/demo/risk.png > /dev/null

  verify:
    needs: publication
    name: Проверки / ${{ matrix.os }}
    strategy:
      fail-fast: false
      matrix:
        os: [ubuntu-22.04, windows-latest]
    runs-on: ${{ matrix.os }}
    steps:
      - uses: actions/checkout@v4
        with:
          persist-credentials: false

      - uses: actions/setup-python@v5
        with:
          python-version: "3.11"

      - name: Install uv
        run: python -m pip install uv

      - name: Require committed lock and schema
        run: git ls-files --error-unmatch uv.lock schemas/report-v4.json tests/fixtures/report-v3.json

      - name: Install locked environment
        run: uv sync --locked --extra dashboard --group dev

      - name: Unit, integration, contract and property tests
        run: uv run --no-sync python -m pytest -q

      - name: Dashboard acceptance
        run: uv run --no-sync python -m unittest -v ui_checks

      - name: Verify public demo
        run: uv run --no-sync python tools/publish_demo.py --check

      - name: Audit actual installed environment
        run: uv run --no-sync python -m pip_audit --local
''')

REWRITES["test_acceptance.py"] = ("class AcceptanceTests", r'''"""Регрессии итоговой версии. Сеть и секреты не требуются."""

import unittest
from datetime import datetime, timezone
from pathlib import Path
from tempfile import TemporaryDirectory

from configuration import read_config
from composition import build_dependencies
from domain import Event, Finding, Reputation
from risk import RiskEngine
from scoring import Scoring
from service import MonitorService, ROOT, Secrets

POLICY = Scoring.load(ROOT / "scoring.json")


class Response:
    def __init__(self, status=200, body=b'{"ok":true}'):
        self.status_code = status
        self.body = body

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False

    def iter_content(self, size):
        yield self.body


class AcceptanceTests(unittest.TestCase):
    def test_input_activity_and_ip_presence_are_different(self):
        a, b = "10.0.0.1", "10.0.0.2"
        now = datetime.now(timezone.utc)
        events = [
            Event(now, "alert", a, b, 1, 1),
            Event(now, "dns", b, a),
            Event(now, "dns", a, a),
        ]
        engine = RiskEngine(events, Reputation(a, 4), (), POLICY)
        for rule, evidence in (
            ("IDS_ALERT", {"suricata_priority": 1, "destination": b}),
            ("DNS_BURST", {"peak_requests": 2}),
        ):
            with self.subTest(rule=rule):
                row = engine.assess(Finding(rule, a, "", evidence))
                self.assertEqual(row.factors["Активность источника"], 2)
                self.assertEqual(row.evidence["local_event_count"], 2)
        row = engine.assess(Finding("IP_REPUTATION", a, "", {}))
        self.assertEqual(row.evidence["local_event_count"], 3)
        self.assertEqual(row.risk_score, 55)

    def test_report_keeps_safe_http_error_and_control_scores(self):
        def forbidden(method, url, **kwargs):
            return Response(403, b"{}")

        cfg = read_config(ROOT / "config.example.json")
        token = "123456:test_secret"
        with TemporaryDirectory() as tmp:
            deps = build_dependencies(Path(tmp), request=forbidden)
            run = MonitorService(deps).run(
                cfg.log, cfg.settings, Secrets(telegram=token, chat="1"),
                telegram=True,
            )
            report = run.report
            self.assertEqual(report["response"]["telegram"], "failed")
            self.assertIn("Telegram: HTTP 403.", report["warnings"])
            self.assertEqual(
                [i["risk_score"] for i in report["findings"]],
                [85, 76, 56, 45, 26],
            )
            journal = (run.directory / "monitor.log").read_text("utf-8")
            self.assertIn('"event": "run.completed"', journal)
            for name in ("report.json", "monitor.log"):
                text = (run.directory / name).read_text("utf-8")
                self.assertNotIn(token, text)
                self.assertNotIn("sendMessage", text)

    def test_telegram_success(self):
        calls = []

        def request(method, url, **kwargs):
            calls.append((method, url, kwargs))
            return Response(200, b'{"ok": true}')

        from adapters import LiveAdapters
        from http_policy import HttpClient
        from state import Store

        with TemporaryDirectory() as tmp:
            http = HttpClient(Store(Path(tmp) / "db.sqlite3"), request)
            LiveAdapters(http).notify(
                3, "demo", Secrets(telegram="123:test", chat="1"),
            )
        self.assertEqual(len(calls), 1)
        self.assertFalse(calls[0][2]["allow_redirects"])


if __name__ == "__main__":
    unittest.main()
''')

REWRITES["test_extended.py"] = ("class BulletinTests", r'''"""Расширенные проверки: границы CVSS, масштаб и сетевые контракты."""

import json
import unittest
from dataclasses import replace
from pathlib import Path
from tempfile import TemporaryDirectory

from adapters import LiveAdapters
from composition import build_dependencies
from domain import InputError
from http_policy import HttpClient
from integrations import DEFAULT_CVES, normalize_ids, parse_bulletins
from make_demo import build
from service import DATA, MonitorService, Secrets, Settings
from state import Store


class Response:
    def __init__(self, status=200, body=b"ok"):
        self.status_code = status
        self.body = body

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False

    def iter_content(self, size):
        yield self.body


def no_network(*args, **kwargs):
    raise AssertionError("Незапланированный HTTP-запрос")


class BulletinTests(unittest.TestCase):
    def test_duplicate_ids_normalized(self):
        self.assertEqual(normalize_ids([" cve-2021-44228 ", "CVE-2021-44228"]),
                         ("CVE-2021-44228",))

    def test_absent_is_not_zero(self):
        raw = b'{"result":"OK","data":{"documents":{}}}'
        item = parse_bulletins(raw, ("CVE-2021-44228",))[0]
        self.assertIsNone(item.score)
        self.assertEqual(item.status, "not_returned")

    def test_bool_score_rejected(self):
        doc = {"id": DEFAULT_CVES[0], "cvss": {"score": True}}
        raw = json.dumps({"result": "OK", "data": {
            "documents": {DEFAULT_CVES[0]: doc}}}).encode()
        with self.assertRaises(InputError):
            parse_bulletins(raw, DEFAULT_CVES)

    def test_vulners_quota(self):
        with TemporaryDirectory() as tmp:
            http = HttpClient(
                Store(Path(tmp) / "db"), lambda *a, **k: Response(429),
            )
            with self.assertRaisesRegex(InputError, "квота"):
                LiveAdapters(http).vulners(
                    DEFAULT_CVES, Secrets(vulners="test"),
                )


class SystemTests(unittest.TestCase):
    def test_dataset_offline(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            log = root / "test_dataset.eve.jsonl"
            self.assertEqual(build(log), 10_290)
            deps = build_dependencies(root / "out", request=no_network)
            result = MonitorService(deps).run(log, Settings())
            r = result.report
            self.assertEqual(r["input"], {
                "records": 10_290, "analyzed": 10_090,
                "ignored": 200, "source_ips_analyzed": 100,
            })
            self.assertEqual(r["counts_by_rule"], {
                "IDS_ALERT": 10, "DNS_BURST": 10,
                "IP_REPUTATION": 1, "HIGH_CVSS": 2,
            })
            self.assertEqual(r["finding_count"], 23)

    def test_live_pipeline_with_mock_transport(self):
        ip = "1.1.1.1"
        vt = {"data": {"type": "ip_address", "id": ip,
                       "attributes": {"last_analysis_stats": {"malicious": 0}}}}
        calls = []

        def request(method, url, **kwargs):
            calls.append((method, url, kwargs))
            if "virustotal" in url:
                return Response(200, json.dumps(vt).encode())
            return Response(200, (DATA / "demo.vulners.json").read_bytes())

        with TemporaryDirectory() as tmp:
            deps = build_dependencies(Path(tmp), request=request)
            result = MonitorService(deps).run(
                DATA / "demo.eve.jsonl", Settings(mode="live", ip=ip),
                Secrets(vt="test-vt", vulners="test-vulners"))
            self.assertEqual(result.report["finding_count"], 4)
            self.assertEqual(result.report["sources"]["vulners"], "live_api")
        posts = [c for c in calls if c[0] == "POST"]
        self.assertEqual(len(posts), 1)
        self.assertEqual(posts[0][2]["json"]["id"], list(DEFAULT_CVES))
        self.assertEqual(posts[0][2]["headers"]["X-Api-Key"], "test-vulners")
        self.assertEqual(len([c for c in calls if c[0] == "GET"]), 1)

    def test_notification_failure_preserves_artifacts(self):
        def failing(count, mode, secrets):
            raise InputError("Нет связи")

        with TemporaryDirectory() as tmp:
            deps = replace(build_dependencies(Path(tmp), request=no_network),
                           notify=failing)
            result = MonitorService(deps).run(
                DATA / "demo.eve.jsonl", Settings(),
                Secrets(telegram="123:test", chat="1"), telegram=True)
            self.assertEqual(result.report["response"]["telegram"], "failed")
            self.assertTrue((result.directory / "chart.png").is_file())
            self.assertTrue((result.directory / "report.json").is_file())


if __name__ == "__main__":
    unittest.main()
''')

REWRITES["test_project_fixes.py"] = ("class TimestampTests", r'''"""Проверки формата времени и безопасных сообщений об ошибках Telegram."""

import unittest
from datetime import datetime, timezone
from pathlib import Path
from tempfile import TemporaryDirectory

import requests

from adapters import LiveAdapters
from domain import InputError
from http_policy import HttpClient
from service import Secrets
from sources import parse_time
from state import Store


class Response:
    def __init__(self, status=200, body=b"ok"):
        self.status_code = status
        self.body = body

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False

    def iter_content(self, size):
        yield self.body


class TimestampTests(unittest.TestCase):
    def test_same_event_time_in_three_formats(self):
        expected = datetime(2026, 12, 1, 9, 0, tzinfo=timezone.utc)

        for value in (
            "2026-12-01T09:00:00Z",
            "2026-12-01T12:00:00+0300",
            "2026-12-01T12:00:00+03:00",
        ):
            with self.subTest(timestamp=value):
                self.assertEqual(parse_time(value), expected)

    def test_missing_timezone_is_rejected(self):
        with self.assertRaisesRegex(InputError, "часовой пояс"):
            parse_time("2026-12-01T09:00:00")


class TelegramTests(unittest.TestCase):
    def setUp(self):
        self.token = "123456:test_token"
        self.directory = TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)

    def notify(self, request, count=3, mode="demo"):
        http = HttpClient(
            Store(Path(self.directory.name) / "db.sqlite3"), request,
        )
        return LiveAdapters(http).notify(
            count, mode, Secrets(telegram=self.token, chat="100"),
        )

    def test_http_status_is_not_hidden(self):
        with self.assertRaisesRegex(InputError, "HTTP 403") as error:
            self.notify(lambda *a, **k: Response(403))
        self.assertNotIn(self.token, str(error.exception))

    def test_invalid_json_is_reported_separately(self):
        with self.assertRaisesRegex(InputError, "JSON"):
            self.notify(lambda *a, **k: Response(200, b"not json"))

    def test_ok_false_is_not_success(self):
        with self.assertRaisesRegex(InputError, "не подтвердил доставку"):
            self.notify(lambda *a, **k: Response(200, b'{"ok": false}'))

    def test_transport_error_does_not_leak_token(self):
        def broken(*args, **kwargs):
            raise requests.ConnectionError(
                "Connection failed: /bot" + self.token + "/sendMessage"
            )

        with self.assertRaisesRegex(InputError, "подключиться") as error:
            self.notify(broken, mode="live")

        self.assertNotIn(self.token, str(error.exception))
        self.assertNotIn("sendMessage", str(error.exception))


if __name__ == "__main__":
    unittest.main()
''')

REWRITES["test_risk.py"] = ("class RiskTests", r'''"""Проверки корреляции, границ риска и частичного отказа источников."""

import unittest
from dataclasses import replace
from datetime import datetime, timezone
from pathlib import Path
from tempfile import TemporaryDirectory

from composition import build_dependencies
from domain import Event, Finding, InputError, Reputation
from risk import LEVELS, RiskEngine, risk_level
from scoring import Scoring
from service import DATA, MonitorService, Secrets, Settings
from sources import EveReader

ROOT = Path(__file__).resolve().parent
POLICY = Scoring.load(ROOT / "scoring.json")


def no_network(*args, **kwargs):
    raise AssertionError("Незапланированный HTTP-запрос")


class RiskTests(unittest.TestCase):
    def test_level_boundaries(self) -> None:
        expected = {
            0: LEVELS[0], 24: LEVELS[0], 25: LEVELS[1], 49: LEVELS[1],
            50: LEVELS[2], 74: LEVELS[2], 75: LEVELS[3], 100: LEVELS[3],
        }
        for score, level in expected.items():
            with self.subTest(score=score):
                self.assertEqual(risk_level(score, POLICY), level)

    def test_ids_matches_destination_not_client_reputation(self) -> None:
        src, dst = "10.0.0.15", "203.0.113.42"
        event = Event(datetime.now(timezone.utc), "alert", src, dst, 1, 100)
        finding = Finding(
            "IDS_ALERT", src, "high",
            {"suricata_priority": 1, "destination": dst},
        )
        result = RiskEngine([event], Reputation(dst, 7), (), POLICY).assess(finding)
        self.assertEqual(result.risk_score, 86)
        self.assertEqual(result.block_candidate, dst)
        self.assertNotEqual(result.block_candidate, src)

    def test_unrelated_ip_adds_no_points(self) -> None:
        finding = Finding(
            "DNS_BURST", "10.0.0.15", "medium", {"peak_requests": 5}
        )
        engine = RiskEngine([], Reputation("203.0.113.42", 9), (), POLICY)
        result = engine.assess(finding)
        self.assertEqual(result.risk_score, 20)
        self.assertEqual(result.severity, "низкий")
        self.assertIsNone(result.evidence["matched_vt_votes"])

    def test_watchlist_priority_is_independent_of_cvss(self) -> None:
        cve = "CVE-2021-44228"
        finding = Finding("HIGH_CVSS", cve, "", {"cvss": 10.0})
        ordinary = RiskEngine([], None, (), POLICY).assess(finding)
        priority = RiskEngine([], None, (cve,), POLICY).assess(finding)
        self.assertEqual((ordinary.risk_score, priority.risk_score), (70, 85))
        self.assertIsNone(priority.block_candidate)


class ReliabilityTests(unittest.TestCase):
    def test_damaged_line_does_not_hide_valid_events(self) -> None:
        with TemporaryDirectory() as tmp:
            path = Path(tmp) / "broken.jsonl"
            path.write_bytes(
                b"not-json\n" + (DATA / "demo.eve.jsonl").read_bytes()
            )
            batch = EveReader().read(path, recover=True)
            self.assertEqual(batch.records, 9)
            self.assertEqual(batch.damaged, 1)
            self.assertEqual(len(batch.events), 6)

    def test_missing_log_keeps_independent_source(self) -> None:
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            deps = build_dependencies(root / "out", request=no_network)
            result = MonitorService(deps).run(
                root / "missing.jsonl", Settings()
            )
            sources = result.report["sources"]
            self.assertEqual(sources["suricata"], "unavailable")
            self.assertEqual(sources["virustotal"], "not_checked")
            self.assertEqual(sources["vulners"], "synthetic_fixture")
            self.assertEqual(result.report["counts_by_rule"]["HIGH_CVSS"], 2)

    def test_quota_keeps_log_findings_and_outputs(self) -> None:
        def quota(mode, target, secrets):
            raise InputError("VirusTotal: HTTP 429, квота/лимит.")

        def no_bulletins(mode, ids, secrets):
            return [], "live_api"

        with TemporaryDirectory() as tmp:
            deps = replace(
                build_dependencies(Path(tmp), request=no_network),
                vt=quota, vulners=no_bulletins,
            )
            result = MonitorService(deps).run(
                DATA / "demo.eve.jsonl",
                Settings(mode="live", ip="1.1.1.1"),
                Secrets(vt="test", vulners="test"),
            )
            self.assertIsNone(result.report["reputation_check"])
            self.assertEqual(result.report["finding_count"], 2)
            self.assertEqual(result.report["sources"]["virustotal"], "unavailable")
            for name in ("chart.png", "risk.png"):
                raw = (result.directory / name).read_bytes()
                self.assertEqual(raw[:8], b"\x89PNG\r\n\x1a\n")
            journal = (result.directory / "monitor.log").read_text("utf-8")
            self.assertIn("квота", journal)

    def test_both_apis_offline_preserves_dns(self) -> None:
        def timeout(mode, target, secrets):
            raise InputError("Тайм-аут")

        def offline(mode, ids, secrets):
            raise InputError("Нет связи")

        with TemporaryDirectory() as tmp:
            deps = replace(
                build_dependencies(Path(tmp), request=no_network),
                vt=timeout, vulners=offline,
            )
            result = MonitorService(deps).run(
                DATA / "demo.eve.jsonl",
                Settings(mode="live", ip="1.1.1.1"),
                Secrets(vt="test", vulners="test"),
            )
            self.assertEqual(result.report["counts_by_rule"]["DNS_BURST"], 1)
            self.assertEqual(result.report["sources"]["vulners"], "unavailable")
            self.assertEqual(len(result.report["warnings"]), 2)


if __name__ == "__main__":
    unittest.main()
''')

REWRITES["test_submission_contracts.py"] = ("class EnvTemplateTests", r'''"""Контракты публикации, сетевых ошибок и условной реакции."""

import tempfile
import unittest
from pathlib import Path

import requests

from adapters import LiveAdapters
from domain import Event, Finding, InputError, Reputation
from http_policy import HttpClient
from integrations import DEFAULT_CVES
from risk import RiskEngine
from scoring import Scoring
from service import ROOT, Secrets
from sources import parse_time
from state import Store
from tools.check_env_example import REQUIRED, validate

POLICY = Scoring.load(ROOT / "scoring.json")


class Response:
    def __init__(self, status=200, body=b"ok"):
        self.status_code = status
        self.body = body

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False

    def iter_content(self, size):
        yield self.body


def fresh_store():
    directory = tempfile.mkdtemp()
    return Store(Path(directory) / "db.sqlite3")


class EnvTemplateTests(unittest.TestCase):
    def setUp(self):
        self.clean = "\n".join(name + "=" for name in sorted(REQUIRED))

    def test_clean_with_crlf_and_comment(self):
        validate("# local only\r\n" + self.clean.replace("\n", "\r\n"))

    def test_every_key_is_required_empty_and_unique(self):
        for key in REQUIRED:
            for replacement in ("", key + "=canary", key + "=\n" + key + "=",
                                key + "=${OTHER}", "export " + key + "=canary"):
                with self.subTest(key=key, case=replacement):
                    with self.assertRaises(ValueError) as caught:
                        validate(self.clean.replace(key + "=", replacement))
                    self.assertNotIn("canary", str(caught.exception))

    def test_original_glued_assignment(self):
        with self.assertRaises(ValueError):
            validate("VT_API_KEY=VULNERS_API_KEY=\n"
                     "TELEGRAM_BOT_TOKEN=\nTELEGRAM_CHAT_ID=")


class ResponseContractTests(unittest.TestCase):
    def test_high_ids_has_no_block_candidate_even_with_matching_vt(self):
        src, dst = "10.0.0.15", "203.0.113.42"
        event = Event(parse_time("2026-12-01T09:00:00Z"), "alert", src, dst, 1, 1)
        finding = Finding("IDS_ALERT", src, "high",
                          {"destination": dst, "suricata_priority": 1})
        item = RiskEngine([event], Reputation(dst, 4), (), POLICY).assess(finding)
        self.assertEqual((item.risk_score, item.severity), (71, "высокий"))
        self.assertEqual(item.evidence["matched_vt_ip"], dst)
        self.assertIsNone(item.block_candidate)

    def test_auth_and_timeout_are_not_clean_verdicts(self):
        calls = (
            lambda http: LiveAdapters(http).vt("1.1.1.1", Secrets(vt="dummy")),
            lambda http: LiveAdapters(http).vulners(
                DEFAULT_CVES, Secrets(vulners="dummy")),
        )
        for call in calls:
            for status in (401, 403, 429):
                with self.subTest(status=status):
                    def respond(method, url, **kwargs):
                        return Response(status)

                    with self.assertRaises(InputError):
                        call(HttpClient(fresh_store(), respond))
            with self.subTest(error="timeout"):
                def broken(method, url, **kwargs):
                    raise requests.Timeout("private-canary")

                with self.assertRaises(InputError) as caught:
                    call(HttpClient(fresh_store(), broken))
                self.assertNotIn("private-canary", str(caught.exception))
''')

REWRITES["test_threatwatch.py"] = ("class DetectorTests", r'''"""Регрессионные тесты ThreatWatch. Сетевой доступ не требуется."""

import json
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from tempfile import TemporaryDirectory

from adapters import LiveAdapters
from domain import Detector, Event, InputError, Policy, Reputation
from http_policy import HttpClient
from main import ROOT, parser, run
from service import Secrets
from sources import EveReader, parse_reputation
from state import Store

BASE = datetime(2025, 3, 10, 12, 0, tzinfo=timezone.utc)
CLEAN = Reputation("1.1.1.1", 0)


def dns(second: int, src: str = "10.0.0.15") -> Event:
    """Создать тестовый запрос относительно фиксированного времени."""
    return Event(BASE + timedelta(seconds=second), "dns", src, "1.1.1.1")


class Response:
    def __init__(self, status=200, body=b"ok"):
        self.status_code = status
        self.body = body

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False

    def iter_content(self, size):
        yield self.body


class DetectorTests(unittest.TestCase):
    def setUp(self) -> None:
        self.detector = Detector(Policy())

    def test_unordered_events_across_minute(self) -> None:
        events = [dns(t) for t in (72, 40, 64, 48, 56)]
        result = self.detector.analyze(events, CLEAN)
        self.assertEqual([item.rule for item in result], ["DNS_BURST"])
        self.assertEqual(result[0].evidence["peak_requests"], 5)

    def test_left_boundary_is_excluded(self) -> None:
        events = [dns(t) for t in (0, 15, 30, 45, 60)]
        self.assertEqual(self.detector.analyze(events, CLEAN), [])

    def test_clients_are_not_merged(self) -> None:
        events = [dns(t) for t in (0, 1, 2, 3)]
        events.append(dns(4, src="10.0.0.25"))
        self.assertEqual(self.detector.analyze(events, CLEAN), [])

    def test_reputation_threshold_is_inclusive(self) -> None:
        result = self.detector.analyze([], Reputation("1.1.1.1", 3))
        self.assertEqual([item.rule for item in result], ["IP_REPUTATION"])


class SourceTests(unittest.TestCase):
    def live(self, request):
        directory = TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        return LiveAdapters(
            HttpClient(Store(Path(directory.name) / "db.sqlite3"), request)
        )

    def test_demo_log_filters_answer_and_flow(self) -> None:
        batch = EveReader().read(ROOT / "data" / "demo.eve.jsonl")
        self.assertEqual((batch.records, batch.ignored), (8, 2))
        self.assertEqual(len(batch.events), 6)

    def test_broken_log_reports_line_number(self) -> None:
        with TemporaryDirectory() as temp:
            path = Path(temp) / "broken.jsonl"
            path.write_bytes(b'{"event_type":"flow"}\nnot-json\n')
            with self.assertRaisesRegex(InputError, "строка 2"):
                EveReader().read(path)

    def test_wrong_ip_in_api_response(self) -> None:
        raw = (ROOT / "data" / "demo.vt.json").read_bytes()
        with self.assertRaises(InputError):
            parse_reputation(raw, "1.1.1.1")

    def test_missing_votes_are_not_zero(self) -> None:
        payload = {
            "data": {
                "id": "1.1.1.1",
                "type": "ip_address",
                "attributes": {"last_analysis_stats": {}},
            }
        }
        with self.assertRaises(InputError):
            parse_reputation(json.dumps(payload).encode(), "1.1.1.1")

    def test_private_ip_never_reaches_network(self) -> None:
        calls = []

        def request(method, url, **kwargs):
            calls.append(url)
            return Response(200)

        with self.assertRaises(InputError):
            self.live(request).vt("10.0.0.15", Secrets(vt="test-key"))
        self.assertEqual(calls, [])

    def test_api_quota_is_not_a_clean_verdict(self) -> None:
        calls = []

        def request(method, url, **kwargs):
            calls.append(kwargs)
            return Response(429)

        with self.assertRaisesRegex(InputError, "квота"):
            self.live(request).vt("1.1.1.1", Secrets(vt="test-key"))
        self.assertFalse(calls[0]["allow_redirects"])

    def test_live_client_reads_expected_ip(self) -> None:
        payload = {
            "data": {
                "id": "1.1.1.1",
                "type": "ip_address",
                "attributes": {"last_analysis_stats": {"malicious": 0}},
            }
        }
        calls = []

        def request(method, url, **kwargs):
            calls.append((method, url))
            return Response(200, json.dumps(payload).encode())

        result, source = self.live(request).vt("1.1.1.1", Secrets(vt="test-key"))
        self.assertEqual(result, CLEAN)
        self.assertEqual(source, "live_api")
        self.assertEqual(
            calls[0][1],
            "https://www.virustotal.com/api/v3/ip_addresses/1.1.1.1",
        )


class IntegrationTests(unittest.TestCase):
    def test_demo_creates_report_and_png(self) -> None:
        with TemporaryDirectory() as temp:
            result = run(parser().parse_args([
                "--config", str(ROOT / "config.example.json"), "--out", temp
            ]))
            directory = result.directory
            report = json.loads(
                (directory / "report.json").read_text(encoding="utf-8")
            )
            self.assertEqual(report["finding_count"], 5)
            self.assertEqual(report["counts_by_rule"], {
                "IDS_ALERT": 1,
                "DNS_BURST": 1,
                "IP_REPUTATION": 1,
                "HIGH_CVSS": 2,
            })
            self.assertEqual(
                (directory / "chart.png").read_bytes()[:8],
                b"\x89PNG\r\n\x1a\n",
            )


if __name__ == "__main__":
    unittest.main()
''')

REWRITES["ui_checks.py"] = ("class DashboardTests", r'''"""Проверки выбора журнала, внешних запросов и результатов панели."""

import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

from streamlit.testing.v1 import AppTest

from service import ROOT


class DashboardTests(unittest.TestCase):
    def setUp(self) -> None:
        directory = TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.app = AppTest.from_file(
            str(ROOT / "tests/dashboard_fixture.py"),
            default_timeout=60,
        )
        self.app.session_state["test_output"] = Path(directory.name)
        self.app.run()
        self.assertFalse(list(self.app.exception))

    def submit(self) -> None:
        button = next(
            item for item in self.app.button
            if item.label == "Выполнить анализ"
        )
        button.click().run()
        self.assertFalse(list(self.app.exception))

    def test_local_datasets(self) -> None:
        cases = (
            ("config", "demo.eve.jsonl", 8, 6, 5),
            ("dataset", "test_dataset.eve.jsonl", 10_290, 10_090, 23),
        )
        for source, name, records, analyzed, findings in cases:
            with self.subTest(source=source):
                self.app.radio(key="log_source").set_value(source).run()
                self.submit()
                self.assertFalse(list(self.app.error))
                result = self.app.session_state["last_result"]
                self.assertEqual(result.report["log_name"], name)
                self.assertEqual(result.report["finding_count"], findings)
                self.assertEqual(
                    [int(item.value) for item in self.app.metric],
                    [records, analyzed, 0, findings],
                )
                for file in ("report.json", "monitor.log", "metrics.json",
                             "chart.png", "risk.png"):
                    self.assertGreater((result.directory / file).stat().st_size, 0)

    def test_upload_requires_file(self) -> None:
        self.app.radio(key="log_source").set_value("upload").run()
        self.submit()
        self.assertTrue(
            any("Выберите файл" in error.value for error in self.app.error)
        )
        self.assertNotIn("last_result", self.app.session_state)

    def test_live_requires_consent(self) -> None:
        self.app.radio(key="analysis_mode").set_value("live").run()
        self.app.text_input[0].set_value("1.1.1.1")
        self.submit()
        self.assertTrue(
            any("разрешение" in error.value for error in self.app.error)
        )
        self.assertNotIn("last_result", self.app.session_state)
''')


# --------------------------------------------------------------------------
# Точечные правки: (файл, что, чем, сколько раз ожидается)
# --------------------------------------------------------------------------

PATCHES: list[tuple[str, str, str, int]] = [
    # domain.py -------------------------------------------------------------
    ("domain.py",
     "    priority: int = 0\n    signature_id: int = 0\n",
     "    priority: int = 0\n    signature_id: int = 0\n    event_id: str = \"\"\n",
     1),
    ("domain.py",
     '                            "signature_id": event.signature_id,\n',
     '                            "signature_id": event.signature_id,\n'
     '                            "event_id": event.event_id,\n',
     1),

    # sources.py ------------------------------------------------------------
    ("sources.py",
     "from pathlib import Path\n\nimport requests\n\nfrom domain import Event, InputError, Reputation\n",
     "from pathlib import Path\n\nfrom domain import Event, InputError, Reputation\nfrom state import digest\n",
     1),
    ("sources.py",
     '            priority=priority,\n            signature_id=signature_id,\n        )\n',
     '            priority=priority,\n            signature_id=signature_id,\n'
     '            event_id=digest(row),\n        )\n',
     1),

    # integrations.py -------------------------------------------------------
    ("integrations.py",
     "from typing import Protocol\n\nimport requests\n\nfrom domain import InputError\n",
     "from typing import Protocol\n\nfrom domain import InputError\n",
     1),

    # reporting.py ----------------------------------------------------------
    ("reporting.py",
     '            (stage / "monitor.log").write_text(journal, encoding="utf-8")\n'
     "            stage.rename(final)\n",
     '            (stage / "monitor.log").write_text(journal, encoding="utf-8")\n'
     '            (stage / "metrics.json").write_text(\n'
     '                json.dumps(report["metrics"], ensure_ascii=False,\n'
     "                           indent=2, allow_nan=False) + \"\\n\",\n"
     '                encoding="utf-8",\n'
     "            )\n"
     "            stage.rename(final)\n",
     1),
    ("reporting.py",
     "            logger.info(message)\n",
     '            logger.info(\n'
     '                "Находка оценена",\n'
     '                extra={"event": "finding.assessed", "fields": {\n'
     '                    "rule": item.rule, "severity": item.severity,\n'
     '                    "risk_score": item.risk_score,\n'
     "                }},\n"
     "            )\n",
     1),

    # main.py ---------------------------------------------------------------
    ("main.py",
     "from configuration import read_config, read_secrets\n",
     "from composition import build_dependencies\nfrom configuration import read_config, read_secrets\n",
     1),
    ("main.py",
     '    cli.add_argument("--out", type=Path, help="Каталог результатов")\n',
     '    cli.add_argument("--out", type=Path, help="Каталог результатов")\n'
     "    cli.add_argument(\n"
     '        "--stream-id",\n'
     '        help="Стабильное имя одного сенсора для нескольких файлов или ротаций",\n'
     "    )\n",
     1),
    ("main.py",
     "    result = MonitorService(args.out or config.output).run(\n"
     "        args.log or config.log,\n"
     "        settings,\n"
     "        read_secrets(),\n"
     "        telegram=args.telegram,\n"
     "    )\n",
     "    deps = build_dependencies(args.out or config.output)\n"
     "    result = MonitorService(deps).run(\n"
     "        args.log or config.log,\n"
     "        settings,\n"
     "        read_secrets(),\n"
     "        telegram=args.telegram,\n"
     "        stream_id=args.stream_id,\n"
     "    )\n",
     1),

    # dashboard.py ----------------------------------------------------------
    ("dashboard.py",
     "from tempfile import TemporaryDirectory\n",
     "from tempfile import TemporaryDirectory\nfrom uuid import uuid4\n",
     1),
    ("dashboard.py",
     "from configuration import read_config, read_secrets\n",
     "from composition import build_dependencies\nfrom configuration import read_config, read_secrets\n",
     1),
    ("dashboard.py",
     '    "live_api": "получен ответ API",\n',
     '    "live_api": "получен ответ API",\n    "cache": "проверенный ответ из TTL-кэша",\n',
     1),
    ("dashboard.py",
     "        upload = None\n        if source == \"upload\":\n",
     "        upload = None\n        stream_id = None\n        if source == \"upload\":\n",
     1),
    ("dashboard.py",
     '                key="eve_upload",\n            )\n',
     '                key="eve_upload",\n            )\n'
     "            sensor = st.text_input(\n"
     '                "Имя потока сенсора (необязательно)",\n'
     '                help="Одинаковое имя объединяет загрузки. Пустое поле изолирует запуск.",\n'
     "            ).strip()\n"
     '            stream_id = f"upload:{sensor}" if sensor else f"isolated:{uuid4().hex}"\n',
     1),
    ("dashboard.py",
     "                    build(path)\n                    label = path.name\n",
     "                    build(path)\n                    label = path.name\n"
     '                    stream_id = "builtin:test_dataset"\n',
     1),
    ("dashboard.py",
     "                    result = MonitorService(config.output).run(\n"
     "                        path,\n"
     "                        settings,\n"
     "                        read_secrets(),\n"
     "                        telegram=telegram,\n"
     "                        display_name=label,\n"
     "                    )\n",
     "                    result = MonitorService(assemble(config.output)).run(\n"
     "                        path,\n"
     "                        settings,\n"
     "                        read_secrets(),\n"
     "                        telegram=telegram,\n"
     "                        display_name=label,\n"
     "                        stream_id=stream_id,\n"
     "                    )\n",
     1),
    ("dashboard.py",
     'def main() -> None:\n',
     "def main(load_config=read_config, assemble=build_dependencies) -> None:\n",
     1),
    ("dashboard.py",
     "    try:\n        config = read_config()\n",
     "    try:\n        config = load_config()\n",
     1),
    ("dashboard.py",
     '            "not_needed": "нет срочных находок, отправка не нужна",\n',
     '            "not_needed": "нет новых или повышенных срочных карточек",\n',
     1),
    ("dashboard.py",
     '            ("chart.png", "Скачать причины обнаружения", "image/png"),\n',
     '            ("metrics.json", "Скачать метрики запуска", "application/json"),\n'
     '            ("chart.png", "Скачать причины обнаружения", "image/png"),\n',
     1),

    # requirements.txt ------------------------------------------------------
    ("requirements.txt",
     "matplotlib>=3.7.5,<4\n",
     "matplotlib>=3.7.5,<4\njsonschema>=4.23,<5\n",
     1),

    # .gitignore ------------------------------------------------------------
    (".gitignore",
     "Thumbs.db\n",
     "Thumbs.db\n\n.hypothesis/\n.state/\n",
     1),

    # README.md -------------------------------------------------------------
    ("README.md",
     "## Архитектура\n",
     "## Воспроизводимая установка через uv\n\n"
     "`pyproject.toml` и закоммиченный `uv.lock` фиксируют точные версии\n"
     "зависимостей, поэтому установка из коммита не зависит от диапазонов.\n\n"
     "```powershell\n"
     "uv sync --locked --extra dashboard --group dev\n"
     "uv run --locked python -m pytest -q\n"
     "uv run --locked python -m unittest -v ui_checks\n"
     "```\n\n"
     "Старый способ через `requirements*.txt` оставлен для совместимости,\n"
     "но воспроизводимым не является.\n\n"
     "## Архитектура\n",
     1),
]

# Удаление классов, вынесенных в adapters.py: (файл, маркер начала класса)
TRUNCATE: list[tuple[str, str]] = [
    ("sources.py", "class VirusTotalSource:"),
    ("integrations.py", "class VulnersSource:"),
]


# --------------------------------------------------------------------------
# Механика
# --------------------------------------------------------------------------

class Applier:
    def __init__(self, root: Path, *, dry: bool = False, force: bool = False):
        self.root = root
        self.dry = dry
        self.force = force
        self.backup_root = root / f".threatwatch-backup-{STAMP}"
        self.done: list[str] = []
        self.skipped: list[str] = []
        self.failed: list[str] = []

    # -- служебное ---------------------------------------------------------
    def backup(self, rel: str) -> None:
        source = self.root / rel
        if not source.is_file() or self.dry:
            return
        target = self.backup_root / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(source, target)

    def _write(self, rel: str, text: str) -> None:
        path = self.root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        if not self.dry:
            path.write_text(text, encoding="utf-8", newline="\n")
        self.done.append(rel)

    # -- операции ----------------------------------------------------------
    def create(self, rel: str, text: str) -> None:
        path = self.root / rel
        if path.is_file():
            current = path.read_text(encoding="utf-8")
            if current == text:
                self.skipped.append(f"{rel} — уже актуален")
                return
            self.backup(rel)
            self.done.append(f"{rel} — перезаписан")
        else:
            self.done.append(f"{rel} — создан")
        self._write(rel, text)

    def rewrite(self, rel: str, marker: str, text: str) -> None:
        path = self.root / rel
        if not path.is_file():
            self.skipped.append(f"{rel} — файла нет, пропущен")
            return
        current = path.read_text(encoding="utf-8")
        if current == text:
            self.skipped.append(f"{rel} — уже актуален")
            return
        if marker not in current and not self.force:
            self.failed.append(
                f"{rel} — содержимое не совпадает с ожидаемым "
                f"(нет {marker!r}); используйте --force"
            )
            return
        self.backup(rel)
        self._write(rel, text)
        self.done.append(f"{rel} — перезаписан (маркер {marker!r})")

    def patch(self, rel: str, old: str, new: str, count: int) -> None:
        path = self.root / rel
        if not path.is_file():
            self.skipped.append(f"{rel} — файла нет, правка пропущена")
            return
        text = path.read_text(encoding="utf-8")
        if old not in text:
            if new in text:
                self.skipped.append(f"{rel} — правка уже применена")
                return
            self.failed.append(f"{rel} — не найден ожидаемый фрагмент правки")
            return
        found = text.count(old)
        if found != count:
            self.failed.append(
                f"{rel} — фрагмент встречается {found} раз(а), ожидалось {count}"
            )
            return
        self.backup(rel)
        self._write(rel, text.replace(old, new))

    def truncate(self, rel: str, marker: str) -> None:
        path = self.root / rel
        if not path.is_file():
            self.skipped.append(f"{rel} — файла нет, удаление пропущено")
            return
        text = path.read_text(encoding="utf-8")
        index = text.find(marker)
        if index == -1:
            self.skipped.append(f"{rel} — класс уже удалён")
            return
        self.backup(rel)
        self._write(rel, text[:index].rstrip("\n") + "\n")
        self.done.append(f"{rel} — удалён код начиная с {marker!r}")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=Path(__file__).resolve().parent)
    parser.add_argument("--dry-run", action="store_true")
    parser.add_argument("--force", action="store_true",
                        help="Перезаписывать файлы без проверки маркера")
    parser.add_argument("--tests", action="store_true", help="Прогнать pytest")
    parser.add_argument("--publish", action="store_true",
                        help="Перегенерировать examples/demo")
    args = parser.parse_args(argv)

    root = args.root.resolve()
    if not (root / "domain.py").is_file():
        print("Это не корень проекта ThreatWatch: нет domain.py.", file=sys.stderr)
        return 2

    app = Applier(root, dry=args.dry_run, force=args.force)

    # 1. Новые файлы
    for rel, text in NEW_FILES.items():
        app.create(rel, text)

    # 2. Полные перезаписи
    for rel, (marker, text) in REWRITES.items():
        app.rewrite(rel, marker, text)

    # 3. Точечные правки
    for rel, old, new, count in PATCHES:
        app.patch(rel, old, new, count)

    # 4. Удаление классов, вынесенных в adapters.py
    for rel, marker in TRUNCATE:
        app.truncate(rel, marker)

    # 5. Историческая фикстура v3 — до любой перегенерации примера
    fixture = root / "tests/fixtures/report-v3.json"
    demo = root / "examples/demo/report.json"
    if not fixture.is_file() and demo.is_file():
        if not args.dry_run:
            fixture.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(demo, fixture)
        app.done.append("tests/fixtures/report-v3.json — сохранён из examples/demo")
    else:
        app.skipped.append("tests/fixtures/report-v3.json — уже существует")

    # 6. Компиляция изменённых файлов
    broken = []
    for rel in {rel for rel in list(NEW_FILES) + list(REWRITES)
                + [p[0] for p in PATCHES] + [t[0] for t in TRUNCATE]
                if rel.endswith(".py")}:
        path = root / rel
        if not path.is_file():
            continue
        try:
            py_compile.compile(str(path), doraise=True, quiet=2)
        except py_compile.PyCompileError as exc:
            broken.append(f"{rel}: {exc.msg}")

    # 7. Схема отчёта
    schema = root / "schemas/report-v4.json"
    if not args.dry_run and (root / "contracts.py").is_file():
        result = subprocess.run(
            [sys.executable, "contracts.py"], cwd=root,
            capture_output=True, text=True,
        )
        if result.returncode == 0:
            app.done.append("schemas/report-v4.json — материализован")
        else:
            app.failed.append(
                "schemas/report-v4.json — не создан: "
                + (result.stderr.strip().splitlines() or ["нет jsonschema"])[-1]
            )

    # 8. Публикация примера
    if args.publish and not args.dry_run:
        result = subprocess.run(
            [sys.executable, "tools/publish_demo.py"], cwd=root,
            capture_output=True, text=True,
        )
        print(result.stdout.strip() or result.stderr.strip())

    # 9. Тесты
    if args.tests and not args.dry_run:
        result = subprocess.run(
            [sys.executable, "-m", "pytest", "-q"], cwd=root,
        )
        if result.returncode:
            app.failed.append("pytest завершился с ошибкой")

    # Отчёт
    print("=" * 66)
    print("Применено:" if not args.dry_run else "Было бы применено:")
    for line in app.done:
        print("  +", line)
    if app.skipped:
        print("Пропущено:")
        for line in app.skipped:
            print("  ·", line)
    if broken:
        print("Синтаксические ошибки:")
        for line in broken:
            print("  !", line)
    if app.failed:
        print("Требует внимания:")
        for line in app.failed:
            print("  !", line)
    print("=" * 66)
    if app.backup_root.is_dir():
        print("Резервные копии:", app.backup_root)

    if args.dry_run:
        return 0
    if broken or app.failed:
        return 1

    print(
        "\nДальше (вручную, один раз):\n"
        "  uv lock\n"
        "  uv sync --locked --extra dashboard --group dev\n"
        "  uv run --locked python -m pytest -q\n"
        "  uv run --locked python tools/publish_demo.py\n"
        "  git add uv.lock pyproject.toml schemas/report-v4.json "
        "tests/fixtures/report-v3.json examples/demo\n"
        "Повторно Copy-Item/--publish не запускайте: v4 затрёт фикстуру v3."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
