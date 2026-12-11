"""Локальное состояние одного экземпляра ThreatWatch. Python 3.11."""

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
