"""Единый транспорт с TTL-кэшем, token bucket и circuit breaker."""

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
