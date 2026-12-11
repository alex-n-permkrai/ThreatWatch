"""Единственный путь сетевого доступа к VT, Vulners и Telegram."""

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
