"""Явная сборка зависимостей: единственный composition root."""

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
