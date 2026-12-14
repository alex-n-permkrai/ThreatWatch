"""Контракты v4: состояние, транспорт, схема, политика, панель."""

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
