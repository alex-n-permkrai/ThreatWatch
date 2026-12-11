"""Регрессии итоговой версии. Сеть и секреты не требуются."""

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
