"""Регрессионные тесты ThreatWatch. Сетевой доступ не требуется."""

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
