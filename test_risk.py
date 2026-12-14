"""Проверки корреляции, границ риска и частичного отказа источников."""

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
