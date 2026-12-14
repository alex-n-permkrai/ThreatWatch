"""Контракты публикации, сетевых ошибок и условной реакции."""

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
