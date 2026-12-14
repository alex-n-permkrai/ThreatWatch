"""Расширенные проверки: границы CVSS, масштаб и сетевые контракты."""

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
