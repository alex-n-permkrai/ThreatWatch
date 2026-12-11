"""Проверки выбора журнала, внешних запросов и результатов панели."""

import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

from streamlit.testing.v1 import AppTest

from service import ROOT


class DashboardTests(unittest.TestCase):
    def setUp(self) -> None:
        directory = TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.app = AppTest.from_file(
            str(ROOT / "tests/dashboard_fixture.py"),
            default_timeout=60,
        )
        self.app.session_state["test_output"] = Path(directory.name)
        self.app.run()
        self.assertFalse(list(self.app.exception))

    def submit(self) -> None:
        button = next(
            item for item in self.app.button
            if item.label == "Выполнить анализ"
        )
        button.click().run()
        self.assertFalse(list(self.app.exception))

    def test_local_datasets(self) -> None:
        cases = (
            ("config", "demo.eve.jsonl", 8, 6, 5),
            ("dataset", "test_dataset.eve.jsonl", 10_290, 10_090, 23),
        )
        for source, name, records, analyzed, findings in cases:
            with self.subTest(source=source):
                self.app.radio(key="log_source").set_value(source).run()
                self.submit()
                self.assertFalse(list(self.app.error))
                result = self.app.session_state["last_result"]
                self.assertEqual(result.report["log_name"], name)
                self.assertEqual(result.report["finding_count"], findings)
                self.assertEqual(
                    [int(item.value) for item in self.app.metric],
                    [records, analyzed, 0, findings],
                )
                for file in ("report.json", "monitor.log", "metrics.json",
                             "chart.png", "risk.png"):
                    self.assertGreater((result.directory / file).stat().st_size, 0)

    def test_upload_requires_file(self) -> None:
        self.app.radio(key="log_source").set_value("upload").run()
        self.submit()
        self.assertTrue(
            any("Выберите файл" in error.value for error in self.app.error)
        )
        self.assertNotIn("last_result", self.app.session_state)

    def test_live_requires_consent(self) -> None:
        self.app.radio(key="analysis_mode").set_value("live").run()
        self.app.text_input[0].set_value("1.1.1.1")
        self.submit()
        self.assertTrue(
            any("разрешение" in error.value for error in self.app.error)
        )
        self.assertNotIn("last_result", self.app.session_state)
