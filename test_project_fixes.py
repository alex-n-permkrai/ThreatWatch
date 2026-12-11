"""Проверки формата времени и безопасных сообщений об ошибках Telegram."""

import unittest
from datetime import datetime, timezone
from pathlib import Path
from tempfile import TemporaryDirectory

import requests

from adapters import LiveAdapters
from domain import InputError
from http_policy import HttpClient
from service import Secrets
from sources import parse_time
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


class TimestampTests(unittest.TestCase):
    def test_same_event_time_in_three_formats(self):
        expected = datetime(2026, 12, 1, 9, 0, tzinfo=timezone.utc)

        for value in (
            "2026-12-01T09:00:00Z",
            "2026-12-01T12:00:00+0300",
            "2026-12-01T12:00:00+03:00",
        ):
            with self.subTest(timestamp=value):
                self.assertEqual(parse_time(value), expected)

    def test_missing_timezone_is_rejected(self):
        with self.assertRaisesRegex(InputError, "часовой пояс"):
            parse_time("2026-12-01T09:00:00")


class TelegramTests(unittest.TestCase):
    def setUp(self):
        self.token = "123456:test_token"
        self.directory = TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)

    def notify(self, request, count=3, mode="demo"):
        http = HttpClient(
            Store(Path(self.directory.name) / "db.sqlite3"), request,
        )
        return LiveAdapters(http).notify(
            count, mode, Secrets(telegram=self.token, chat="100"),
        )

    def test_http_status_is_not_hidden(self):
        with self.assertRaisesRegex(InputError, "HTTP 403") as error:
            self.notify(lambda *a, **k: Response(403))
        self.assertNotIn(self.token, str(error.exception))

    def test_invalid_json_is_reported_separately(self):
        with self.assertRaisesRegex(InputError, "JSON"):
            self.notify(lambda *a, **k: Response(200, b"not json"))

    def test_ok_false_is_not_success(self):
        with self.assertRaisesRegex(InputError, "не подтвердил доставку"):
            self.notify(lambda *a, **k: Response(200, b'{"ok": false}'))

    def test_transport_error_does_not_leak_token(self):
        def broken(*args, **kwargs):
            raise requests.ConnectionError(
                "Connection failed: /bot" + self.token + "/sendMessage"
            )

        with self.assertRaisesRegex(InputError, "подключиться") as error:
            self.notify(broken, mode="live")

        self.assertNotIn(self.token, str(error.exception))
        self.assertNotIn("sendMessage", str(error.exception))


if __name__ == "__main__":
    unittest.main()
