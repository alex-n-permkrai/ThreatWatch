"""Политика публикации .env.example. Не импортирует dotenv и не читает .env."""

from collections import Counter
from pathlib import Path
import sys

REQUIRED = frozenset({
    "VT_API_KEY", "VULNERS_API_KEY", "TELEGRAM_BOT_TOKEN", "TELEGRAM_CHAT_ID",
})


def validate(text):
    """Разрешены комментарии, пустые строки и по одной строке KEY= на имя."""
    seen = Counter()
    for number, raw in enumerate(text.splitlines(), 1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        # Строгий шаблон: запрещены склейка, export, подстановки,
        # кавычки, inline-комментарии, неизвестные и повторные ключи.
        name, separator, value = line.partition("=")
        if name not in REQUIRED or separator != "=" or value:
            raise ValueError(
                "Строка {}: допустимо только известное ИМЯ= "
                "без значения.".format(number)
            )
        seen[name] += 1

    invalid = sorted(name for name in REQUIRED if seen[name] != 1)
    if invalid:
        raise ValueError("Нужна ровно одна строка для: " + ", ".join(invalid))


def main():
    root = Path(__file__).resolve().parents[1]
    try:
        validate((root / ".env.example").read_text(encoding="utf-8-sig"))
    except (OSError, UnicodeError):
        print(".env.example отсутствует или не читается как UTF-8.", file=sys.stderr)
        return 1
    except ValueError as exc:
        # Сообщения validate не включают содержимое подозрительной строки.
        print(str(exc), file=sys.stderr)
        return 1
    print(".env.example: обязательные поля присутствуют и пусты.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
