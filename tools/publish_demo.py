"""Публикация или проверка снимка штатного малого демозапуска."""

import argparse
import io
import json
import shutil
import sys
from pathlib import Path
from tempfile import TemporaryDirectory

from PIL import Image

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from composition import build_dependencies
from configuration import read_config
from service import MonitorService, Secrets

DEST = ROOT / "examples" / "demo"
FILES = ("report.json", "chart.png", "risk.png")


def require(condition, message):
    if not condition:
        raise ValueError(message)


def check_control(report):
    require(report["mode"] == "demo", "Ожидался режим demo.")
    require(report["sources"] == {
        "suricata": "ok",
        "virustotal": "synthetic_fixture",
        "vulners": "synthetic_fixture",
    }, "Демо должно использовать целый журнал и оба локальных ответа.")
    require(report["warnings"] == [], "В эталонном демо есть предупреждения.")
    require(report["input"] == {
        "records": 8, "analyzed": 6, "ignored": 2, "source_ips_analyzed": 1,
    }, "Изменились входные данные малого примера.")
    require(report["coverage"] == {
        "damaged_lines": 0, "truncated": False,
    }, "Журнал прочитан не полностью.")
    require(report["response"] == {
        "telegram": "disabled", "urgent_findings": 3, "network_blocking": False,
    }, "Изменился контракт безопасной реакции.")

    actual = [
        (item["rule"], item["subject"], item["risk_score"],
         item["severity"], item["block_candidate"])
        for item in report["findings"]
    ]
    expected = [
        ("HIGH_CVSS", "CVE-2021-44228", 85, "критический", None),
        ("IDS_ALERT", "10.0.0.15", 76, "критический", "203.0.113.42"),
        ("HIGH_CVSS", "CVE-2021-45046", 56, "высокий", None),
        ("IP_REPUTATION", "203.0.113.42", 45, "средний", None),
        ("DNS_BURST", "10.0.0.15", 26, "средний", None),
    ]
    require(actual == expected and report["finding_count"] == 5,
            "Не совпали контрольные находки.")
    ids = report["findings"][1]
    require(ids["evidence"]["matched_vt_ip"] == ids["evidence"]["destination"]
            == ids["block_candidate"], "Репутация IDS отнесена не к тому IP.")


def stable(report):
    # Время создания должно меняться; всё остальное сравниваем целиком.
    result = dict(report)
    del result["generated_at_utc"]
    return result


def verify_png(path):
    data = path.read_bytes()
    with Image.open(io.BytesIO(data)) as image:
        require(image.format == "PNG", "{}: ожидался PNG.".format(path))
        image.verify()
    with Image.open(io.BytesIO(data)) as image:
        image.load()
        require(min(image.size) >= 300, "{}: слишком малый график.".format(path))
        lo, hi = image.convert("L").getextrema()
        require(lo < hi, "{}: пустое изображение.".format(path))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true",
                        help="Проверить сохранённые файлы, не меняя их.")
    args = parser.parse_args()
    cfg = read_config(ROOT / "config.example.json")
    require(cfg.log.resolve() == (ROOT / "data/demo.eve.jsonl").resolve(),
            "Публиковать можно только штатный малый журнал.")

    with TemporaryDirectory() as temp:
        def forbidden_request(*args, **kwargs):
            raise AssertionError("Сеть в эталонном демо запрещена.")

        deps = build_dependencies(Path(temp), request=forbidden_request)
        result = MonitorService(deps).run(
            cfg.log, cfg.settings, Secrets(), telegram=False,
        )
        report = json.loads((result.directory / FILES[0]).read_text("utf-8"))
        check_control(report)
        for name in FILES[1:]:
            verify_png(result.directory / name)

        if args.check:
            published = json.loads((DEST / FILES[0]).read_text("utf-8"))
            require(stable(published) == stable(report),
                    "Опубликованный JSON устарел. Обновите examples/demo.")
            for name in FILES[1:]:
                verify_png(DEST / name)
        else:
            DEST.mkdir(parents=True, exist_ok=True)
            for name in FILES:
                shutil.copyfile(result.directory / name, DEST / name)

    print("Снимок проверен." if args.check else "Снимок записан в examples/demo/.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
