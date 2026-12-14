"""Командный интерфейс итоговой работы Носкова А.А."""

import argparse
import sys
from dataclasses import replace
from pathlib import Path

from composition import build_dependencies
from configuration import read_config, read_secrets
from domain import InputError, Policy
from service import ROOT, MonitorService, RunResult

__all__ = ["ROOT", "main", "parser", "run"]


def parser() -> argparse.ArgumentParser:
    cli = argparse.ArgumentParser(
        description="Пассивный мониторинг угроз · Носков А.А."
    )
    cli.add_argument("--config", type=Path, help="Путь к JSON настроек")
    cli.add_argument("--mode", choices=("demo", "live"), default="demo")
    cli.add_argument("--log", type=Path, help="Журнал Suricata EVE JSONL")
    cli.add_argument("--out", type=Path, help="Каталог результатов")
    cli.add_argument(
        "--stream-id",
        help="Стабильное имя одного сенсора для нескольких файлов или ротаций",
    )
    cli.add_argument("--ip", help="В live: разрешённый публичный IPv4 из лога")
    cli.add_argument("--cve", nargs="+", help="Список наблюдаемых CVE")
    cli.add_argument("--cvss-min", type=float, help="Порог CVSS: 0–10")
    cli.add_argument("--dns-count", type=int, help="Порог DNS-запросов")
    cli.add_argument("--window", type=int, help="Длина окна DNS в секундах")
    cli.add_argument("--vt-min", type=int, help="Порог вердиктов VirusTotal")
    cli.add_argument("--telegram", action="store_true", help="Включить Telegram")
    return cli


def run(args: argparse.Namespace) -> RunResult:
    config = read_config(args.config)
    base = config.settings
    if args.mode == "live" and not args.ip:
        raise InputError("В сетевом режиме явно укажите --ip.")

    dns = base.policy.dns_count if args.dns_count is None else args.dns_count
    window = base.policy.window_seconds if args.window is None else args.window
    votes = base.policy.malicious_count if args.vt_min is None else args.vt_min
    if not (1 <= dns <= 50_000 and 1 <= window <= 86_400 and 1 <= votes <= 1000):
        raise InputError("Проверьте диапазоны порогов DNS, окна и VirusTotal.")

    settings = replace(
        base,
        mode=args.mode,
        ip=args.ip or base.ip,
        cves=tuple(args.cve or base.cves),
        policy=Policy(dns, window, votes),
        cvss_min=base.cvss_min if args.cvss_min is None else args.cvss_min,
    )
    deps = build_dependencies(args.out or config.output)
    result = MonitorService(deps).run(
        args.log or config.log,
        settings,
        read_secrets(),
        telegram=args.telegram,
        stream_id=args.stream_id,
    )
    for warning in result.report["warnings"]:
        print(f"Предупреждение: {warning}", file=sys.stderr)
    print(f"Находок: {result.report['finding_count']}.")
    print(f"Каталог отчёта: {result.directory}")
    return result


def main() -> int:
    try:
        run(parser().parse_args())
    except (ValueError, OSError) as exc:
        print(f"Ошибка запуска: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
