"""Локальная панель анализа событий безопасности."""

from dataclasses import replace
from pathlib import Path
from tempfile import TemporaryDirectory
from uuid import uuid4

import pandas as pd
import streamlit as st

from composition import build_dependencies
from configuration import read_config, read_secrets
from domain import InputError, Policy
from make_demo import build
from reporting import RULE_NAMES
from risk import LEVELS
from service import MonitorService, RunResult
from sources import MAX_LOG_BYTES

st.set_page_config(
    page_title="Мониторинг угроз · Носков А.А.",
    page_icon="🛡️",
    layout="wide",
)

STATUS_NAMES = {
    "ok": "журнал прочитан",
    "partial": "прочитана часть журнала",
    "unavailable": "источник недоступен",
    "not_checked": "запрос не выполнялся",
    "live_api": "получен ответ API",
    "cache": "проверенный ответ из TTL-кэша",
    "synthetic_fixture": "тестовые данные из локального файла",
}


def show_result(result: RunResult) -> None:
    report = result.report
    mode_name = (
        "локальные тестовые файлы"
        if report["mode"] == "demo"
        else "внешние сервисы"
    )
    st.header("Результаты завершённого запуска")
    st.caption(
        f"{report['generated_at_utc']} · журнал: {report['log_name']} · "
        f"источники: {mode_name}"
    )
    for warning in report["warnings"]:
        st.warning(warning)

    columns = st.columns(4)
    metrics = (
        ("Прочитано строк", report["input"]["records"]),
        ("Событий в анализе", report["input"]["analyzed"]),
        ("Повреждено строк", report["coverage"]["damaged_lines"]),
        ("Находок", report["finding_count"]),
    )
    for column, (label, value) in zip(columns, metrics):
        column.metric(label, value)

    overview, incidents, sources, export = st.tabs(
        ["Сводка", "Очередь проверки", "Источники", "Файлы отчёта"]
    )
    with overview:
        left, right = st.columns(2)
        left.image(str(result.directory / "chart.png"))
        right.image(str(result.directory / "risk.png"))
        st.caption("Ни одно действие не меняет настройки сети или ОС.")

    with incidents:
        selected = st.multiselect(
            "Какие уровни риска показать?",
            LEVELS,
            default=LEVELS,
            help="Фильтр меняет только таблицу, но не сохранённый отчёт.",
        )
        st.caption(
            "Сначала показаны находки с наибольшим баллом. "
            "Балл задаёт порядок проверки, а не вероятность атаки."
        )
        rows = [
            item for item in report["findings"] if item["severity"] in selected
        ]
        if rows:
            table = [
                {
                    "Объект": item["subject"],
                    "Правило": RULE_NAMES[item["rule"]],
                    "Балл": item["risk_score"],
                    "Риск": item["severity"],
                    "Рекомендуемое действие": item["action"],
                }
                for item in rows
            ]
            st.dataframe(pd.DataFrame(table), hide_index=True)
            index = st.selectbox(
                "Показать расчёт и исходные свидетельства",
                range(len(rows)),
                format_func=lambda i: (
                    f"{i + 1}. {table[i]['Правило']} · {table[i]['Объект']}"
                ),
            )
            st.write("Состав оценки", rows[index]["factors"])
            if rows[index]["block_candidate"]:
                st.info(
                    "Адрес для имитации блокировки: "
                    + rows[index]["block_candidate"]
                    + ". Сетевые правила не изменены."
                )
            st.json(rows[index]["evidence"])
        else:
            st.info("По выбранным уровням находок нет.")

    with sources:
        for name, status in report["sources"].items():
            st.write(f"**{name}:** {STATUS_NAMES[status]}")
        delivery = {
            "disabled": "выключен",
            "not_needed": "нет новых или повышенных срочных карточек",
            "sent": "доставка подтверждена",
            "failed": "доставка не подтверждена",
        }
        st.write("Telegram:", delivery[report["response"]["telegram"]])
        st.write("Ответ VirusTotal", report["reputation_check"])
        st.write("Карточки Vulners", report["cve_checks"])
        st.caption("Отсутствие оценки не означает отсутствие угрозы.")

    with export:
        st.caption(f"Локальный каталог запуска: {result.directory}")
        for name, label, mime in (
            ("report.json", "Скачать отчёт JSON", "application/json"),
            ("metrics.json", "Скачать метрики запуска", "application/json"),
            ("chart.png", "Скачать причины обнаружения", "image/png"),
            ("risk.png", "Скачать распределение риска", "image/png"),
            ("monitor.log", "Скачать журнал запуска", "text/plain"),
        ):
            st.download_button(
                label,
                (result.directory / name).read_bytes(),
                file_name=name,
                mime=mime,
            )


def main(load_config=read_config, assemble=build_dependencies) -> None:
    st.title("Мониторинг и реагирование на угрозы")
    st.caption("Итоговая работа по Python · Носков А.А. · НИУ ВШЭ, МИЭМ")
    try:
        config = load_config()
    except (ValueError, OSError) as exc:
        st.error(str(exc))
        return

    base = config.settings
    st.subheader("1. Источник событий")
    source = st.radio(
        "Какой журнал анализировать?",
        ("config", "dataset", "upload"),
        format_func={
            "config": "Журнал из настроек",
            "dataset": "Тестовый набор данных",
            "upload": "Загрузить свой журнал",
        }.__getitem__,
        key="log_source",
    )
    if source == "config":
        st.caption(f"Файл из настроек: {config.log.name}")
    elif source == "dataset":
        st.caption(
            "Будет создано 10 290 синтетических записей для 100 клиентов. "
            "Набор одинаков при каждом запуске. Трафик не создаётся."
        )
    else:
        st.caption(
            "Нужен журнал Suricata EVE: один объект JSON на строку. "
            "Допустимы файлы .jsonl и .log размером до 16 МиБ."
        )

    st.subheader("2. Источники сведений об IP и уязвимостях")
    mode = st.radio(
        "Откуда получить сведения?",
        ("demo", "live"),
        format_func={
            "demo": "Из локальных тестовых файлов",
            "live": "Из внешних сервисов",
        }.__getitem__,
        key="analysis_mode",
    )
    if mode == "demo":
        st.caption(
            "Запросов к VirusTotal и Vulners не будет. "
            f"Тестовый ответ VirusTotal относится к IP {base.ip}. "
            "Это не актуальная оценка репутации адреса."
        )
    else:
        st.caption(
            "VirusTotal получит один выбранный IPv4, Vulners — список "
            "CVE из настроек. Журнал целиком не передаётся."
        )

    with st.form("analysis"):
        upload = None
        stream_id = None
        if source == "upload":
            upload = st.file_uploader(
                "Файл журнала Suricata EVE",
                type=["jsonl", "log"],
                key="eve_upload",
            )
            sensor = st.text_input(
                "Имя потока сенсора (необязательно)",
                help="Одинаковое имя объединяет загрузки. Пустое поле изолирует запуск.",
            ).strip()
            stream_id = f"upload:{sensor}" if sensor else f"isolated:{uuid4().hex}"

        ip = base.ip
        if mode == "live":
            ip = st.text_input(
                "Публичный IPv4 для проверки в VirusTotal",
                placeholder="Введите адрес из своего журнала",
                help=(
                    "Адрес должен встречаться как источник или назначение "
                    "в разобранном DNS-запросе или предупреждении IDS. "
                    "Указывайте только адрес, который разрешено передать."
                ),
            )
            st.caption("Запрос в Vulners: " + ", ".join(base.cves))

        st.subheader("3. Правила отбора находок")
        left, right = st.columns(2)
        dns = left.number_input(
            "Минимум DNS-запросов от одного клиента",
            min_value=1,
            max_value=50_000,
            value=base.policy.dns_count,
            help="При достижении порога создаётся находка по этому IP.",
        )
        window = right.number_input(
            "Интервал подсчёта DNS-запросов, с",
            min_value=1,
            max_value=86_400,
            value=base.policy.window_seconds,
            help=(
                "Проверяется скользящее окно, а не календарная минута. "
                "Запрос ровно на левой границе окна не учитывается."
            ),
        )
        st.caption(
            "Пример: при значениях 5 и 60 находка появится, если один "
            "клиент отправил не менее пяти запросов за интервал короче "
            "60 секунд. Запросы разных клиентов не складываются."
        )
        cvss = st.number_input(
            "Минимальная оценка CVSS для находки по CVE",
            min_value=0.0,
            max_value=10.0,
            value=base.cvss_min,
            step=0.1,
            help=(
                "Порог включительный: при 7,0 карточка с оценкой 7,0 "
                "попадёт в очередь, а карточка без оценки — нет."
            ),
        )
        st.caption(
            "Это отбор карточек из списка наблюдения. Попадание CVE "
            "в очередь не подтверждает наличие уязвимого ПО на узле."
        )

        st.subheader("4. Внешние запросы и уведомления")
        consent = True
        if mode == "live":
            consent = st.checkbox(
                "Разрешаю передать IPv4 в VirusTotal и список CVE в Vulners",
                key="api_consent",
            )
        telegram = st.checkbox(
            "Отправить сводку в Telegram при наличии срочных находок",
            value=False,
            help=(
                "Отдельный внешний запрос, в том числе при локальной "
                "проверке. Передаются только режим и суммарное число "
                "высоких и критических находок. Нужны настройки Telegram."
            ),
        )
        st.caption(
            "Параметры применяются после нажатия кнопки. "
            "Программа не блокирует адреса и не меняет настройки сети."
        )
        submit = st.form_submit_button("Выполнить анализ", type="primary")

    if submit:
        st.session_state.pop("last_result", None)
        try:
            if not consent:
                raise InputError("Для сетевого режима нужно явное разрешение.")
            if mode == "live" and not ip.strip():
                raise InputError("Введите разрешённый публичный IPv4 из журнала.")
            settings = replace(
                base,
                mode=mode,
                ip=ip.strip(),
                cvss_min=float(cvss),
                policy=Policy(int(dns), int(window), base.policy.malicious_count),
            )
            with TemporaryDirectory() as tmp:
                path = config.log
                label = path.name
                if source == "upload":
                    if upload is None:
                        raise InputError("Выберите файл журнала Suricata EVE.")
                    if upload.size > MAX_LOG_BYTES:
                        raise InputError("Максимальный размер журнала — 16 МиБ.")
                    path = Path(tmp) / "input.jsonl"
                    path.write_bytes(upload.getbuffer())
                    label = Path(upload.name).name
                elif source == "dataset":
                    path = Path(tmp) / "test_dataset.eve.jsonl"
                    build(path)
                    label = path.name
                    stream_id = "builtin:test_dataset"
                with st.spinner("Анализ событий и подготовка графиков…"):
                    result = MonitorService(assemble(config.output)).run(
                        path,
                        settings,
                        read_secrets(),
                        telegram=telegram,
                        display_name=label,
                        stream_id=stream_id,
                    )
            st.session_state["last_result"] = result
        except (ValueError, OSError) as exc:
            st.error(str(exc))

    if "last_result" in st.session_state:
        show_result(st.session_state["last_result"])


if __name__ == "__main__":
    main()
