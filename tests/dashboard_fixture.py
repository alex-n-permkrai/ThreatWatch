"""Точка входа панели для AppTest: без patch и без сети."""

from dataclasses import replace
from pathlib import Path

import streamlit as st

from composition import build_dependencies
from configuration import read_config
from dashboard import main
from service import ROOT


def forbidden(*args, **kwargs):
    raise AssertionError("Неожиданный сетевой запрос панели")


def config():
    return replace(
        read_config(ROOT / "config.example.json"),
        output=Path(st.session_state["test_output"]),
    )


main(config, lambda out: build_dependencies(out, request=forbidden))
