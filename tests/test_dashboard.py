"""Smoke tests for the Streamlit dashboard using AppTest."""

from pathlib import Path

import streamlit as st
from streamlit.testing.v1 import AppTest

from tests.test_analytics_and_ml import _seed_controlled_dataset
from alerts.alert_generator import AlertGenerator
from database.db_manager import DatabaseManager

APP_PATH = Path(__file__).resolve().parent.parent / "app.py"


def _run_all_pages(monkeypatch, tmp_path, populated: bool) -> None:
    db_file = tmp_path / ("populated_ui.db" if populated else "empty_ui.db")
    monkeypatch.setenv("NET_INTEL_DB_PATH", str(db_file))
    st.cache_resource.clear()

    if populated:
        db = DatabaseManager(db_path=db_file)
        _seed_controlled_dataset(db)
        AlertGenerator(db, cooldown_minutes=0).evaluate_and_persist(hours=24, score_threshold=0.45)

    at = AppTest.from_file(str(APP_PATH), default_timeout=20)
    at.run()
    assert not at.exception, f"Initial run raised: {at.exception}"

    nav_radio = at.sidebar.radio[0]
    for option in nav_radio.options:
        nav_radio.set_value(option).run()
        assert not at.exception, f"Page '{option}' (populated={populated}) raised: {at.exception}"


def test_streamlit_app_renders_empty_state(monkeypatch, tmp_path):
    """Ensure every page renders cleanly when the database has no records yet."""
    _run_all_pages(monkeypatch, tmp_path, populated=False)


def test_streamlit_app_renders_populated_state(monkeypatch, tmp_path):
    """Ensure every page renders charts and tables cleanly with traffic, apps, and alerts."""
    _run_all_pages(monkeypatch, tmp_path, populated=True)
