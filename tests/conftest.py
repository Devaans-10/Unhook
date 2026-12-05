"""Shared pytest fixtures for Fraud Shield tests."""

from __future__ import annotations

from pathlib import Path
from typing import Iterator

import pytest
from fastapi.testclient import TestClient

from app.config import Settings
from app.main import create_app


@pytest.fixture()
def client(tmp_path: Path) -> Iterator[TestClient]:
    """Provide a TestClient backed by an isolated temporary SQLite database."""
    db_file = tmp_path / "test_fraud_shield.db"
    test_settings = Settings(
        gemini_api_key="",
        gemini_model="gemini-2.5-flash",
        database_path=str(db_file),
    )
    app = create_app(custom_settings=test_settings)
    with TestClient(app) as test_client:
        yield test_client


@pytest.fixture()
def gemini_client(tmp_path: Path) -> Iterator[TestClient]:
    """Provide a TestClient with a configured Gemini key for mocking SDK calls."""
    db_file = tmp_path / "test_fraud_shield_gemini.db"
    test_settings = Settings(
        gemini_api_key="test-fake-api-key",
        gemini_model="gemini-2.5-flash",
        database_path=str(db_file),
    )
    app = create_app(custom_settings=test_settings)
    with TestClient(app) as test_client:
        yield test_client
