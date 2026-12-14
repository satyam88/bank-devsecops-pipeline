import pytest
from fastapi.testclient import TestClient

from app.config import get_settings

TEST_KEY = "unit-test-key-not-a-secret"


@pytest.fixture
def client(monkeypatch):
    monkeypatch.setenv("BANK_API_KEY", TEST_KEY)
    monkeypatch.setenv("MAX_TRANSFER_AMOUNT", "200000")
    get_settings.cache_clear()
    from app.main import app

    yield TestClient(app)
    get_settings.cache_clear()


@pytest.fixture
def auth():
    return {"X-API-Key": TEST_KEY}
