import importlib

from app.config import get_settings


def test_api_key_read_from_mounted_file(tmp_path, monkeypatch):
    key_file = tmp_path / "api-key"
    key_file.write_text("from-file-key\n", encoding="utf-8")
    monkeypatch.setenv("BANK_API_KEY_FILE", str(key_file))
    monkeypatch.setenv("BANK_API_KEY", "ignored")
    get_settings.cache_clear()
    assert get_settings().api_key == "from-file-key"
    get_settings.cache_clear()


def test_docs_disabled_in_production(monkeypatch):
    import app.main

    monkeypatch.setenv("APP_ENV", "production")
    get_settings.cache_clear()
    prod = importlib.reload(app.main)
    assert prod.app.openapi_url is None and prod.app.docs_url is None
    monkeypatch.setenv("APP_ENV", "dev")
    get_settings.cache_clear()
    importlib.reload(app.main)
