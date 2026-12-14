"""Configuration is read from the environment only - never hard-coded.

In a bank the API key comes from HashiCorp Vault / AWS Secrets Manager and is
mounted into the pod as a read-only FILE (External Secrets Operator / CSI
driver). BANK_API_KEY_FILE points to that file; BANK_API_KEY is the fallback
used for local runs and CI.
"""

import os
from decimal import Decimal
from functools import lru_cache
from pathlib import Path


def _read_api_key() -> str:
    key_file = os.environ.get("BANK_API_KEY_FILE")
    if key_file:
        return Path(key_file).read_text(encoding="utf-8").strip()
    return os.environ.get("BANK_API_KEY", "")


class Settings:
    def __init__(self) -> None:
        self.api_key: str = _read_api_key()
        # Per-transaction limit (in rupees) - a typical business control
        self.max_transfer_amount: Decimal = Decimal(os.environ.get("MAX_TRANSFER_AMOUNT", "200000"))
        self.environment: str = os.environ.get("APP_ENV", "dev")


@lru_cache
def get_settings() -> Settings:
    return Settings()
