"""Request / response models. Strict validation is the first line of defence."""

from decimal import Decimal

from pydantic import BaseModel, ConfigDict, Field

ACCOUNT_PATTERN = r"^[0-9]{10,16}$"


class TransferRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")  # unknown fields are rejected

    from_account: str = Field(pattern=ACCOUNT_PATTERN)
    to_account: str = Field(pattern=ACCOUNT_PATTERN)
    # Money is always Decimal - never float (0.1 + 0.2 != 0.3)
    amount: Decimal = Field(gt=0, max_digits=12, decimal_places=2)
    remarks: str = Field(default="", max_length=140, pattern=r"^[A-Za-z0-9 .,\-]*$")


class TransferResponse(BaseModel):
    transaction_id: str
    status: str
    from_account: str
    to_account: str
    amount: Decimal


class BalanceResponse(BaseModel):
    account: str
    balance: Decimal
    currency: str = "INR"
