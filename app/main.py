"""SecureBank Transfer API.

A deliberately small service so the focus stays on the pipeline, but it
follows bank-style secure coding rules:
  * API-key auth (constant-time compare), key read from the environment
  * strict input validation, Decimal money, per-transaction limit
  * idempotency key so a retried request never moves money twice
  * account numbers masked in every response and log line
  * security headers on every response
  * structured audit log for every money movement
"""

import json
import logging
import threading
import uuid
from decimal import Decimal

from fastapi import Depends, FastAPI, Header, HTTPException, Request, status

from app import __version__
from app.config import get_settings
from app.models import BalanceResponse, TransferRequest, TransferResponse
from app.security import SECURITY_HEADERS, mask_account, require_api_key

logging.basicConfig(level=logging.INFO, format="%(message)s")
audit_log = logging.getLogger("audit")

# API docs are useful in dev/test (and DAST reads /openapi.json), but a bank
# does not publish its API map in production.
_docs_enabled = get_settings().environment != "production"
app = FastAPI(
    title="SecureBank Transfer API",
    version=__version__,
    docs_url="/docs" if _docs_enabled else None,
    redoc_url=None,
    openapi_url="/openapi.json" if _docs_enabled else None,
)

# In-memory store for the demo. A real service uses a database with
# row-level locking; the lock here plays that role.
_lock = threading.Lock()
_balances: dict[str, Decimal] = {
    "1000000001": Decimal("500000.00"),
    "1000000002": Decimal("25000.00"),
    "1000000003": Decimal("0.00"),
}
_processed: dict[str, TransferResponse] = {}


def _log_safe(value: object) -> str:
    """Strip CR/LF so user-supplied data cannot forge extra audit-log lines
    (log injection, CWE-117). Found by CodeQL rule py/log-injection."""
    return str(value).replace("\r", "").replace("\n", "")


@app.middleware("http")
async def add_security_headers(request: Request, call_next):
    response = await call_next(request)
    response.headers.update(SECURITY_HEADERS)
    return response


@app.get("/health")
def health() -> dict:
    return {"status": "UP", "version": __version__}


@app.get("/accounts/{account}/balance", response_model=BalanceResponse, dependencies=[Depends(require_api_key)])
def get_balance(account: str) -> BalanceResponse:
    if account not in _balances:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Account not found")
    return BalanceResponse(account=mask_account(account), balance=_balances[account])


@app.post(
    "/transfers",
    response_model=TransferResponse,
    status_code=status.HTTP_201_CREATED,
    dependencies=[Depends(require_api_key)],
)
def create_transfer(
    body: TransferRequest,
    idempotency_key: str = Header(min_length=8, max_length=64, pattern=r"^[A-Za-z0-9\-]+$"),
) -> TransferResponse:
    settings = get_settings()

    if body.from_account == body.to_account:
        raise HTTPException(status_code=422, detail="Source and destination accounts must differ")
    if body.amount > settings.max_transfer_amount:
        raise HTTPException(status_code=422, detail="Amount exceeds per-transaction limit")

    with _lock:
        # Same idempotency key -> return the original result, never debit twice
        if idempotency_key in _processed:
            return _processed[idempotency_key]

        if body.from_account not in _balances or body.to_account not in _balances:
            raise HTTPException(status_code=404, detail="Account not found")
        if _balances[body.from_account] < body.amount:
            raise HTTPException(status_code=422, detail="Insufficient funds")

        _balances[body.from_account] -= body.amount
        _balances[body.to_account] += body.amount

        result = TransferResponse(
            transaction_id=str(uuid.uuid4()),
            status="COMPLETED",
            from_account=mask_account(body.from_account),
            to_account=mask_account(body.to_account),
            amount=body.amount,
        )
        _processed[idempotency_key] = result

    audit_log.info(
        json.dumps(
            {
                "event": "TRANSFER_COMPLETED",
                "transaction_id": result.transaction_id,
                "from": _log_safe(result.from_account),
                "to": _log_safe(result.to_account),
                "amount": _log_safe(body.amount),
                "env": settings.environment,
            }
        )
    )
    return result
