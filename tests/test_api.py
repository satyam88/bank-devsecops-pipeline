import uuid
from decimal import Decimal

from app.security import mask_account


def _transfer(client, auth, amount="100.00", src="1000000001", dst="1000000002", key=None):
    headers = {**auth, "Idempotency-Key": key or uuid.uuid4().hex}
    return client.post(
        "/transfers",
        json={"from_account": src, "to_account": dst, "amount": amount, "remarks": "rent"},
        headers=headers,
    )


def test_health_is_public(client):
    r = client.get("/health")
    assert r.status_code == 200
    assert r.json()["status"] == "UP"


def test_security_headers_present(client):
    r = client.get("/health")
    assert r.headers["X-Frame-Options"] == "DENY"
    assert r.headers["X-Content-Type-Options"] == "nosniff"
    assert "max-age" in r.headers["Strict-Transport-Security"]


def test_balance_requires_api_key(client):
    assert client.get("/accounts/1000000001/balance").status_code == 401
    assert client.get("/accounts/1000000001/balance", headers={"X-API-Key": "wrong"}).status_code == 401


def test_balance_masks_account(client, auth):
    r = client.get("/accounts/1000000001/balance", headers=auth)
    assert r.status_code == 200
    assert r.json()["account"] == "******0001"


def test_balance_unknown_account(client, auth):
    assert client.get("/accounts/9999999999/balance", headers=auth).status_code == 404


def test_transfer_success_and_masked(client, auth):
    r = _transfer(client, auth)
    assert r.status_code == 201
    body = r.json()
    assert body["status"] == "COMPLETED"
    assert body["from_account"].endswith("0001") and body["from_account"].startswith("*")
    assert Decimal(body["amount"]) == Decimal("100.00")


def test_idempotency_does_not_debit_twice(client, auth):
    before = Decimal(client.get("/accounts/1000000001/balance", headers=auth).json()["balance"])
    key = uuid.uuid4().hex
    first = _transfer(client, auth, amount="50.00", key=key)
    second = _transfer(client, auth, amount="50.00", key=key)
    after = Decimal(client.get("/accounts/1000000001/balance", headers=auth).json()["balance"])
    assert first.json()["transaction_id"] == second.json()["transaction_id"]
    assert before - after == Decimal("50.00")


def test_transfer_over_limit_rejected(client, auth):
    assert _transfer(client, auth, amount="200000.01").status_code == 422


def test_negative_and_zero_amount_rejected(client, auth):
    assert _transfer(client, auth, amount="-10").status_code == 422
    assert _transfer(client, auth, amount="0").status_code == 422


def test_insufficient_funds(client, auth):
    assert _transfer(client, auth, amount="10.00", src="1000000003").status_code == 422


def test_same_account_rejected(client, auth):
    assert _transfer(client, auth, src="1000000001", dst="1000000001").status_code == 422


def test_unknown_destination(client, auth):
    assert _transfer(client, auth, dst="1234567890").status_code == 404


def test_injection_in_remarks_rejected(client, auth):
    r = client.post(
        "/transfers",
        json={
            "from_account": "1000000001",
            "to_account": "1000000002",
            "amount": "1.00",
            "remarks": "'; DROP TABLE accounts;--",
        },
        headers={**auth, "Idempotency-Key": uuid.uuid4().hex},
    )
    assert r.status_code == 422


def test_extra_fields_rejected(client, auth):
    r = client.post(
        "/transfers",
        json={"from_account": "1000000001", "to_account": "1000000002", "amount": "1.00", "is_admin": True},
        headers={**auth, "Idempotency-Key": uuid.uuid4().hex},
    )
    assert r.status_code == 422


def test_missing_idempotency_key_rejected(client, auth):
    r = client.post(
        "/transfers",
        json={"from_account": "1000000001", "to_account": "1000000002", "amount": "1.00"},
        headers=auth,
    )
    assert r.status_code == 422


def test_mask_short_values():
    assert mask_account("123") == "***"
    assert mask_account("1234567890") == "******7890"


def test_log_safe_strips_newlines():
    from app.main import _log_safe

    assert _log_safe("1000\r\nFAKE_EVENT") == "1000FAKE_EVENT"
