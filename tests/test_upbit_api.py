"""키 등록 API의 실제 인증·입력·Upbit 오류 경계와 원문 미노출을 검증합니다."""

from datetime import datetime, timedelta, timezone
import importlib
from unittest.mock import Mock

from fastapi import FastAPI
from fastapi.testclient import TestClient
import httpx
import pytest


@pytest.fixture
def upbit_api(token_settings, monkeypatch):
    from tradeflow_identity import config, csrf
    monkeypatch.setattr(config, "get_settings", lambda: token_settings)
    monkeypatch.setattr(csrf, "get_settings", lambda: token_settings)
    token_settings.trusted_origins = ["http://testserver"]
    routes = importlib.import_module("tradeflow_identity.upbit_routes")
    from tradeflow_identity.exchange_schemas import UpbitConnectionStatus
    from tradeflow_identity.upbit_client import UpbitClient
    requests = []
    def handler(request):
        requests.append(request)
        return httpx.Response(200, json=[{
            "access_key": "private-access-marker",
            "expire_at": (datetime.now(timezone.utc) + timedelta(days=1)).isoformat(),
        }] if request.url.path == "/v1/api_keys" else [])
    monkeypatch.setattr(routes, "UpbitClient", lambda: UpbitClient(transport=httpx.MockTransport(handler)))
    read = Mock(return_value=UpbitConnectionStatus(connected=False))
    store = Mock(return_value=UpbitConnectionStatus(
        connected=True, verified_at=datetime.now(timezone.utc),
        disconnect_reason=routes.DISCONNECT_UNAVAILABLE,
    ))
    monkeypatch.setattr(routes, "read_connection", read)
    monkeypatch.setattr(routes, "store_connection", store)
    app = FastAPI()
    app.include_router(routes.router)
    app.dependency_overrides[routes.current_user_id] = lambda: 42
    with TestClient(app) as client:
        client.headers.update({"Origin": "http://testserver", "X-CSRF-Protection": "1"})
        yield client, app, routes, read, store, requests


INPUT = {"access_key": "private-access-marker", "secret_key": "private-secret-marker-" * 8}


def test_register_uses_authenticated_member_and_never_returns_keys(upbit_api):
    client, _, _, _, store, requests = upbit_api
    response = client.post("/auth/upbit/register", json=INPUT)
    assert response.status_code == 201
    assert response.json()["connected"] is True
    assert response.headers["cache-control"] == "no-store"
    assert [r.url.path for r in requests] == ["/v1/api_keys", "/v1/accounts", "/v1/orders/open"]
    assert all(r.method == "GET" for r in requests)
    assert store.call_args.args[0] == 42
    assert store.call_args.args[1].secret_key.get_secret_value() == INPUT["secret_key"]
    assert "private-access-marker" not in response.text
    assert "private-secret-marker" not in response.text


@pytest.mark.parametrize("path,method", [("/auth/upbit", "get"), ("/auth/upbit/register", "post"), ("/auth/upbit/disconnect", "post")])
def test_upbit_requires_bearer_login(upbit_api, path, method):
    client, app, routes, read, store, requests = upbit_api
    app.dependency_overrides.pop(routes.current_user_id)
    response = getattr(client, method)(path, **({"json": INPUT} if path.endswith("register") else {}))
    assert response.status_code == 401
    read.assert_not_called()
    store.assert_not_called()
    assert not requests


@pytest.mark.parametrize("problem", ["origin", "csrf"])
def test_upbit_register_rejects_csrf_before_external_or_storage_work(upbit_api, problem):
    client, _, _, read, store, requests = upbit_api
    if problem == "origin":
        client.headers["Origin"] = "https://attacker.test"
    else:
        client.headers.pop("X-CSRF-Protection")
    response = client.post("/auth/upbit/register", json=INPUT)
    assert response.status_code == 403
    read.assert_not_called()
    store.assert_not_called()
    assert not requests


def test_upbit_validation_does_not_echo_key_or_allow_user_selection(upbit_api):
    client, _, _, _, store, requests = upbit_api
    response = client.post("/auth/upbit/register", json=INPUT | {"user_id": 99})
    assert response.status_code == 422
    assert "private-access-marker" not in response.text
    assert "private-secret-marker" not in response.text
    assert all(set(item) == {"type", "loc", "msg"} for item in response.json()["detail"])
    store.assert_not_called()
    assert not requests


def test_existing_connection_is_not_overwritten_and_disconnect_is_blocked(upbit_api):
    client, _, routes, read, store, requests = upbit_api
    read.return_value = store.return_value
    assert client.post("/auth/upbit/register", json=INPUT).status_code == 409
    response = client.post("/auth/upbit/disconnect")
    assert response.status_code == 503
    assert response.json()["detail"] == routes.DISCONNECT_UNAVAILABLE
    assert response.headers["cache-control"] == "no-store"
    store.assert_not_called()
    assert not requests


@pytest.mark.parametrize("kind,status", [("authentication", 422), ("network", 503)])
def test_failed_verification_never_saves_key(upbit_api, monkeypatch, kind, status):
    client, _, routes, _, store, _ = upbit_api
    from tradeflow_identity.upbit_client import UpbitClientError
    async def fail(*args):
        raise UpbitClientError(kind, "검증 실패")
    monkeypatch.setattr(routes, "validate_upbit_read_permissions", fail)
    response = client.post("/auth/upbit/register", json=INPUT)
    assert response.status_code == status
    store.assert_not_called()
