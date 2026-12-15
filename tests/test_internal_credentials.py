"""사용자 토큰·다른 호출자가 Trading 전용 키 조회에 접근하지 못하는지 검증합니다."""

import importlib
from types import SimpleNamespace
from unittest.mock import Mock

from fastapi import FastAPI
from fastapi.testclient import TestClient
from pydantic import SecretStr
import pytest


@pytest.fixture
def internal_api(token_settings, monkeypatch):
    from tradeflow_identity import config
    monkeypatch.setattr(config, "get_settings", lambda: token_settings)
    module = importlib.import_module("tradeflow_identity.internal_credentials")
    settings = SimpleNamespace(trading_service_token=SecretStr("test-trading-service-token"))
    monkeypatch.setattr(module, "get_settings", lambda: settings)
    loader = Mock(return_value=module.TradingCredentials(
        credential_id=7, user_id=42,
        access_key=SecretStr("test-internal-access"), secret_key=SecretStr("test-internal-secret"),
    ))
    monkeypatch.setattr(module, "load_trading_credentials", loader)
    app = FastAPI()
    app.include_router(module.router)
    with TestClient(app) as client:
        yield client, loader, settings


@pytest.mark.parametrize("headers", [{}, {"Authorization": "Bearer test-user-token"}, {"X-Service-Token": "wrong-token"}])
def test_caller_cannot_read_keys_without_service_authentication(internal_api, headers):
    client, loader, _ = internal_api
    response = client.get("/internal/credentials/upbit/42", headers=headers)
    assert response.status_code == 401
    assert "test-internal-secret" not in response.text
    assert response.headers["cache-control"] == "no-store"
    loader.assert_not_called()


def test_missing_service_configuration_never_opens_access(internal_api):
    client, loader, settings = internal_api
    settings.trading_service_token = None
    assert client.get("/internal/credentials/upbit/42").status_code == 503
    loader.assert_not_called()


def test_only_authenticated_internal_response_contains_keys(internal_api):
    client, loader, _ = internal_api
    response = client.get("/internal/credentials/upbit/42", headers={"X-Service-Token": "test-trading-service-token"})
    assert response.status_code == 200
    assert response.json() == {
        "credential_id": 7, "user_id": 42,
        "access_key": "test-internal-access", "secret_key": "test-internal-secret",
    }
    assert response.headers["cache-control"] == "no-store"
    loader.assert_called_once_with(42)
    assert "test-internal-secret" not in repr(loader.return_value)
    assert not client.get("/openapi.json").json()["paths"]
