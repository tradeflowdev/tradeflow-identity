"""로그인·갱신 API의 쿠키 전달, 인증 실패와 CSRF 검증 응답을 확인합니다."""

import importlib
from datetime import UTC, datetime, timedelta, timezone
from email.utils import format_datetime
from http.cookies import SimpleCookie
from types import SimpleNamespace
from unittest.mock import Mock

from fastapi.testclient import TestClient
from pydantic import SecretStr
import pytest

from tradeflow_identity import config


@pytest.fixture
def login_api(monkeypatch):
    """실제 DB 접속 없이 HTTP 입력 검증과 서비스 오류 변환을 검사합니다."""

    settings = SimpleNamespace(
        database_url=SecretStr("postgresql+psycopg://test:test@localhost/test"),
        access_token_expire_minutes=15,
        refresh_cookie_secure=False,
        trusted_origins=["http://testserver", "https://tradeflow.test"],
    )
    monkeypatch.setattr(config, "get_settings", lambda: settings)
    main = importlib.import_module("tradeflow_identity.main")
    routes = importlib.import_module("tradeflow_identity.routes")
    monkeypatch.setattr(routes, "get_settings", lambda: settings)
    services = importlib.import_module("tradeflow_identity.services")
    cookies = importlib.import_module("tradeflow_identity.cookies")
    csrf = importlib.import_module("tradeflow_identity.csrf")
    monkeypatch.setattr(cookies, "get_settings", lambda: settings)
    monkeypatch.setattr(csrf, "get_settings", lambda: settings)
    session = Mock()
    main.app.dependency_overrides[routes.get_db] = lambda: session
    handler = Mock()
    monkeypatch.setattr(routes, "login_user", handler)
    try:
        with TestClient(main.app) as client:
            client.headers["Origin"] = "http://testserver"
            yield client, handler, services, session
    finally:
        main.app.dependency_overrides.pop(routes.get_db, None)


def test_login_returns_access_token_and_prevents_caching(login_api):
    client, handler, services, session = login_api
    handler.return_value = services.TokenResult(
        user_id=42,
        access_token=SecretStr("test-access-token"),
        refresh_token=SecretStr("test-refresh-token"),
        refresh_token_expires_at=datetime.now(UTC) + timedelta(days=7),
    )
    response = client.post("/auth/login", json={"username": "TESTUSER", "password": "LoginTest123!"})
    assert response.status_code == 200
    assert response.json() == {
        "user_id": 42, "access_token": "test-access-token",
        "token_type": "bearer", "expires_in": 900,
    }
    assert response.headers["cache-control"] == "no-store"
    assert response.headers["pragma"] == "no-cache"
    cookie = SimpleCookie(response.headers["set-cookie"])["tradeflow_refresh"]
    assert cookie.value == "test-refresh-token"
    assert cookie["httponly"]
    assert not cookie["secure"]
    assert cookie["samesite"] == "lax"
    assert cookie["path"] == "/auth"
    assert not cookie["domain"]
    assert not cookie["max-age"]
    assert cookie["expires"] == format_datetime(handler.return_value.refresh_token_expires_at, usegmt=True)
    assert "test-refresh-token" not in response.text
    args = handler.call_args.args
    assert args[0] is session
    assert args[1].username == "testuser"


def test_https_cookie_is_secure_and_keeps_absolute_expiry(login_api, monkeypatch):
    client, handler, services, _ = login_api
    cookies = importlib.import_module("tradeflow_identity.cookies")
    monkeypatch.setattr(cookies, "get_settings", lambda: SimpleNamespace(refresh_cookie_secure=True))
    # Rotation에서도 이 헬퍼에 기존 만료 시각을 전달하면 남은 시간만 유지합니다.
    expires_at = datetime.now(timezone(timedelta(hours=9))) + timedelta(hours=2)
    handler.return_value = services.TokenResult(
        user_id=42, access_token=SecretStr("test-access-token"),
        refresh_token=SecretStr("test-refresh-token"), refresh_token_expires_at=expires_at,
    )
    response = client.post("/auth/login", json={"username": "testuser", "password": "LoginTest123!"})
    cookie = SimpleCookie(response.headers["set-cookie"])["tradeflow_refresh"]
    assert cookie["secure"] and cookie["httponly"]
    assert cookie["expires"] == format_datetime(expires_at.astimezone(UTC), usegmt=True)


def test_cookie_is_sent_to_auth_only_in_local_http(login_api):
    client, handler, services, _ = login_api
    handler.return_value = services.TokenResult(
        user_id=42, access_token=SecretStr("access"), refresh_token=SecretStr("refresh"),
        refresh_token_expires_at=datetime.now(UTC) + timedelta(days=7),
    )
    client.post("/auth/login", json={"username": "testuser", "password": "LoginTest123!"})
    assert "tradeflow_refresh=refresh" in client.build_request("POST", "/auth/refresh").headers["cookie"]
    assert "cookie" not in client.build_request("GET", "/health/live").headers


@pytest.mark.parametrize("origin", ["https://attacker.test", "null", "http://testserver.attacker.test"])
def test_login_rejects_untrusted_origin_before_authentication(login_api, origin):
    client, handler, _, _ = login_api
    response = client.post("/auth/login", headers={"Origin": origin}, json={"username": "testuser", "password": "LoginTest123!"})
    assert response.status_code == 403
    assert "set-cookie" not in response.headers
    handler.assert_not_called()


def test_login_invalid_credentials_returns_401(login_api):
    client, handler, services, _ = login_api
    message = "아이디 또는 비밀번호가 올바르지 않습니다."
    handler.side_effect = services.InvalidCredentialsError(message)
    response = client.post("/auth/login", json={"username": "testuser", "password": "Incorrect123!"})
    assert response.status_code == 401
    assert response.json() == {"detail": message}
    assert "set-cookie" not in response.headers
    assert "Incorrect123!" not in response.text


@pytest.mark.parametrize("payload", [
    {"username": "bad!", "password": "Sensitive123!"},
    {"username": "testuser", "password": "short"},
    {"username": "testuser", "password": "x" * 21},
    {"username": "testuser"},
    {"username": "testuser", "password": "Sensitive123!", "unexpected": "secret-extra"},
])
def test_login_validation_does_not_echo_inputs(login_api, payload):
    client, handler, _, _ = login_api
    response = client.post("/auth/login", json=payload)
    assert response.status_code == 422
    handler.assert_not_called()
    for item in response.json()["detail"]:
        assert set(item) == {"type", "loc", "msg"}
    assert "Sensitive123!" not in response.text
    assert "secret-extra" not in response.text
    assert "set-cookie" not in response.headers


@pytest.fixture
def refresh_api(login_api, monkeypatch):
    """공통 앱·세션 설정을 재사용하고 갱신 업무 함수만 대체합니다."""
    client, _, services, session = login_api
    handler = Mock(return_value=services.TokenResult(
        user_id=42, access_token=SecretStr("new-access"),
        refresh_token=SecretStr("new-refresh"),
        refresh_token_expires_at=datetime.now(UTC) + timedelta(hours=2),
    ))
    routes = importlib.import_module("tradeflow_identity.routes")
    monkeypatch.setattr(routes, "refresh_user_tokens", handler)
    client.headers["X-CSRF-Protection"] = "1"
    return client, handler, services, session


def test_refresh_reads_cookie_and_returns_new_tokens(refresh_api):
    client, handler, _, session = refresh_api
    client.cookies.set("tradeflow_refresh", "old-refresh", path="/auth")
    response = client.post("/auth/refresh")
    assert response.status_code == 200
    assert response.json() == {"user_id": 42, "access_token": "new-access", "token_type": "bearer", "expires_in": 900}
    handler.assert_called_once_with(session, "old-refresh")
    cookie = SimpleCookie(response.headers["set-cookie"])["tradeflow_refresh"]
    assert cookie.value == "new-refresh" and cookie["httponly"]
    assert cookie["path"] == "/auth" and cookie["samesite"] == "lax"
    assert cookie["expires"] == format_datetime(handler.return_value.refresh_token_expires_at, usegmt=True)
    assert response.headers["cache-control"] == "no-store"
    assert "new-refresh" not in response.text


@pytest.mark.parametrize("cookie", [None, "old-refresh"])
def test_invalid_refresh_does_not_overwrite_cookie(refresh_api, cookie):
    client, handler, services, _ = refresh_api
    handler.side_effect = services.InvalidRefreshTokenError("유효하지 않거나 만료된 Refresh Token입니다.")
    if cookie:
        client.cookies.set("tradeflow_refresh", cookie, path="/auth")
    response = client.post("/auth/refresh")
    assert response.status_code == 401
    assert "set-cookie" not in response.headers
    assert "old-refresh" not in response.text


@pytest.mark.parametrize("headers", [
    {},
    {"Origin": "https://tradeflow.test"},
    {"X-CSRF-Protection": "1"},
    {"Origin": "null", "X-CSRF-Protection": "1"},
    {"Origin": "https://tradeflow.test.attacker.test", "X-CSRF-Protection": "1"},
    {"Origin": "https://attacker.test", "Referer": "https://tradeflow.test/", "X-CSRF-Protection": "1"},
    {"Origin": "https://tradeflow.test", "X-CSRF-Protection": "wrong"},
    {"Referer": "https://[invalid", "X-CSRF-Protection": "1"},
])
def test_actual_refresh_route_checks_csrf_before_rotation(refresh_api, headers):
    """가짜 경로를 따로 만들지 않고 실제 API에서 공격·누락 요청을 차단하는지 확인합니다."""
    client, handler, _, _ = refresh_api
    client.headers.pop("Origin", None)
    client.headers.pop("X-CSRF-Protection", None)
    response = client.post("/auth/refresh", headers=headers)
    assert response.status_code == 403
    handler.assert_not_called()
    assert "set-cookie" not in response.headers


@pytest.mark.parametrize("source", [
    {"Origin": "https://tradeflow.test"},
    {"Referer": "https://tradeflow.test/some/page"},
])
def test_refresh_accepts_trusted_origin_or_referer(refresh_api, source):
    """허용된 출처와 Referer 대체 경로는 유지합니다."""
    client, handler, _, _ = refresh_api
    client.headers.pop("Origin", None)
    response = client.post("/auth/refresh", headers=source)
    assert response.status_code == 200
    handler.assert_called_once()


@pytest.fixture
def logout_api(login_api, monkeypatch):
    """로그아웃 HTTP 경계와 쿠키 삭제를 검증할 공통 설정입니다."""
    client, _, _, session = login_api
    handler = Mock()
    routes = importlib.import_module("tradeflow_identity.routes")
    monkeypatch.setattr(routes, "logout_user", handler)
    client.headers["X-CSRF-Protection"] = "1"
    return client, handler, session


@pytest.mark.parametrize("raw", [None, "old-refresh"])
def test_logout_returns_204_and_deletes_cookie(logout_api, raw):
    client, handler, session = logout_api
    if raw:
        client.cookies.set("tradeflow_refresh", raw, domain="testserver.local", path="/auth")
    response = client.post("/auth/logout")
    assert response.status_code == 204
    assert response.content == b""
    handler.assert_called_once_with(session, raw)
    cookie = SimpleCookie(response.headers["set-cookie"])["tradeflow_refresh"]
    assert cookie["max-age"] == "0"
    assert cookie["httponly"] and cookie["samesite"] == "lax"
    assert cookie["path"] == "/auth" and not cookie["domain"]
    assert "cookie" not in client.build_request("POST", "/auth/refresh").headers
    assert response.headers["cache-control"] == "no-store"


@pytest.mark.parametrize("problem", ["origin", "header"])
def test_logout_csrf_failure_does_not_revoke_or_clear_cookie(logout_api, problem):
    client, handler, _ = logout_api
    if problem == "origin":
        client.headers["Origin"] = "https://attacker.test"
    else:
        del client.headers["X-CSRF-Protection"]
    response = client.post("/auth/logout")
    assert response.status_code == 403
    handler.assert_not_called()
    assert "set-cookie" not in response.headers


def test_logout_db_failure_does_not_delete_cookie(logout_api):
    client, handler, _ = logout_api
    handler.side_effect = RuntimeError("test storage failure")
    with TestClient(client.app, raise_server_exceptions=False) as failing_client:
        response = failing_client.post("/auth/logout", headers={
            "Origin": "http://testserver", "X-CSRF-Protection": "1", "Cookie": "tradeflow_refresh=old-refresh",
        })
    assert response.status_code == 500
    assert "set-cookie" not in response.headers


def test_production_logout_cookie_keeps_secure_attribute(logout_api, monkeypatch):
    client, _, _ = logout_api
    cookies = importlib.import_module("tradeflow_identity.cookies")
    monkeypatch.setattr(cookies, "get_settings", lambda: SimpleNamespace(refresh_cookie_secure=True))
    response = client.post("/auth/logout")
    cookie = SimpleCookie(response.headers["set-cookie"])["tradeflow_refresh"]
    assert cookie["secure"] and cookie["httponly"] and cookie["max-age"] == "0"
