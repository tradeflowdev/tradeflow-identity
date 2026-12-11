"""내 정보 조회가 실제 JWT를 검증하고 공개할 회원 정보만 반환하는지 확인합니다."""

from datetime import UTC, datetime
import importlib
from unittest.mock import Mock
from uuid import uuid4

from fastapi import FastAPI
from fastapi.testclient import TestClient
import jwt
import pytest
from sqlalchemy.orm import Session

from tradeflow_identity import config, tokens


@pytest.fixture
def me_api(token_settings, monkeypatch):
    """토큰은 임시 RSA 키로 검증하고 회원 조회만 테스트 데이터로 대체합니다."""
    monkeypatch.setattr(config, "get_settings", lambda: token_settings)
    routes = importlib.import_module("tradeflow_identity.routes")
    models = importlib.import_module("tradeflow_identity.models")
    session = Mock(spec=Session)
    user = models.User(
        id=42, username="testuser", nickname="테스트회원",
        password_hash="must-not-be-returned", created_at=datetime(2026, 12, 1, tzinfo=UTC),
    )
    session.get.return_value = user
    app = FastAPI()
    app.include_router(routes.router)
    app.dependency_overrides[routes.get_db] = lambda: session
    with TestClient(app) as client:
        yield client, session, user, token_settings


def test_me_returns_only_authenticated_user(me_api):
    client, session, user, _ = me_api
    token = tokens.create_access_token(user.id)
    response = client.get("/auth/me?user_id=99", headers={"Authorization": f"Bearer {token}"})
    assert response.status_code == 200
    assert response.json() == {
        "id": 42, "username": "testuser", "nickname": "테스트회원",
        "created_at": "2026-12-01T00:00:00Z",
    }
    session.get.assert_called_once_with(type(user), 42)
    assert "must-not-be-returned" not in response.text
    assert token not in response.text
    assert response.headers["cache-control"] == "no-store"


@pytest.mark.parametrize("authorization", [None, "", "Basic abc", "Bearer", "Bearer not-a-token"])
def test_me_rejects_missing_or_bad_bearer_without_querying_db(me_api, authorization):
    client, session, _, _ = me_api
    headers = {} if authorization is None else {"Authorization": authorization}
    response = client.get("/auth/me", headers=headers)
    assert response.status_code == 401
    assert response.headers["www-authenticate"] == "Bearer"
    assert response.headers["cache-control"] == "no-store"
    session.get.assert_not_called()


@pytest.mark.parametrize("problem", ["expired", "issuer", "audience", "type", "unsigned", "signature"])
def test_me_rejects_invalid_jwt_before_querying_db(me_api, problem):
    client, session, _, settings = me_api
    now = int(datetime.now(UTC).timestamp())
    payload = {
        "sub": "42", "iat": now - 60, "exp": now + 900,
        "iss": settings.jwt_issuer, "aud": settings.jwt_audience,
        "jti": uuid4().hex, "token_type": "access",
    }
    if problem == "expired":
        payload["exp"] = now - 1
    elif problem == "issuer":
        payload["iss"] = "other-identity"
    elif problem == "audience":
        payload["aud"] = "other-api"
    elif problem == "type":
        payload["token_type"] = "refresh"
    if problem == "unsigned":
        token = jwt.encode(payload, "", algorithm="none")
    else:
        token = jwt.encode(payload, settings.jwt_private_key_path.read_bytes(), algorithm="RS256", headers={"typ": "at+jwt"})
        if problem == "signature":
            header, body, signature = token.split(".")
            changed = ("A" if signature[0] != "A" else "B") + signature[1:]
            token = ".".join([header, body, changed])
    response = client.get("/auth/me", headers={"Authorization": f"Bearer {token}"})
    assert response.status_code == 401
    assert token not in response.text
    session.get.assert_not_called()


def test_me_rejects_deleted_user(me_api):
    client, session, _, _ = me_api
    session.get.return_value = None
    response = client.get("/auth/me", headers={"Authorization": f"Bearer {tokens.create_access_token(42)}"})
    assert response.status_code == 401


def test_me_does_not_accept_refresh_cookie_as_authentication(me_api):
    client, session, _, _ = me_api
    client.cookies.set("tradeflow_refresh", tokens.create_refresh_token(), path="/auth")
    response = client.get("/auth/me")
    assert response.status_code == 401
    session.get.assert_not_called()


def test_me_exposes_bearer_authentication_in_swagger(me_api):
    client, _, _, _ = me_api
    schema = client.get("/openapi.json").json()
    assert schema["paths"]["/auth/me"]["get"]["security"] == [{"AccessToken": []}]
    assert schema["components"]["securitySchemes"]["AccessToken"]["scheme"] == "bearer"
