"""로그인 성공 시 해시 저장과 실패 시 토큰 미저장·트랜잭션 정리를 검증합니다."""

from datetime import UTC, datetime, timedelta
import importlib
from types import SimpleNamespace
from unittest.mock import Mock

from pydantic import SecretStr
import pytest
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session

from tradeflow_identity import config, tokens
from tradeflow_identity.schemas import LoginRequest
from tradeflow_identity.security import hash_password


@pytest.fixture
def login_context(monkeypatch):
    """실제 DB·PEM·.env를 사용하지 않고 세션과 JWT 발급 경계만 대체합니다."""

    settings = SimpleNamespace(
        database_url=SecretStr("postgresql+psycopg://test:test@localhost/test"),
        refresh_token_expire_days=7,
    )
    monkeypatch.setattr(config, "get_settings", lambda: settings)
    monkeypatch.setattr(tokens, "get_settings", lambda: settings)
    services = importlib.import_module("tradeflow_identity.services")
    models = importlib.import_module("tradeflow_identity.models")
    session = Mock(spec=Session)
    session.scalar.return_value = models.User(
        id=42, username="testuser", nickname="테스트회원",
        password_hash=hash_password("LoginTest123!"),
    )
    # JWT 서명 자체는 test_tokens.py에서 실제 RSA 키로 별도 검증합니다.
    signer = Mock(return_value="test-access-token")
    monkeypatch.setattr(services, "create_access_token", signer)
    return services, session, signer


def login_request(password="LoginTest123!"):
    return LoginRequest(username="TESTUSER", password=password)


def test_login_stores_only_refresh_hash_with_fixed_expiry(login_context):
    services, session, signer = login_context
    before = datetime.now(UTC)
    result = services.login_user(session, login_request())
    after = datetime.now(UTC)

    record = session.add.call_args.args[0]
    raw = result.refresh_token.get_secret_value()
    assert record.user_id == result.user_id == 42
    assert record.token_hash == tokens.hash_refresh_token(raw)
    assert record.token_hash != raw
    assert len(record.token_hash) == 64
    assert record.expires_at == result.refresh_token_expires_at
    assert before + timedelta(days=7) <= record.expires_at <= after + timedelta(days=7)
    assert record.revoked_at is None
    assert record.replaced_by_id is None
    assert raw not in repr(result)
    assert "test-access-token" not in repr(result)
    signer.assert_called_once_with(42)
    session.commit.assert_called_once()
    session.rollback.assert_not_called()


@pytest.mark.parametrize("missing_user", [False, True])
def test_bad_credentials_do_not_issue_or_store_tokens(login_context, missing_user):
    services, session, signer = login_context
    if missing_user:
        session.scalar.return_value = None
    with pytest.raises(services.InvalidCredentialsError):
        services.login_user(session, login_request("Incorrect123!"))
    signer.assert_not_called()
    session.add.assert_not_called()
    session.commit.assert_not_called()
    session.rollback.assert_called_once()


def test_failed_commit_rolls_back_and_does_not_return_tokens(login_context):
    services, session, _ = login_context
    error = SQLAlchemyError("test storage failure")
    session.commit.side_effect = error
    with pytest.raises(SQLAlchemyError) as caught:
        services.login_user(session, login_request())
    assert caught.value is error
    session.rollback.assert_called_once()


def test_failed_signing_does_not_store_refresh_token(login_context):
    services, session, signer = login_context
    signer.side_effect = ValueError("test signing failure")
    with pytest.raises(ValueError):
        services.login_user(session, login_request())
    session.add.assert_not_called()
    session.commit.assert_not_called()
    session.rollback.assert_called_once()
