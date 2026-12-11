"""Refresh Token의 교체·절대 만료 유지와 실패 시 롤백을 확인합니다."""

from datetime import UTC, datetime, timedelta
import importlib
from types import SimpleNamespace
from unittest.mock import Mock

from pydantic import SecretStr
import pytest
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session

from tradeflow_identity import config, tokens


@pytest.fixture
def refresh_context(monkeypatch):
    """기존 토큰 기록과 세션을 준비하며 실제 DB 동시성은 PostgreSQL 테스트에서 확인합니다."""
    monkeypatch.setattr(config, "get_settings", lambda: SimpleNamespace(
        database_url=SecretStr("postgresql+psycopg://test:test@localhost/test"),
    ))
    services = importlib.import_module("tradeflow_identity.services")
    models = importlib.import_module("tradeflow_identity.models")
    raw = tokens.create_refresh_token()
    previous = models.RefreshToken(
        id=10, user_id=42, token_hash=tokens.hash_refresh_token(raw),
        expires_at=datetime.now(UTC) + timedelta(hours=2),
    )
    session = Mock(spec=Session)
    session.scalar.return_value = previous
    session.flush.side_effect = lambda: setattr(session.add.call_args.args[0], "id", 11)
    signer = Mock(return_value="test-access")
    monkeypatch.setattr(services, "create_access_token", signer)
    return services, session, previous, raw, signer


def test_rotation_keeps_original_expiry_and_links_replacement(refresh_context):
    services, session, previous, raw, signer = refresh_context
    expires_at = previous.expires_at
    result = services.refresh_user_tokens(session, raw)
    replacement = session.add.call_args.args[0]
    assert result.user_id == replacement.user_id == previous.user_id
    assert previous.revoked_at is not None
    assert previous.replaced_by_id == replacement.id == 11
    assert result.refresh_token_expires_at == replacement.expires_at == expires_at
    assert result.refresh_token.get_secret_value() != raw
    assert replacement.token_hash == tokens.hash_refresh_token(result.refresh_token.get_secret_value())
    assert replacement.revoked_at is None and replacement.replaced_by_id is None
    assert result.refresh_token.get_secret_value() not in repr(result)
    signer.assert_called_once_with(42)
    session.commit.assert_called_once()
    session.rollback.assert_not_called()


@pytest.mark.parametrize("state", ["missing", "expired", "revoked", "replaced"])
def test_unusable_token_does_not_create_replacement(refresh_context, state):
    services, session, previous, raw, signer = refresh_context
    if state == "missing":
        session.scalar.return_value = None
    elif state == "expired":
        previous.expires_at = datetime.now(UTC) - timedelta(seconds=1)
    elif state == "revoked":
        previous.revoked_at = datetime.now(UTC)
    else:
        previous.replaced_by_id = 11
    with pytest.raises(services.InvalidRefreshTokenError):
        services.refresh_user_tokens(session, raw)
    signer.assert_not_called()
    session.add.assert_not_called()
    session.commit.assert_not_called()
    session.rollback.assert_called_once()


@pytest.mark.parametrize("raw", [None, "", "short", "x" * 44, "!" * 43])
def test_bad_token_format_does_not_query_database(refresh_context, raw):
    services, session, _, _, _ = refresh_context
    with pytest.raises(services.InvalidRefreshTokenError):
        services.refresh_user_tokens(session, raw)
    session.scalar.assert_not_called()
    session.add.assert_not_called()


@pytest.mark.parametrize("stage", ["sign", "flush", "commit"])
def test_rotation_failure_rolls_back(refresh_context, stage):
    services, session, _, raw, signer = refresh_context
    error = SQLAlchemyError("test rotation failure")
    target = signer if stage == "sign" else getattr(session, stage)
    target.side_effect = error
    with pytest.raises(SQLAlchemyError) as caught:
        services.refresh_user_tokens(session, raw)
    assert caught.value is error
    session.rollback.assert_called_once()


def test_logout_revokes_token_and_repeated_request_preserves_time(refresh_context):
    services, session, previous, raw, _ = refresh_context
    services.logout_user(session, raw)
    revoked_at = previous.revoked_at
    assert revoked_at is not None
    services.logout_user(session, raw)
    assert previous.revoked_at == revoked_at
    assert session.commit.call_count == 2


def test_logout_follows_already_rotated_token(refresh_context):
    services, session, previous, raw, _ = refresh_context
    models = importlib.import_module("tradeflow_identity.models")
    previous.revoked_at = datetime.now(UTC)
    previous.replaced_by_id = 11
    replacement = models.RefreshToken(id=11, user_id=42, expires_at=previous.expires_at)
    session.scalar.side_effect = [previous, replacement]
    services.logout_user(session, raw)
    assert replacement.revoked_at is not None
    assert replacement.replaced_by_id is None
    session.commit.assert_called_once()


@pytest.mark.parametrize("raw", [None, "", "bad-cookie"])
def test_logout_without_usable_cookie_does_not_query(refresh_context, raw):
    services, session, _, _, _ = refresh_context
    services.logout_user(session, raw)
    session.scalar.assert_not_called()
    session.commit.assert_not_called()


def test_logout_unknown_token_succeeds(refresh_context):
    services, session, _, raw, _ = refresh_context
    session.scalar.return_value = None
    services.logout_user(session, raw)
    session.commit.assert_called_once()


def test_logout_storage_failure_rolls_back(refresh_context):
    services, session, _, raw, _ = refresh_context
    session.commit.side_effect = SQLAlchemyError("test logout failure")
    with pytest.raises(SQLAlchemyError):
        services.logout_user(session, raw)
    session.rollback.assert_called_once()
