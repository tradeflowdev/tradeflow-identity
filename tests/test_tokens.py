"""Access Token 검증과 Refresh Token의 난수·해시·절대 만료 정책을 검증합니다."""

import base64
from datetime import UTC, datetime, timedelta, timezone
import json
from uuid import uuid4

from cryptography.hazmat.primitives.asymmetric import rsa
import jwt
import pytest

from tradeflow_identity.config import Settings
from tradeflow_identity import tokens


# 난수 토큰의 길이·문자 범위와 저장할 해시가 알려진 SHA-256 결과와 일치하는지 검사합니다.
def test_create_refresh_token():
    first = tokens.create_refresh_token()
    second = tokens.create_refresh_token()
    assert first != second
    assert len(first) == 43
    assert all(char in "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_-" for char in first)


def test_hash_refresh_token():
    assert tokens.hash_refresh_token("abc") == (
        "ba7816bf8f01cfea414140de5dae2223"
        "b00361a396177a9cb410ff61f20015ad"
    )
    assert tokens.hash_refresh_token("abc") != tokens.hash_refresh_token("ABC")
    assert tokens.hash_refresh_token("abc") != tokens.hash_refresh_token("abc ")
    with pytest.raises(ValueError):
        tokens.hash_refresh_token("")


# 현재 시간이 아니라 전달한 최초 로그인 시각에 정확히 7일을 더하는지 확인합니다.
def test_refresh_expiry_is_based_on_initial_login(token_settings):
    logged_in_at = datetime(2026, 12, 1, 12, 30, tzinfo=timezone(timedelta(hours=9)))
    expires_at = tokens.calculate_refresh_token_expires_at(logged_in_at)
    assert expires_at == datetime(2026, 12, 8, 3, 30, tzinfo=UTC)
    assert expires_at.tzinfo is UTC


def test_refresh_expiry_uses_configured_duration(token_settings):
    token_settings.refresh_token_expire_days = 3
    logged_in_at = datetime(2026, 12, 1, tzinfo=UTC)
    assert tokens.calculate_refresh_token_expires_at(logged_in_at) == logged_in_at + timedelta(days=3)


def test_refresh_expiry_rejects_time_without_timezone():
    with pytest.raises(ValueError, match="시간대"):
        tokens.calculate_refresh_token_expires_at(datetime(2026, 12, 1))



def _signed_token(settings, changes=None, missing=None, typ="at+jwt", key=None):
    """검증할 잘못된 토큰을 실제 발급 함수와 별도로 만듭니다."""

    now = int(datetime.now(UTC).timestamp())
    payload = {
        "sub": "42",
        "iat": now,
        "exp": now + 900,
        "iss": settings.jwt_issuer,
        "aud": settings.jwt_audience,
        "jti": uuid4().hex,
        "token_type": "access",
    }
    payload.update(changes or {})
    if missing:
        payload.pop(missing)
    return jwt.encode(
        payload,
        key if key is not None else settings.jwt_private_key_path.read_bytes(),
        algorithm="RS256",
        headers={"typ": typ},
    )


def test_issue_and_verify_access_token(token_settings):
    token = tokens.create_access_token(42)
    assert tokens.verify_access_token(token) == 42

    # 공개키로 별도 검증하여 유효기간과 공개할 정보도 확인합니다.
    payload = jwt.decode(
        token,
        token_settings.jwt_public_key_path.read_bytes(),
        algorithms=["RS256"],
        issuer="test-identity",
        audience="test-api",
    )
    assert payload["exp"] - payload["iat"] == 900
    assert payload["token_type"] == "access"
    assert set(payload) == {"sub", "iat", "exp", "iss", "aud", "jti", "token_type"}
    second = tokens.create_access_token(42)
    assert token != second


@pytest.mark.parametrize("user_id", [0, -1, True, "42"])
def test_reject_invalid_user_id(token_settings, user_id):
    with pytest.raises(ValueError):
        tokens.create_access_token(user_id)


@pytest.mark.parametrize(
    "changes",
    [
        {"iss": "other-identity"},
        {"aud": "other-api"},
        {"token_type": "refresh"},
        {"sub": "0"},
        {"sub": "-1"},
        {"sub": "abc"},
        {"sub": 42},
        {"jti": ""},
        {"iat": "1"},
    ],
)
def test_reject_invalid_claims(token_settings, changes):
    with pytest.raises(tokens.InvalidAccessTokenError):
        tokens.verify_access_token(_signed_token(token_settings, changes))


@pytest.mark.parametrize("claim", ["sub", "iat", "exp", "iss", "aud", "jti", "token_type"])
def test_reject_missing_claims(token_settings, claim):
    with pytest.raises(tokens.InvalidAccessTokenError):
        tokens.verify_access_token(_signed_token(token_settings, missing=claim))


def test_reject_expired_and_future_tokens(token_settings):
    now = int(datetime.now(UTC).timestamp())
    for changes in [
        {"iat": now - 1000, "exp": now - 1},
        {"iat": now + 3600, "exp": now + 4500},
    ]:
        with pytest.raises(tokens.InvalidAccessTokenError):
            tokens.verify_access_token(_signed_token(token_settings, changes))


def test_reject_tampered_payload(token_settings):
    token = tokens.create_access_token(42)
    header, payload, signature = token.split(".")
    values = json.loads(base64.urlsafe_b64decode(payload + "=" * (-len(payload) % 4)))
    values["sub"] = "99"
    modified = base64.urlsafe_b64encode(json.dumps(values).encode()).rstrip(b"=").decode()
    with pytest.raises(tokens.InvalidAccessTokenError):
        tokens.verify_access_token(".".join([header, modified, signature]))


def test_reject_wrong_signature_type_and_algorithm(token_settings):
    other_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    invalid_tokens = [
        _signed_token(token_settings, key=other_key),
        _signed_token(token_settings, typ="JWT"),
        jwt.encode({"sub": "42"}, "test-only-" * 8, algorithm="HS256"),
        jwt.encode({"sub": "42"}, "", algorithm="none"),
        "not-a-token",
    ]
    for token in invalid_tokens:
        with pytest.raises(tokens.InvalidAccessTokenError) as error:
            tokens.verify_access_token(token)
        assert token not in str(error.value)


# 운영 설정이 로컬 HTTP 허용값을 잘못 이어받지 않는지 확인합니다.
def test_production_settings_require_https_origins(token_settings):
    from pydantic import ValidationError

    values = token_settings.model_dump()
    values["environment"] = "production"
    for origins in [[], ["http://localhost:5173"], ["https://*.tradeflow.test"], ["https://tradeflow.test/path"]]:
        with pytest.raises(ValidationError):
            Settings(_env_file=None, **{**values, "trusted_origins": origins})
    production = Settings(_env_file=None, **{**values, "trusted_origins": ["https://tradeflow.test"]})
    assert production.refresh_cookie_secure is True
    assert token_settings.refresh_cookie_secure is False
