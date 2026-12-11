"""JWT Access Token 처리와 무작위 Refresh Token 생성·해시·만료 계산을 담당합니다."""

from datetime import UTC, datetime, timedelta
from functools import lru_cache
from hashlib import sha256
import re
from secrets import token_urlsafe
from uuid import uuid4

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.rsa import RSAPrivateKey, RSAPublicKey
import jwt

from tradeflow_identity.config import get_settings


class InvalidAccessTokenError(Exception):
    """Access Token이 만료됐거나 서명·형식·사용 대상이 올바르지 않습니다."""


# Refresh Token은 JWT가 아닌 32바이트(256비트) 난수의 URL-safe 문자열입니다.
# 원문은 클라이언트에 전달할 때만 사용하고, DB에는 아래 함수로 계산한 해시만 저장합니다.
def create_refresh_token() -> str:
    """암호학적으로 안전한 난수를 43자리 URL-safe 문자열로 반환합니다."""

    return token_urlsafe(32)


def hash_refresh_token(token: str) -> str:
    """Refresh Token을 DB 저장·조회용 64자리 SHA-256 해시로 변환합니다."""

    # 빈 값은 거절하고 원문을 변경하지 않아 발급한 토큰과 동일한 값만 조회되게 합니다.
    if not token:
        raise ValueError("Refresh Token은 비어 있을 수 없습니다.")
    return sha256(token.encode("utf-8")).hexdigest()


def calculate_refresh_token_expires_at(logged_in_at: datetime) -> datetime:
    """최초 로그인 시각을 기준으로 절대 만료 시각을 UTC로 계산합니다."""

    # 시간대 없는 값은 서버 위치에 따라 해석이 달라질 수 있어 거절합니다.
    if logged_in_at.utcoffset() is None:
        raise ValueError("로그인 시각에는 시간대 정보가 필요합니다.")

    # 최초 로그인에서만 계산합니다. Rotation에서는 기존 expires_at을 그대로 복사합니다.
    return logged_in_at.astimezone(UTC) + timedelta(
        days=get_settings().refresh_token_expire_days
    )


@lru_cache(maxsize=1)
def _load_private_key() -> RSAPrivateKey:
    """PEM 개인키를 읽고 프로세스 안에서 재사용합니다."""

    # 키 원문은 출력하지 않고, RSA 2048비트 이상의 키인지 확인합니다.
    key = serialization.load_pem_private_key(
        get_settings().jwt_private_key_path.read_bytes(), password=None
    )
    if not isinstance(key, RSAPrivateKey) or key.key_size < 2048:
        raise ValueError("JWT 개인키는 2048비트 이상의 RSA 키여야 합니다.")
    return key


@lru_cache(maxsize=1)
def _load_public_key() -> RSAPublicKey:
    """PEM 공개키를 읽고 프로세스 안에서 재사용합니다."""

    # 검증에는 공개키만 사용합니다. 키 파일을 교체한 뒤에는 프로세스를 재시작합니다.
    key = serialization.load_pem_public_key(
        get_settings().jwt_public_key_path.read_bytes()
    )
    if not isinstance(key, RSAPublicKey) or key.key_size < 2048:
        raise ValueError("JWT 공개키는 2048비트 이상의 RSA 키여야 합니다.")
    return key


def create_access_token(user_id: int) -> str:
    """회원 ID와 설정된 유효기간으로 서명된 Access Token 문자열을 반환합니다."""

    # DB의 양수 회원 ID만 받고, 임의의 사용자 입력으로 토큰 내용을 구성하지 않습니다.
    if type(user_id) is not int or user_id <= 0:
        raise ValueError("회원 ID는 양의 정수여야 합니다.")

    settings = get_settings()
    now = datetime.now(UTC)
    payload = {
        # sub는 회원 ID, iat는 발급 시간, exp는 만료 시간입니다.
        "sub": str(user_id),
        "iat": now,
        "exp": now + timedelta(minutes=settings.access_token_expire_minutes),
        # iss는 발급자, aud는 사용 대상, jti는 토큰마다 다른 식별자입니다.
        "iss": settings.jwt_issuer,
        "aud": settings.jwt_audience,
        "jti": uuid4().hex,
        "token_type": "access",
    }

    # 회원 정보 중 비밀번호·해시는 담지 않고, 개인키로 서명합니다.
    return jwt.encode(
        payload,
        _load_private_key(),
        algorithm=settings.jwt_algorithm,
        headers={"typ": "at+jwt"},
    )


def verify_access_token(token: str) -> int:
    """Access Token을 검증하고, 성공하면 토큰의 회원 ID를 정수로 반환합니다."""

    settings = get_settings()
    public_key = _load_public_key()
    message = "유효하지 않거나 만료된 Access Token입니다."
    try:
        # 알고리즘은 토큰 헤더 대신 서버 설정으로 고정합니다.
        # 서명·만료·발급 시간·발급자·사용 대상을 검증하고 필수 항목 누락도 거절합니다.
        decoded = jwt.decode_complete(
            token,
            public_key,
            algorithms=[settings.jwt_algorithm],
            issuer=settings.jwt_issuer,
            audience=settings.jwt_audience,
            options={
                "require": ["sub", "iat", "exp", "iss", "aud", "jti", "token_type"],
                "strict_aud": True,
            },
        )
    except jwt.InvalidTokenError:
        raise InvalidAccessTokenError(message) from None

    # Refresh 등 다른 용도의 토큰과 잘못된 회원 ID·시간 형식을 추가로 거절합니다.
    payload = decoded["payload"]
    subject = payload["sub"]
    if (
        decoded["header"].get("typ") != "at+jwt"
        or payload["token_type"] != "access"
        or not isinstance(subject, str)
        or re.fullmatch(r"[1-9][0-9]*", subject) is None
        or type(payload["iat"]) is not int
        or type(payload["exp"]) is not int
        or payload["exp"] <= payload["iat"]
        or not payload["jti"]
    ):
        raise InvalidAccessTokenError(message)

    return int(subject)
