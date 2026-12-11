"""Refresh Token 원문은 JSON 대신 인증 경로 전용 HttpOnly 쿠키에 전달합니다."""

from datetime import UTC, datetime

from fastapi import Response
from pydantic import SecretStr

from tradeflow_identity.config import get_settings


REFRESH_COOKIE_NAME = "tradeflow_refresh"
REFRESH_COOKIE_PATH = "/auth"


def set_refresh_cookie(response: Response, token: SecretStr, expires_at: datetime) -> None:
    """DB의 절대 만료 시각을 그대로 사용해 Rotation 때도 수명을 늘리지 않습니다."""

    # Domain을 지정하지 않아 발급한 호스트에만 전송합니다. Secure는 환경에서 결정합니다.
    # Max-Age를 매번 7일로 재설정하지 않고 최초 expires_at만 사용합니다.
    # DB 드라이버의 시간대 객체도 HTTP 날짜 헤더가 요구하는 UTC 객체로 정규화합니다.
    response.set_cookie(
        key=REFRESH_COOKIE_NAME,
        value=token.get_secret_value(),
        httponly=True,
        secure=get_settings().refresh_cookie_secure,
        samesite="lax",
        path=REFRESH_COOKIE_PATH,
        expires=expires_at.astimezone(UTC),
    )


def clear_refresh_cookie(response: Response) -> None:
    """발급할 때와 동일한 이름·경로·호스트 범위의 쿠키를 삭제합니다."""

    # 브라우저가 같은 쿠키로 인식하도록 발급 시의 Path와 보안 속성을 유지합니다.
    response.delete_cookie(
        key=REFRESH_COOKIE_NAME,
        path=REFRESH_COOKIE_PATH,
        httponly=True,
        secure=get_settings().refresh_cookie_secure,
        samesite="lax",
    )
