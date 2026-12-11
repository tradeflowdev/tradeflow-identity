"""쿠키를 사용하는 인증 요청의 출처와 Refresh 전용 헤더를 검증합니다."""
"""tradeflow 로그인 후 악성 웹사이트 접속하면 Cookie가 자동으로 전송되는 방식을 이용한 공격방식: CSRF = Cross-Site Request Forgery"""

from urllib.parse import urlsplit
from typing import Annotated

from fastapi import Depends, Header, HTTPException, Request, status

from tradeflow_identity.config import get_settings


def require_trusted_origin(request: Request) -> None:
    """Origin을 우선 검사하고, 없으면 Referer 출처를 검사합니다. 둘 다 없으면 거절합니다."""

    origin = request.headers.get("origin")
    if origin is None:
        referer = request.headers.get("referer", "")
        try:
            parts = urlsplit(referer)
            origin = f"{parts.scheme}://{parts.netloc}"
        except ValueError:
            origin = None
    # Host·X-Forwarded-Host 등 클라이언트가 보낸 값으로 허용 목록을 만들지 않습니다.
    if origin not in get_settings().trusted_origins:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="허용되지 않은 요청 출처입니다.",
            headers={"Cache-Control": "no-store"},
        )


def require_refresh_csrf(
    csrf_protection: Annotated[str | None, Header(alias="X-CSRF-Protection")] = None,
    _: None = Depends(require_trusted_origin),
) -> None:
    """Refresh·로그아웃 API에 Depends로 연결할 CSRF 검증입니다."""

    # 임의 출처의 HTML 폼은 이 헤더를 붙일 수 없으며, 교차 출처 fetch는 사전 요청이 필요합니다.
    # 비밀 토큰이 아니라 사용자 정의 헤더 방식입니다. 출처 검증과 함께 사용해야 합니다.
    if csrf_protection != "1":
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="X-CSRF-Protection: 1 헤더가 필요합니다.",
            headers={"Cache-Control": "no-store"},
        )
