"""Access Token으로 현재 회원을 확인하는 FastAPI 인증 의존성입니다."""

from typing import Annotated

from fastapi import Depends, HTTPException, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from sqlalchemy.orm import Session

from tradeflow_identity.database import get_db
from tradeflow_identity.models import User
from tradeflow_identity.tokens import InvalidAccessTokenError, verify_access_token


# 자동 오류 대신 아래 함수에서 누락·잘못된 방식·토큰 검증 실패를 같은 401로 응답합니다.
# Swagger의 Authorize 버튼에도 Bearer 인증 방식을 표시합니다.
access_bearer = HTTPBearer(auto_error=False, scheme_name="AccessToken")


def get_current_user(
    credentials: Annotated[HTTPAuthorizationCredentials | None, Depends(access_bearer)],
    session: Annotated[Session, Depends(get_db)],
) -> User:
    """인증이 필요한 API에서 토큰을 검증하고 현재 회원을 가져옵니다."""

    unauthorized = HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="유효하지 않거나 만료된 Access Token입니다.",
        headers={"WWW-Authenticate": "Bearer", "Cache-Control": "no-store"},
    )
    if credentials is None:
        raise unauthorized
    try:
        user_id = verify_access_token(credentials.credentials)
    except InvalidAccessTokenError:
        raise unauthorized from None

    # 요청의 아이디·쿼리 대신 검증된 sub만 사용하고, 회원이 삭제됐으면 인증을 거절합니다.
    user = session.get(User, user_id)
    if user is None:
        raise unauthorized
    return user
