"""Identity의 회원가입·로그인·갱신·로그아웃 HTTP 경로와 응답을 정의합니다."""

from collections.abc import Callable, Coroutine
from typing import Annotated, Any

from fastapi import APIRouter, Cookie, Depends, HTTPException, Request, Response, status
from pydantic import SecretStr
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from fastapi.routing import APIRoute
from sqlalchemy.orm import Session

from tradeflow_identity.auth import get_current_user
from tradeflow_identity.config import get_settings
from tradeflow_identity.cookies import REFRESH_COOKIE_NAME, clear_refresh_cookie, set_refresh_cookie
from tradeflow_identity.csrf import require_refresh_csrf, require_trusted_origin
from tradeflow_identity.database import get_db
from tradeflow_identity.models import User
from tradeflow_identity.schemas import LoginRequest, TokenResponse, SignupRequest, UserResponse
from tradeflow_identity.services import (
    InvalidCredentialsError,
    InvalidRefreshTokenError,
    NicknameAlreadyExistsError,
    UsernameAlreadyExistsError,
    login_user,
    logout_user,
    register_user,
    refresh_user_tokens,
)


class ValidationErrorRoute(APIRoute):
    """입력값 검증 오류를 비밀번호 등 원문 입력 없이 응답합니다."""

    def get_route_handler(self) -> Callable[[Request], Coroutine[Any, Any, Response]]:
        original_handler = super().get_route_handler()

        async def handle_request(request: Request) -> Response:
            try:
                return await original_handler(request)
            except RequestValidationError as error:
                # 기본 검증 오류에는 원문 input이 포함될 수 있어 공개할 항목만 선택합니다.
                # schemas.py의 hide_input_in_errors는 예외의 문자열 표현에 적용되는 설정입니다.
                details = [
                    {"type": item["type"], "loc": item["loc"], "msg": item["msg"]}
                    for item in error.errors()
                ]
                return JSONResponse(
                    status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
                    content={"detail": details},
                )

        return handle_request


# 이 라우터의 경로 앞에 /auth를 붙이고, API 문서에서 인증 관련 경로를 묶습니다.
router = APIRouter(prefix="/auth", tags=["auth"], route_class=ValidationErrorRoute)


@router.post(
    "/signup",
    response_model=UserResponse,
    status_code=status.HTTP_201_CREATED,
    summary="회원가입",
    responses={status.HTTP_409_CONFLICT: {"description": "아이디 또는 닉네임 중복"}},
)
def signup(
    request: SignupRequest,
    session: Annotated[Session, Depends(get_db)],
) -> UserResponse:
    """검증한 가입 요청과 요청별 DB 세션을 회원가입 처리 함수에 전달합니다."""

    # 동기 SQLAlchemy와 해싱 작업을 사용하는 경로이므로 일반 def로 정의합니다.
    # FastAPI가 입력 검증과 세션 주입을 수행한 후 이 함수를 스레드풀에서 실행합니다.
    try:
        user = register_user(session, request)
    except (UsernameAlreadyExistsError, NicknameAlreadyExistsError) as error:
        # services.py의 업무 오류를 프런트엔드가 처리할 HTTP 상태와 메시지로 바꿉니다.
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=str(error),
        ) from None

    # DB가 생성한 id와 가입 일시를 포함해 공개할 회원 정보만 응답으로 변환합니다.
    return UserResponse.model_validate(user)


@router.get(
    "/me",
    response_model=UserResponse,
    summary="내 정보 조회",
    responses={status.HTTP_401_UNAUTHORIZED: {"description": "Access Token 누락·만료·변조 또는 회원 없음"}},
)
def me(
    response: Response,
    user: Annotated[User, Depends(get_current_user)],
) -> UserResponse:
    """프런트에서 로그인한 사용자 정보를 표시할 때 사용합니다."""

    # 개인 정보 응답을 캐시하지 않고 비밀번호 해시·Refresh Token 정보는 응답 모델에서 제외합니다.
    response.headers["Cache-Control"] = "no-store"
    response.headers["Pragma"] = "no-cache"
    return UserResponse.model_validate(user)


@router.post(
    "/login",
    response_model=TokenResponse,
    summary="로그인",
    dependencies=[Depends(require_trusted_origin)],
    responses={
        status.HTTP_401_UNAUTHORIZED: {"description": "아이디 또는 비밀번호 불일치"},
        status.HTTP_403_FORBIDDEN: {"description": "요청 출처 검증 실패"},
    },
)
def login(
    request: LoginRequest,
    response: Response,
    session: Annotated[Session, Depends(get_db)],
) -> TokenResponse:
    """회원 인증과 Refresh Token 저장을 처리한 후 발급 결과를 응답합니다."""

    try:
        result = login_user(session, request)
    except InvalidCredentialsError as error:
        # 아이디 유무와 비밀번호 오류를 구분해 노출하지 않습니다.
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail=str(error),
            headers={"WWW-Authenticate": "Bearer", "Cache-Control": "no-store"},
        ) from None

    # 인증 토큰을 담은 응답을 브라우저나 중간 캐시가 저장하지 않도록 합니다.
    response.headers["Cache-Control"] = "no-store"
    response.headers["Pragma"] = "no-cache"
    # 저장이 확정된 Refresh Token만 쿠키로 전달하고 JSON에는 Access Token만 담습니다.
    set_refresh_cookie(response, result.refresh_token, result.refresh_token_expires_at)
    return TokenResponse(
        user_id=result.user_id,
        access_token=result.access_token,
        expires_in=get_settings().access_token_expire_minutes * 60,
    )


@router.post(
    "/logout",
    status_code=status.HTTP_204_NO_CONTENT,
    response_class=Response,
    summary="로그아웃",
    dependencies=[Depends(require_refresh_csrf)],
    responses={status.HTTP_403_FORBIDDEN: {"description": "요청 출처 또는 CSRF 헤더 검증 실패"}},
)
def logout(
    response: Response,
    session: Annotated[Session, Depends(get_db)],
    refresh_token: Annotated[SecretStr | None, Cookie(alias=REFRESH_COOKIE_NAME)] = None,
) -> None:
    """DB 폐기를 확정한 뒤 쿠키를 삭제하고, 본문 없는 204 응답을 반환합니다."""

    logout_user(session, refresh_token.get_secret_value() if refresh_token is not None else None)
    clear_refresh_cookie(response)
    response.headers["Cache-Control"] = "no-store"
    response.headers["Pragma"] = "no-cache"


@router.post(
    "/refresh",
    response_model=TokenResponse,
    summary="토큰 갱신",
    dependencies=[Depends(require_refresh_csrf)],
    responses={
        status.HTTP_401_UNAUTHORIZED: {"description": "Refresh Token 누락·만료·폐기·재사용"},
        status.HTTP_403_FORBIDDEN: {"description": "요청 출처 또는 CSRF 헤더 검증 실패"},
    },
)
def refresh(
    response: Response,
    session: Annotated[Session, Depends(get_db)],
    refresh_token: Annotated[SecretStr | None, Cookie(alias=REFRESH_COOKIE_NAME)] = None,
) -> TokenResponse:
    """쿠키로 받은 Refresh Token을 교체하고 새 Access Token과 쿠키를 전달합니다."""

    try:
        result = refresh_user_tokens(
            session, refresh_token.get_secret_value() if refresh_token is not None else None,
        )
    except InvalidRefreshTokenError as error:
        # 실패 응답은 쿠키를 변경하지 않아 동시 요청에서 성공한 새 쿠키를 지우지 않습니다.
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail=str(error),
            headers={"WWW-Authenticate": "Bearer", "Cache-Control": "no-store"},
        ) from None

    response.headers["Cache-Control"] = "no-store"
    response.headers["Pragma"] = "no-cache"
    set_refresh_cookie(response, result.refresh_token, result.refresh_token_expires_at)
    return TokenResponse(
        user_id=result.user_id,
        access_token=result.access_token,
        expires_in=get_settings().access_token_expire_minutes * 60,
    )
