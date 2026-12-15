"""로그인한 회원의 Upbit 키 등록·상태 조회와 안전한 해제 경계를 제공합니다."""

from typing import Annotated
from datetime import datetime

from fastapi import APIRouter, Depends, HTTPException, Request, Response
from sqlalchemy import select
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session
from starlette.concurrency import run_in_threadpool

from tradeflow_identity.auth import get_current_user
from tradeflow_identity.config import get_settings
from tradeflow_identity.credential_encryption import build_credential_encryption
from tradeflow_identity.csrf import require_refresh_csrf
from tradeflow_identity.database import SessionLocal, get_db
from tradeflow_identity.exchange_schemas import UpbitConnectionRequest, UpbitConnectionStatus
from tradeflow_identity.models import UpbitCredential, User
from tradeflow_identity.routes import ValidationErrorRoute
from tradeflow_identity.upbit_client import UpbitClient, UpbitClientError
from tradeflow_identity.upbit_validation import validate_upbit_read_permissions


# Strategy·Trading·Asset의 상태 조회가 없으므로 해제 조건을 임의로 0건으로 간주하지 않습니다.
DISCONNECT_UNAVAILABLE = "전략·포지션·주문 상태를 확인할 수 없어 현재 연결을 해제할 수 없습니다."


class UpbitRoute(ValidationErrorRoute):
    """입력 원문을 숨기고 성공·실패 응답 모두 캐시하지 않습니다."""

    def get_route_handler(self):
        original = super().get_route_handler()

        async def handle(request: Request) -> Response:
            try:
                response = await original(request)
            except UpbitClientError as error:
                # 외부 키의 오류를 로그인 만료 401과 구분해 프런트의 토큰 갱신을 유발하지 않습니다.
                code = 503 if error.kind in {"network", "rate_limited", "unavailable"} else 422
                raise HTTPException(code, str(error), headers={"Cache-Control": "no-store"}) from None
            except SQLAlchemyError:
                raise HTTPException(503, "연결 정보를 저장하거나 조회하지 못했습니다. 다시 확인해 주세요.", headers={"Cache-Control": "no-store"}) from None
            except HTTPException as error:
                error.headers = {**(error.headers or {}), "Cache-Control": "no-store"}
                raise
            response.headers["Cache-Control"] = "no-store"
            response.headers["Pragma"] = "no-cache"
            return response

        return handle


router = APIRouter(prefix="/auth/upbit", tags=["upbit"], route_class=UpbitRoute)


def current_user_id(
    user: Annotated[User, Depends(get_current_user)],
    session: Annotated[Session, Depends(get_db)],
) -> int:
    """로그인한 회원 ID만 전달하고 외부 HTTP 요청 중 인증용 DB 연결을 유지하지 않습니다."""
    user_id = user.id
    session.close()
    return user_id


def read_connection(user_id: int) -> UpbitConnectionStatus:
    """다른 회원의 기록이나 암호문은 읽지 않고 등록 여부·검증 시각만 조회합니다."""
    with SessionLocal() as session:
        verified_at = session.scalar(select(UpbitCredential.verified_at).where(UpbitCredential.user_id == user_id))
    return UpbitConnectionStatus(
        connected=verified_at is not None, verified_at=verified_at,
        disconnect_reason=DISCONNECT_UNAVAILABLE if verified_at is not None else None,
    )


def store_connection(user_id: int, credentials: UpbitConnectionRequest, verified_at: datetime) -> UpbitConnectionStatus:
    """검증한 키를 암호화해 저장하며 동시 등록으로 기존 연결을 덮어쓰지 않습니다."""
    try:
        encrypted = build_credential_encryption(get_settings()).encrypt(credentials, user_id=user_id)
    except (OSError, ValueError):
        raise HTTPException(503, "키 암호화 설정을 확인할 수 없습니다.") from None
    with SessionLocal.begin() as session:
        # 존재하지 않는 연결 행 대신 회원 행을 잠가 첫 등록의 동시 요청도 직렬화합니다.
        if session.get(User, user_id, with_for_update=True) is None:
            raise HTTPException(401, "회원 정보를 확인할 수 없습니다.")
        existing = session.scalar(select(UpbitCredential.id).where(UpbitCredential.user_id == user_id))
        if existing is not None:
            raise HTTPException(409, "이미 Upbit API Key가 등록되어 있습니다. 키 교체는 별도로 진행해야 합니다.")
        session.add(UpbitCredential(user_id=user_id, encrypted_credentials=encrypted, verified_at=verified_at))
    return UpbitConnectionStatus(connected=True, verified_at=verified_at, disconnect_reason=DISCONNECT_UNAVAILABLE)


@router.get("", response_model=UpbitConnectionStatus, summary="Upbit 연결 상태 조회")
async def connection(user_id: Annotated[int, Depends(current_user_id)]) -> UpbitConnectionStatus:
    return await run_in_threadpool(read_connection, user_id)


@router.post(
    "/register", response_model=UpbitConnectionStatus, status_code=201,
    summary="Upbit 키 인증·조회 권한 검증 후 등록", dependencies=[Depends(require_refresh_csrf)],
)
async def register(
    credentials: UpbitConnectionRequest,
    user_id: Annotated[int, Depends(current_user_id)],
) -> UpbitConnectionStatus:
    # 키 교체와 등록은 별개입니다. 등록 경로가 기존 연결을 암묵적으로 교체하지 않습니다.
    if (await run_in_threadpool(read_connection, user_id)).connected:
        raise HTTPException(409, "이미 Upbit API Key가 등록되어 있습니다.")
    async with UpbitClient() as client:
        result = await validate_upbit_read_permissions(client, credentials)
    # 등록에는 종목·금액을 요구하지 않습니다. 주문하기 테스트는 전략 활성화 전 별도로 수행합니다.
    return await run_in_threadpool(store_connection, user_id, credentials, result.authentication.authenticated_at)


@router.post(
    "/disconnect", status_code=204, response_class=Response,
    summary="Upbit 연결 해제", dependencies=[Depends(require_refresh_csrf)],
)
async def disconnect(user_id: Annotated[int, Depends(current_user_id)]) -> None:
    if not (await run_in_threadpool(read_connection, user_id)).connected:
        return
    # 사용자와 합의한 임시 제한입니다. 업무 서비스 연동 전에는 암호화 키를 삭제하지 않습니다.
    raise HTTPException(503, DISCONNECT_UNAVAILABLE)
