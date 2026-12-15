"""Trading 전용 내부 키 조회입니다. Asset·브라우저에는 키를 전달하지 않습니다."""

from hmac import compare_digest
from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, Path, Request
from fastapi.responses import JSONResponse
from pydantic import BaseModel, SecretStr
from sqlalchemy import select
from sqlalchemy.exc import SQLAlchemyError

from tradeflow_identity.config import get_settings
from tradeflow_identity.credential_encryption import (
    CredentialDecryptionError, build_credential_encryption,
)
from tradeflow_identity.database import SessionLocal
from tradeflow_identity.models import UpbitCredential


def deny(code: int, message: str) -> HTTPException:
    """내부 API의 오류도 캐시에 남지 않도록 합니다."""
    return HTTPException(code, message, headers={"Cache-Control": "no-store"})


def require_trading_service(request: Request) -> None:
    """사용자 JWT나 호출자가 주장한 서비스 이름 대신 Trading 전용 인증값을 검증합니다."""
    expected = get_settings().trading_service_token
    if expected is None:
        raise deny(503, "내부 키 조회 인증 설정이 준비되지 않았습니다.")
    supplied = request.headers.get("X-Service-Token")
    if not supplied or not compare_digest(
        supplied.encode("utf-8"), expected.get_secret_value().encode("utf-8")
    ):
        raise deny(401, "내부 서비스 인증에 실패했습니다.")


class TradingCredentials(BaseModel):
    """내부 처리 중 객체를 출력해도 키가 가려지도록 합니다."""

    credential_id: int
    user_id: int
    access_key: SecretStr
    secret_key: SecretStr


def load_trading_credentials(user_id: int) -> TradingCredentials:
    """Identity 소유 DB에서 키를 읽고 이 경계 안에서 복호화합니다."""
    try:
        with SessionLocal() as session:
            row = session.execute(
                select(UpbitCredential.id, UpbitCredential.encrypted_credentials)
                .where(UpbitCredential.user_id == user_id)
            ).one_or_none()
        if row is None:
            raise deny(404, "등록된 Upbit 연결이 없습니다.")
        credentials = build_credential_encryption(get_settings()).decrypt(
            row.encrypted_credentials, user_id=user_id,
        )
    except (SQLAlchemyError, CredentialDecryptionError, OSError, ValueError):
        raise deny(503, "Upbit 키를 준비할 수 없습니다.") from None
    return TradingCredentials(
        credential_id=row.id, user_id=user_id,
        access_key=credentials.access_key, secret_key=credentials.secret_key,
    )


# 공개 Swagger와 /auth 사용자 API에서 분리합니다. 경로를 숨기는 대신 실제 인증으로 보호합니다.
router = APIRouter(
    prefix="/internal/credentials", include_in_schema=False,
    dependencies=[Depends(require_trading_service)],
)


@router.get("/upbit/{user_id}")
def upbit_credentials(user_id: Annotated[int, Path(gt=0)]) -> JSONResponse:
    """인증된 Trading에만 키를 전달합니다. 수신 측은 메모리에서 사용하고 저장하지 않아야 합니다."""
    credentials = load_trading_credentials(user_id)
    # SecretStr의 기본 JSON 마스킹 대신, 인증을 통과한 이 내부 응답에서만 원문을 꺼냅니다.
    # 브라우저 응답 모델과 공유하지 않고 키·응답을 로그에 남기지 않습니다.
    return JSONResponse(
        content={
            "credential_id": credentials.credential_id, "user_id": credentials.user_id,
            "access_key": credentials.access_key.get_secret_value(),
            "secret_key": credentials.secret_key.get_secret_value(),
        },
        headers={"Cache-Control": "no-store", "Pragma": "no-cache"},
    )
