"""Identity 서비스의 HTTP API 진입점입니다."""

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse

from tradeflow_identity.config import get_settings
from tradeflow_identity.health import database_is_ready
from tradeflow_identity.routes import router as auth_router
from tradeflow_identity.upbit_routes import router as upbit_router
from tradeflow_identity.internal_credentials import router as internal_credentials_router


# Uvicorn이 불러와 실행할 앱입니다. 제목과 버전은 API 문서에도 표시됩니다.
app = FastAPI(
    title="TradeFlow Identity API",
    version="0.1.0",
)

# 개발 프런트와 API의 포트가 달라도 허용한 출처만 쿠키 포함 요청을 보낼 수 있습니다.
# 와일드카드를 쓰지 않으며, Refresh용 사용자 정의 헤더도 명시적으로 허용합니다.
app.add_middleware(
    CORSMiddleware,
    allow_origins=get_settings().trusted_origins,
    allow_credentials=True,
    allow_methods=["GET", "POST"],
    allow_headers=["Content-Type", "X-CSRF-Protection", "Authorization"],
)


# 인증 라우터를 앱에 등록해 회원가입·로그인을 처리하고 API 문서에 표시합니다.
app.include_router(auth_router)
app.include_router(upbit_router)
app.include_router(internal_credentials_router)


# HTTP 요청을 처리할 수 있는지 확인하는 생존 상태 검사입니다.
# DB 장애로 앱을 불필요하게 재시작하지 않도록 외부 시스템은 검사하지 않습니다.
@app.get("/health/live", tags=["health"], summary="서비스 생존 상태 확인")
async def health_live() -> dict[str, str]:
    return {"status": "ok"}


@app.get(
    "/health/ready", tags=["health"], summary="요청 처리 준비 상태 확인",
    responses={503: {"description": "DB 연결 실패 또는 시간 초과"}},
)
async def health_ready() -> JSONResponse:
    """DB 점검 성공은 200, 실패는 503으로 kubelet에 알립니다."""
    if not await database_is_ready():
        return JSONResponse(status_code=503, content={"status": "not_ready"})
    return JSONResponse(status_code=200, content={"status": "ok"})
