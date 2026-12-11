"""DB가 간단한 요청을 처리할 수 있는지 제한 시간 안에 확인합니다."""

import asyncio

from psycopg import AsyncConnection, Error
from sqlalchemy.engine import make_url

from tradeflow_identity.config import get_settings


READINESS_TIMEOUT_SECONDS = 1


async def database_is_ready() -> bool:
    """연결·SELECT 1·응답 확인을 합쳐 최대 1초 동안 시도합니다."""
    # 업무 요청용 동기 연결 풀과 분리해, 점검이 이벤트 루프나 풀 대기로 멈추지 않게 합니다.
    url = make_url(get_settings().database_url.get_secret_value())
    dsn = url.set(drivername="postgresql").render_as_string(hide_password=False)
    try:
        async with asyncio.timeout(READINESS_TIMEOUT_SECONDS):
            # 점검 연결은 요청마다 닫습니다. autocommit으로 불필요한 트랜잭션을 열지 않습니다.
            async with await AsyncConnection.connect(dsn, autocommit=True) as connection:
                cursor = await connection.execute("SELECT 1")
                return await cursor.fetchone() == (1,)
    except (Error, TimeoutError):
        # 접속 URL·비밀번호·DB 오류 원문을 HTTP 응답이나 로그에 노출하지 않습니다.
        return False
