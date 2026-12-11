"""DB 오류가 준비 상태에만 반영되고 비밀값은 노출되지 않는지 검증합니다."""

import asyncio
from unittest.mock import AsyncMock, patch

from fastapi.testclient import TestClient
from psycopg import OperationalError
import pytest

from tradeflow_identity import health, main


@pytest.mark.parametrize("ready,status", [(True, 200), (False, 503)])
def test_readiness_status(ready, status):
    with patch.object(main, "database_is_ready", new=AsyncMock(return_value=ready)):
        response = TestClient(main.app).get("/health/ready")
    assert response.status_code == status
    assert response.json() == {"status": "ok" if ready else "not_ready"}


def test_liveness_does_not_query_database():
    with patch.object(main, "database_is_ready", new=AsyncMock()) as check:
        assert TestClient(main.app).get("/health/live").status_code == 200
        check.assert_not_awaited()


def test_database_query_and_connection_close():
    connection = AsyncMock()
    connection.__aenter__.return_value = connection
    connection.execute.return_value.fetchone.return_value = (1,)
    with patch.object(health.AsyncConnection, "connect", new=AsyncMock(return_value=connection)):
        assert asyncio.run(health.database_is_ready()) is True
    connection.execute.assert_awaited_once_with("SELECT 1")
    connection.__aexit__.assert_awaited_once()


def test_database_error_is_not_exposed():
    with patch.object(health.AsyncConnection, "connect", new=AsyncMock(side_effect=OperationalError("private-error"))):
        assert asyncio.run(health.database_is_ready()) is False


def test_connect_is_cancelled_on_timeout():
    # 연결 대기가 무한히 남지 않는지 짧은 테스트 제한 시간으로 확인합니다.
    async def stalled(*args, **kwargs):
        await asyncio.sleep(10)
    with patch.object(health, "READINESS_TIMEOUT_SECONDS", 0.01), patch.object(health.AsyncConnection, "connect", new=stalled):
        assert asyncio.run(health.database_is_ready()) is False
