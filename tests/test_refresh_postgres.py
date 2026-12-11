"""명시적으로 선택한 로컬 PostgreSQL에서 실제 Rotation 원자성과 동시성을 검증합니다."""

from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime, timedelta
import importlib
import os
from threading import Barrier
from uuid import uuid4

from fastapi.testclient import TestClient
import pytest
from sqlalchemy import create_engine, delete, event, func, select
from sqlalchemy.orm import sessionmaker

from tradeflow_identity.config import Settings
from tradeflow_identity import tokens


# 평소 테스트는 DB가 필요 없습니다. 이 통합 테스트는 로컬 .env를 사용할 때만 켭니다.
pytestmark = pytest.mark.skipif(
    os.environ.get("TRADEFLOW_IDENTITY_TEST_POSTGRES") != "1",
    reason="로컬 DB 검증은 TRADEFLOW_IDENTITY_TEST_POSTGRES=1로 명시적으로 실행합니다.",
)


@pytest.fixture
def postgres_rotation(monkeypatch):
    """검증 전용 회원·토큰만 만들고, 성공·실패 여부와 관계없이 해당 데이터만 지웁니다."""
    settings = Settings()
    if settings.environment != "local":
        pytest.fail("이 통합 테스트는 로컬 환경에서만 실행합니다.")
    models = importlib.import_module("tradeflow_identity.models")
    services = importlib.import_module("tradeflow_identity.services")
    engine = create_engine(settings.database_url.get_secret_value(), hide_parameters=True)
    factory = sessionmaker(bind=engine, expire_on_commit=False, autoflush=False)
    monkeypatch.setattr(services, "create_access_token", lambda user_id: "test-access")
    raw = tokens.create_refresh_token()
    expiry = datetime.now(UTC) + timedelta(hours=2)
    user_id = None
    try:
        with factory() as session:
            name = "rotate_" + uuid4().hex[:10]
            user = models.User(username=name, nickname=name, password_hash="unused-test-hash")
            session.add(user)
            session.flush()
            user_id = user.id
            record = models.RefreshToken(user_id=user_id, token_hash=tokens.hash_refresh_token(raw), expires_at=expiry)
            session.add(record)
            session.commit()
            old_id = record.id
        yield services, models, factory, raw, old_id, user_id, expiry
    finally:
        if user_id is not None:
            with factory() as session:
                session.execute(delete(models.RefreshToken).where(models.RefreshToken.user_id == user_id))
                session.execute(delete(models.User).where(models.User.id == user_id))
                session.commit()
        engine.dispose()


def test_postgres_rotation_persists_chain_and_rejects_replay(postgres_rotation):
    services, models, factory, raw, old_id, _, expiry = postgres_rotation
    with factory() as session:
        result = services.refresh_user_tokens(session, raw)
    with factory() as session:
        previous = session.get(models.RefreshToken, old_id)
        replacement = session.get(models.RefreshToken, previous.replaced_by_id)
        assert previous.revoked_at is not None
        assert replacement.revoked_at is None
        assert replacement.token_hash == tokens.hash_refresh_token(result.refresh_token.get_secret_value())
        assert replacement.expires_at == result.refresh_token_expires_at == expiry
        with pytest.raises(services.InvalidRefreshTokenError):
            services.refresh_user_tokens(session, raw)


def test_postgres_failure_restores_previous_token_and_removes_new_row(postgres_rotation):
    services, models, factory, raw, old_id, user_id, _ = postgres_rotation
    with factory() as session:
        def fail_commit(_):
            raise RuntimeError("test failure after replacement INSERT")

        # 새 토큰의 INSERT 이후 commit 직전에 실패시켜 두 변경이 모두 되돌아가는지 검사합니다.
        event.listen(session, "before_commit", fail_commit)
        with pytest.raises(RuntimeError):
            services.refresh_user_tokens(session, raw)
    with factory() as session:
        previous = session.get(models.RefreshToken, old_id)
        assert previous.revoked_at is None and previous.replaced_by_id is None
        count = session.scalar(select(func.count()).select_from(models.RefreshToken).where(models.RefreshToken.user_id == user_id))
        assert count == 1
        # 롤백한 이전 토큰은 다시 정상적으로 사용할 수 있어야 합니다.
        services.refresh_user_tokens(session, raw)


def test_postgres_concurrent_refresh_has_exactly_one_winner(postgres_rotation):
    services, models, factory, raw, old_id, user_id, _ = postgres_rotation
    barrier = Barrier(2)

    def refresh_once():
        with factory() as session:
            barrier.wait(timeout=10)
            try:
                services.refresh_user_tokens(session, raw)
                return "accepted"
            except services.InvalidRefreshTokenError:
                return "rejected"

    # 서로 다른 두 DB 연결이 같은 원문 토큰으로 동시에 교체를 요청합니다.
    with ThreadPoolExecutor(max_workers=2) as pool:
        first = pool.submit(refresh_once)
        second = pool.submit(refresh_once)
        assert sorted([first.result(timeout=15), second.result(timeout=15)]) == ["accepted", "rejected"]
    with factory() as session:
        records = session.scalars(select(models.RefreshToken).where(models.RefreshToken.user_id == user_id)).all()
        assert len(records) == 2
        assert sum(record.revoked_at is None for record in records) == 1
        previous = session.get(models.RefreshToken, old_id)
        assert previous.replaced_by_id in {record.id for record in records if record.id != old_id}


def test_postgres_expiry_serializes_to_http_cookie(postgres_rotation, monkeypatch):
    """실제 DB가 반환한 시간대 객체로도 갱신 쿠키가 정상 생성되는지 확인합니다."""
    _, _, factory, raw, _, _, _ = postgres_rotation
    main = importlib.import_module("tradeflow_identity.main")
    routes = importlib.import_module("tradeflow_identity.routes")
    cookies = importlib.import_module("tradeflow_identity.cookies")
    csrf = importlib.import_module("tradeflow_identity.csrf")
    settings = Settings()
    for module in (routes, cookies, csrf):
        monkeypatch.setattr(module, "get_settings", lambda: settings)

    def get_test_session():
        with factory() as session:
            yield session

    main.app.dependency_overrides[routes.get_db] = get_test_session
    try:
        with TestClient(main.app) as client:
            client.cookies.set("tradeflow_refresh", raw, path="/auth")
            response = client.post("/auth/refresh", headers={
                "Origin": settings.trusted_origins[0], "X-CSRF-Protection": "1",
            })
            assert response.status_code == 200
            assert "HttpOnly" in response.headers["set-cookie"]
            assert "GMT" in response.headers["set-cookie"]
    finally:
        main.app.dependency_overrides.pop(routes.get_db, None)


def test_postgres_logout_revokes_rotated_chain_but_keeps_other_login(postgres_rotation):
    services, models, factory, raw, _, user_id, expiry = postgres_rotation
    other_raw = tokens.create_refresh_token()
    with factory() as session:
        session.add(models.RefreshToken(user_id=user_id, token_hash=tokens.hash_refresh_token(other_raw), expires_at=expiry))
        session.commit()
        rotated = services.refresh_user_tokens(session, raw)
        # 이전 쿠키로 로그아웃해도 그 로그인에서 교체된 새 토큰까지 폐기해야 합니다.
        services.logout_user(session, raw)
        services.logout_user(session, raw)
        with pytest.raises(services.InvalidRefreshTokenError):
            services.refresh_user_tokens(session, rotated.refresh_token.get_secret_value())
        services.refresh_user_tokens(session, other_raw)


def test_postgres_concurrent_logout_and_refresh_leave_no_active_token(postgres_rotation):
    services, models, factory, raw, _, user_id, _ = postgres_rotation
    barrier = Barrier(2)

    def logout():
        with factory() as session:
            barrier.wait(timeout=10)
            services.logout_user(session, raw)

    def refresh():
        with factory() as session:
            barrier.wait(timeout=10)
            try:
                services.refresh_user_tokens(session, raw)
            except services.InvalidRefreshTokenError:
                pass

    with ThreadPoolExecutor(max_workers=2) as pool:
        futures = [pool.submit(logout), pool.submit(refresh)]
        for future in futures:
            future.result(timeout=15)
    with factory() as session:
        records = session.scalars(select(models.RefreshToken).where(models.RefreshToken.user_id == user_id)).all()
        assert records and all(record.revoked_at is not None for record in records)


def test_postgres_logout_failure_preserves_token(postgres_rotation):
    services, models, factory, raw, old_id, _, _ = postgres_rotation
    with factory() as session:
        def fail_commit(_):
            raise RuntimeError("test logout commit failure")

        event.listen(session, "before_commit", fail_commit)
        with pytest.raises(RuntimeError):
            services.logout_user(session, raw)
    with factory() as session:
        assert session.get(models.RefreshToken, old_id).revoked_at is None
        services.refresh_user_tokens(session, raw)
