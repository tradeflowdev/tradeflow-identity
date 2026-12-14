"""Identity DB의 기본 public 스키마에서 마이그레이션을 실행합니다."""

import logging

from alembic import context

from tradeflow_identity.database import engine
from tradeflow_identity.models import User


# Job의 표준 에러 출력에 실행 과정을 남깁니다. SQL·접속 URL은 출력하지 않습니다.
logging.basicConfig(level=logging.INFO, format="%(levelname)s [%(name)s] %(message)s")
logger = logging.getLogger("alembic.env")


# models 모듈을 불러오면 회원·토큰·거래소 키 모델이 공통 metadata에 등록됩니다.
target_metadata = User.metadata


def run_migrations_offline() -> None:
    """--sql 옵션으로 DB에 접속하지 않고 적용할 SQL을 출력합니다."""

    # URL 객체를 직접 전달해 비밀번호의 %가 INI 보간 문자로 해석되지 않게 합니다.
    # 별도 스키마를 생성하지 않고 기본 public 스키마에 적용 이력을 관리합니다.
    context.configure(
        url=engine.url,
        target_metadata=target_metadata,
        literal_binds=True,
        dialect_opts={"paramstyle": "named"},
        include_schemas=False,
        compare_type=True,
    )

    with context.begin_transaction():
        context.run_migrations()


def run_migrations_online() -> None:
    """서비스 전용 DB에 접속해 기본 스키마의 구조와 변경 이력을 처리합니다."""

    logger.info("Alembic DB 작업 시작")
    # 기본 public 스키마만 비교하며 변경 적용을 한 트랜잭션에서 처리합니다.
    with engine.begin() as connection:
        context.configure(
            connection=connection,
            target_metadata=target_metadata,
            include_schemas=False,
            compare_type=True,
        )

        with context.begin_transaction():
            context.run_migrations()

        revisions = context.get_context().get_current_heads()

    # 트랜잭션 커밋까지 성공한 뒤 완료를 기록합니다. 실패하면 완료 로그를 남기지 않습니다.
    logger.info("Alembic DB 작업 완료 (현재 revision: %s)", ", ".join(revisions) or "없음")


# Alembic 명령의 --sql 옵션에 따라 실행 경로를 선택합니다.
if context.is_offline_mode():
    run_migrations_offline()
else:
    run_migrations_online()
