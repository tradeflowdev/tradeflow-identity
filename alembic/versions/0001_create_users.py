"""Identity 회원 테이블을 생성합니다.

Revision ID: 0001
Revises: None
"""

from collections.abc import Sequence

from alembic import op
import sqlalchemy as sa


# 첫 변경 이력이므로 직전 버전은 없습니다.
revision: str = "0001"
down_revision: str | Sequence[str] | None = None
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    """기본 public 스키마에 회원 테이블과 닉네임 중복 방지 인덱스를 생성합니다."""

    # 이 시점의 테이블 구조를 변경 이력 안에 명시해, 이후 모델 변경에도 이력을 보존합니다.
    # 서비스 전용 DB의 기본 public 스키마를 사용하므로 별도 스키마 생성은 필요 없습니다.
    op.create_table(
        "users",
        sa.Column("id", sa.BigInteger(), sa.Identity(), nullable=False),
        sa.Column("username", sa.String(length=20), nullable=False),
        sa.Column("nickname", sa.String(length=20), nullable=False),
        sa.Column("password_hash", sa.Text(), nullable=False),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        # 모델에서 정의한 입력 규칙과 제약조건 이름을 DB에도 동일하게 적용합니다.
        # op.f()는 완성된 이름에 naming_convention이 다시 적용되는 것을 방지합니다.
        sa.CheckConstraint(
            "username ~ '^[a-z0-9_]{4,20}$'",
            name=op.f("ck_users_username_format"),
        ),
        sa.CheckConstraint(
            "char_length(nickname) BETWEEN 2 AND 20",
            name=op.f("ck_users_nickname_length"),
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_users")),
        sa.UniqueConstraint("username", name=op.f("uq_users_username")),
        schema="public",
    )

    # 닉네임 원문은 보존하면서 lower(nickname)의 중복을 DB에서 차단합니다.
    op.create_index(
        "uq_users_nickname_lower",
        "users",
        [sa.text("lower(nickname)")],
        unique=True,
        schema="public",
    )


def downgrade() -> None:
    """회원 테이블 생성 작업을 되돌립니다. 저장된 회원 데이터도 삭제됩니다."""

    # 생성의 역순으로 인덱스와 테이블을 삭제합니다.
    op.drop_index("uq_users_nickname_lower", table_name="users", schema="public")
    op.drop_table("users", schema="public")
