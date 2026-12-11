"""Refresh Token의 해시·만료·폐기·교체 기록을 저장할 테이블을 생성합니다.

Revision ID: 0002
Revises: 0001
Create Date: 2026-12-02 11:47:28.254897
"""

from collections.abc import Sequence

from alembic import op
import sqlalchemy as sa


# 현재 변경 이력과 직전 이력을 연결해 마이그레이션 적용 순서를 정합니다.
revision: str = "0002"
down_revision: str | Sequence[str] | None = "0001"

# 분기 이름과 추가 의존 이력은 필요한 경우 Alembic이 채웁니다.
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    """기본 public 스키마에 Refresh Token 테이블과 회원 조회 인덱스를 생성합니다."""

    # 현재 모델 구조를 이력에 명시합니다. 이후 모델이 바뀌어도 이 시점의 정의를 보존합니다.
    # 토큰 원문용 컬럼은 없으며, expires_at은 최초 로그인 기준 시각을 명시적으로 받습니다.
    op.create_table(
        "refresh_tokens",
        sa.Column("id", sa.BigInteger(), sa.Identity(), nullable=False),
        sa.Column("user_id", sa.BigInteger(), nullable=False),
        sa.Column("token_hash", sa.String(length=64), nullable=False),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("revoked_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("replaced_by_id", sa.BigInteger(), nullable=True),
        # 해시 형식과 시간·교체 상태의 일관성을 DB에서도 검사합니다.
        sa.CheckConstraint(
            "token_hash ~ '^[0-9a-f]{64}$'",
            name=op.f("ck_refresh_tokens_token_hash_format"),
        ),
        sa.CheckConstraint(
            "expires_at > created_at",
            name=op.f("ck_refresh_tokens_expiry_after_creation"),
        ),
        sa.CheckConstraint(
            "replaced_by_id IS NULL OR replaced_by_id <> id",
            name=op.f("ck_refresh_tokens_replacement_not_self"),
        ),
        sa.CheckConstraint(
            "replaced_by_id IS NULL OR revoked_at IS NOT NULL",
            name=op.f("ck_refresh_tokens_replacement_requires_revocation"),
        ),
        # 같은 Identity DB의 회원과, 교체된 새 토큰 기록을 연결합니다.
        sa.ForeignKeyConstraint(
            ["user_id"],
            ["public.users.id"],
            name=op.f("fk_refresh_tokens_user_id_users"),
        ),
        sa.ForeignKeyConstraint(
            ["replaced_by_id"],
            ["public.refresh_tokens.id"],
            name=op.f("fk_refresh_tokens_replaced_by_id_refresh_tokens"),
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_refresh_tokens")),
        sa.UniqueConstraint("token_hash", name=op.f("uq_refresh_tokens_token_hash")),
        sa.UniqueConstraint(
            "replaced_by_id", name=op.f("uq_refresh_tokens_replaced_by_id")
        ),
        schema="public",
    )

    # 회원별 토큰 조회를 위한 인덱스입니다. token_hash는 UNIQUE 제약의 인덱스를 사용합니다.
    op.create_index(
        op.f("ix_refresh_tokens_user_id"),
        "refresh_tokens",
        ["user_id"],
        unique=False,
        schema="public",
    )


def downgrade() -> None:
    """Refresh Token 테이블과 저장된 토큰 기록을 삭제합니다. 회원 테이블은 유지합니다."""

    # 생성의 역순으로 조회 인덱스와 토큰 테이블을 제거합니다.
    op.drop_index(
        op.f("ix_refresh_tokens_user_id"), table_name="refresh_tokens", schema="public"
    )
    op.drop_table("refresh_tokens", schema="public")
