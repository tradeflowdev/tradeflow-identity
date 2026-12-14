"""회원별 암호화된 Upbit 키 쌍을 저장할 테이블을 생성합니다.

Revision ID: 0003
Revises: 0002
"""

from collections.abc import Sequence

from alembic import op
import sqlalchemy as sa


# 기존 회원·Refresh Token 테이블 이후에 적용하는 독립된 변경 이력입니다.
revision: str = "0003"
down_revision: str | Sequence[str] | None = "0002"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    """기본 public 스키마에 키 원문 없이 Envelope만 저장할 테이블을 만듭니다."""
    op.create_table(
        "upbit_credentials",
        sa.Column("id", sa.BigInteger(), sa.Identity(), nullable=False),
        sa.Column("user_id", sa.BigInteger(), nullable=False),
        # 암호문·암호화된 데이터 키·복호화 메타데이터를 묶은 바이트입니다.
        sa.Column("encrypted_credentials", sa.LargeBinary(), nullable=False),
        # 키 인증을 확인한 시각은 등록 로직이 전달하며 현재 유효성을 보장하지 않습니다.
        sa.Column("verified_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column(
            "created_at", sa.DateTime(timezone=True),
            server_default=sa.text("now()"), nullable=False,
        ),
        # 이후 갱신 시각은 모델의 onupdate가 처리합니다. DB 트리거는 생성하지 않습니다.
        sa.Column(
            "updated_at", sa.DateTime(timezone=True),
            server_default=sa.text("now()"), nullable=False,
        ),
        sa.CheckConstraint(
            "octet_length(encrypted_credentials) > 0",
            name=op.f("ck_upbit_credentials_encrypted_credentials_nonempty"),
        ),
        sa.ForeignKeyConstraint(
            ["user_id"], ["public.users.id"],
            name=op.f("fk_upbit_credentials_user_id_users"),
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_upbit_credentials")),
        # 한 회원의 연결은 하나로 제한하되 해제 후 재등록과 키 교체는 허용합니다.
        sa.UniqueConstraint("user_id", name=op.f("uq_upbit_credentials_user_id")),
        schema="public",
    )


def downgrade() -> None:
    """키 저장 테이블을 삭제합니다. 회원·토큰 테이블은 유지하지만 저장된 키는 사라집니다."""
    op.drop_table("upbit_credentials", schema="public")
