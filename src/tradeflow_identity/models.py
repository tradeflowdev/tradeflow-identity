"""Identity 서비스가 소유하는 회원·Refresh Token·거래소 키 저장 구조입니다."""

from datetime import datetime

from sqlalchemy import (
    BigInteger,
    CheckConstraint,
    DateTime,
    ForeignKey,
    Identity,
    Index,
    LargeBinary,
    String,
    Text,
    func,
)
from sqlalchemy.orm import Mapped, mapped_column

from tradeflow_identity.database import Base


class UpbitCredential(Base):
    """회원에게 연결된 Upbit 키 쌍을 복호화 가능한 암호문으로 저장합니다."""

    __tablename__ = "upbit_credentials"

    id: Mapped[int] = mapped_column(BigInteger, Identity(), primary_key=True)

    # 사용자당 하나의 키 쌍만 연결합니다. 실전 ON/OFF 설정은 두지 않습니다.
    user_id: Mapped[int] = mapped_column(
        BigInteger, ForeignKey("users.id"), nullable=False, unique=True
    )

    # Access/Secret Key를 함께 암호화한 Envelope 메시지입니다.
    # 암호화 모듈에서 암호문·암호화된 데이터 키·복호화 메타데이터를 묶어 만듭니다.
    encrypted_credentials: Mapped[bytes] = mapped_column(LargeBinary, nullable=False)

    # 마지막으로 키 권한을 검증한 시각입니다. 이후 키 폐기까지 보장하는 값은 아닙니다.
    verified_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)

    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )

    # 키 교체 등 ORM UPDATE 시 갱신됩니다. 등록만으로 전략을 활성화하지 않습니다.
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        server_default=func.now(),
        onupdate=func.now(),
    )

    __table_args__ = (
        CheckConstraint(
            "octet_length(encrypted_credentials) > 0", name="encrypted_credentials_nonempty"
        ),
    )


class User(Base):
    """회원 계정 정보입니다. 서비스 DB의 기본 public 스키마를 사용합니다."""

    __tablename__ = "users"

    # 내부 회원 식별자는 DB가 자동으로 발급하는 정수입니다.
    # 로그인 아이디와 분리해 다른 서비스에서도 고정된 회원 식별값으로 사용합니다.
    id: Mapped[int] = mapped_column(BigInteger, Identity(), primary_key=True)

    # 로그인 아이디는 소문자로 저장하고, DB에서도 중복을 금지합니다.
    username: Mapped[str] = mapped_column(String(20), nullable=False, unique=True)

    # 화면에 표시할 닉네임은 입력한 대소문자를 그대로 보존합니다.
    nickname: Mapped[str] = mapped_column(String(20), nullable=False)

    # 비밀번호 원문 대신 Argon2 해시를 저장합니다.
    password_hash: Mapped[str] = mapped_column(Text, nullable=False)

    # 가입 일시는 DB가 생성하며, 시간대 정보를 다루는 타입을 사용합니다.
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )

    # 형식과 길이 규칙은 DB에도 적용해 잘못된 값의 저장을 막습니다.
    # 닉네임은 별도 비교 컬럼 없이 lower() 결과의 UNIQUE 인덱스로 중복을 방지합니다.
    # 대소문자 비교는 PostgreSQL lower()의 규칙을 따릅니다.
    __table_args__ = (
        CheckConstraint("username ~ '^[a-z0-9_]{4,20}$'", name="username_format"),
        CheckConstraint("char_length(nickname) BETWEEN 2 AND 20", name="nickname_length"),
        Index("uq_users_nickname_lower", func.lower(nickname), unique=True),
    )


class RefreshToken(Base):
    """무작위 Refresh Token의 해시와 만료·폐기·교체 상태를 저장합니다."""

    __tablename__ = "refresh_tokens"

    # 내부 기록 식별자이며, 클라이언트에 전달할 Random Token 자체와는 별개입니다.
    id: Mapped[int] = mapped_column(BigInteger, Identity(), primary_key=True)

    # 같은 Identity DB의 회원을 참조합니다. 회원별 토큰 조회를 위해 인덱스를 둡니다.
    user_id: Mapped[int] = mapped_column(
        BigInteger, ForeignKey("users.id"), nullable=False, index=True
    )

    # secrets.token_urlsafe()로 생성할 원문은 저장하지 않습니다.
    # SHA-256 hexdigest의 64자리 소문자 16진수만 저장하고, 해시 조회와 중복 방지를 지원합니다.
    token_hash: Mapped[str] = mapped_column(String(64), nullable=False, unique=True)

    # 각 토큰 기록의 생성 시각입니다. 교체된 새 토큰은 새로운 생성 시각을 갖습니다.
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )

    # 최초 로그인 시점 + 7일의 절대 만료 시각을 저장합니다.
    # 갱신할 때도 기존 토큰의 expires_at을 복사하도록 기본값을 두지 않습니다.
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)

    # NULL은 아직 폐기되지 않은 상태이며, 만료 여부는 expires_at과 별도로 검사합니다.
    # 교체 시 이전 행에 폐기 시각을 기록하고, 이전 해시는 재사용 거절을 위해 남겨둡니다.
    revoked_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )

    # 이전 토큰에서 자신을 교체한 새 토큰 기록을 가리킵니다.
    # UNIQUE로 하나의 새 토큰이 여러 이전 토큰의 교체 대상으로 연결되는 것을 막습니다.
    replaced_by_id: Mapped[int | None] = mapped_column(
        BigInteger,
        ForeignKey("refresh_tokens.id"),
        nullable=True,
        unique=True,
    )

    # 저장 형식과 교체 상태의 일관성을 검사합니다.
    # 중복 사용 방지를 위한 기존 행 잠금·검증·교체는 services.py에서 한 트랜잭션으로 처리합니다.
    __table_args__ = (
        CheckConstraint("token_hash ~ '^[0-9a-f]{64}$'", name="token_hash_format"),
        CheckConstraint("expires_at > created_at", name="expiry_after_creation"),
        CheckConstraint(
            "replaced_by_id IS NULL OR replaced_by_id <> id",
            name="replacement_not_self",
        ),
        CheckConstraint(
            "replaced_by_id IS NULL OR revoked_at IS NOT NULL",
            name="replacement_requires_revocation",
        ),
    )
