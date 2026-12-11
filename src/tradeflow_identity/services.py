"""회원가입·로그인·토큰 갱신·로그아웃과 트랜잭션을 처리합니다."""

from dataclasses import dataclass
from datetime import UTC, datetime
import re
from secrets import token_urlsafe

from psycopg.errors import UniqueViolation
from pydantic import SecretStr
from sqlalchemy import func, select
from sqlalchemy.exc import IntegrityError, SQLAlchemyError
from sqlalchemy.orm import Session

from tradeflow_identity.models import RefreshToken, User
from tradeflow_identity.schemas import LoginRequest, SignupRequest
from tradeflow_identity.security import hash_password, verify_password
from tradeflow_identity.tokens import (
    calculate_refresh_token_expires_at,
    create_access_token,
    create_refresh_token,
    hash_refresh_token,
)


# 존재하지 않는 아이디도 해시 검증을 수행하도록 더미 해시를 프로세스마다 한 번 준비합니다.
# 아이디 유무에 따라 비밀번호 검증 시간이 크게 달라지는 것을 줄이기 위한 값입니다.
_dummy_password_hash = hash_password(token_urlsafe(32))


class UsernameAlreadyExistsError(Exception):
    """이미 사용 중인 로그인 아이디로 가입을 요청했습니다."""


class NicknameAlreadyExistsError(Exception):
    """대소문자를 구분하지 않고 같은 닉네임이 이미 존재합니다."""


class InvalidCredentialsError(Exception):
    """로그인 아이디 또는 비밀번호가 일치하지 않습니다."""


class InvalidRefreshTokenError(Exception):
    """Refresh Token이 없거나 만료·폐기·형식 오류로 사용할 수 없습니다."""


# 로그인과 갱신이 함께 사용하는 내부 발급 결과입니다. HTTP 전달 방식은 라우터가 담당합니다.
# SecretStr로 감싸 객체를 출력해도 토큰 원문이 로그에 드러나지 않도록 합니다.
@dataclass(frozen=True)
class TokenResult:
    user_id: int
    access_token: SecretStr
    refresh_token: SecretStr
    refresh_token_expires_at: datetime


def authenticate_user(session: Session, request: LoginRequest) -> User:
    """아이디와 비밀번호를 확인하고 인증에 성공한 회원 객체를 반환합니다."""

    # LoginRequest가 소문자로 정규화한 아이디로 회원을 조회합니다.
    user = session.scalar(select(User).where(User.username == request.username))

    # 회원이 없을 때도 더미 해시를 검증하고, 실제 회원이 있을 때는 저장된 해시를 사용합니다.
    password_hash = user.password_hash if user is not None else _dummy_password_hash
    password_matches = verify_password(
        request.password.get_secret_value(), password_hash
    )

    # 로그인 실패 이유를 하나의 메시지로 통일하고, 성공 시에만 회원 정보를 전달합니다.
    if user is None or not password_matches:
        raise InvalidCredentialsError("아이디 또는 비밀번호가 올바르지 않습니다.")

    return user


def login_user(session: Session, request: LoginRequest) -> TokenResult:
    """회원 인증 후 토큰을 발급하고, Refresh Token 해시 저장이 확정되면 반환합니다."""

    try:
        # 인증에 실패하면 토큰을 발급하거나 DB에 Refresh Token을 추가하지 않습니다.
        user = authenticate_user(session, request)
        logged_in_at = datetime.now(UTC)
        expires_at = calculate_refresh_token_expires_at(logged_in_at)

        # 서명 등 발급 과정이 실패하면 저장되지 않도록 두 토큰을 먼저 준비합니다.
        access_token = create_access_token(user.id)
        refresh_token = create_refresh_token()
        record = RefreshToken(
            user_id=user.id,
            token_hash=hash_refresh_token(refresh_token),
            expires_at=expires_at,
        )
        result = TokenResult(
            user_id=user.id,
            access_token=SecretStr(access_token),
            refresh_token=SecretStr(refresh_token),
            refresh_token_expires_at=expires_at,
        )

        # 원문은 저장하지 않습니다. 새 로그인은 폐기·교체 이력이 없는 새 기록을 만듭니다.
        # commit이 성공하기 전에는 호출자에게 발급 결과를 돌려주지 않습니다.
        session.add(record)
        session.commit()
    except Exception:
        # 인증·키 로딩·DB 저장 중 실패하면 트랜잭션을 정리하고 원래 예외를 전달합니다.
        session.rollback()
        raise

    return result


def refresh_user_tokens(session: Session, token: str | None) -> TokenResult:
    """이전 토큰 행을 잠근 뒤 검증·폐기·새 토큰 저장을 한 트랜잭션으로 확정합니다."""

    message = "유효하지 않거나 만료된 Refresh Token입니다."
    try:
        # 발급 형식이 아닌 값과 누락은 같은 인증 오류로 처리하고 원문을 오류에 담지 않습니다.
        if token is None or re.fullmatch(r"[A-Za-z0-9_-]{43}", token) is None:
            raise InvalidRefreshTokenError(message)

        # 같은 토큰의 동시 갱신은 이 행 잠금에서 대기합니다. 잠금을 얻은 후 상태를 검사합니다.
        # 세션에 이미 조회한 객체가 있어도 DB의 최신 상태로 덮어씁니다.
        previous = session.scalar(
            select(RefreshToken)
            .where(RefreshToken.token_hash == hash_refresh_token(token))
            .with_for_update()
            .execution_options(populate_existing=True)
        )
        now = datetime.now(UTC)
        if (
            previous is None or previous.expires_at <= now
            or previous.revoked_at is not None or previous.replaced_by_id is not None
        ):
            raise InvalidRefreshTokenError(message)

        # 만료 시각은 재계산하지 않고 최초 로그인에서 정한 값을 그대로 복사합니다.
        access_token = create_access_token(previous.user_id)
        refresh_token = create_refresh_token()
        replacement = RefreshToken(
            user_id=previous.user_id,
            token_hash=hash_refresh_token(refresh_token),
            expires_at=previous.expires_at,
        )
        result = TokenResult(
            user_id=previous.user_id,
            access_token=SecretStr(access_token),
            refresh_token=SecretStr(refresh_token),
            refresh_token_expires_at=previous.expires_at,
        )
        session.add(replacement)
        # flush는 새 행의 ID를 얻기 위한 INSERT이며, 아직 트랜잭션을 확정하지 않습니다.
        session.flush()
        previous.revoked_at = now
        previous.replaced_by_id = replacement.id
        session.commit()
    except Exception:
        # 새 토큰 생성·저장·이전 행 변경 중 실패하면 모두 되돌려 이전 토큰도 유지합니다.
        session.rollback()
        raise

    return result


def logout_user(session: Session, token: str | None) -> None:
    """현재 로그인에서 이어진 Refresh Token을 폐기합니다. 반복 요청도 성공합니다."""

    # 쿠키 누락·잘못된 형식은 이미 로그아웃한 상태처럼 처리하고 DB를 조회하지 않습니다.
    if token is None or re.fullmatch(r"[A-Za-z0-9_-]{43}", token) is None:
        return

    try:
        # 갱신과 같은 행 잠금을 사용해 폐기와 교체가 서로의 상태를 덮어쓰지 않게 합니다.
        record = session.scalar(
            select(RefreshToken)
            .where(RefreshToken.token_hash == hash_refresh_token(token))
            .with_for_update()
            .execution_options(populate_existing=True)
        )
        now = datetime.now(UTC)
        while record is not None:
            if record.revoked_at is None:
                record.revoked_at = now
            if record.replaced_by_id is None:
                break
            # 갱신이 먼저 끝났다면 교체된 새 토큰까지 따라가서 폐기합니다.
            # 같은 회원의 다른 로그인·기기에서 발급한 토큰은 건드리지 않습니다.
            record = session.scalar(
                select(RefreshToken)
                .where(RefreshToken.id == record.replaced_by_id)
                .with_for_update()
                .execution_options(populate_existing=True)
            )
        session.commit()
    except Exception:
        # DB 폐기에 실패하면 쿠키 삭제도 진행하지 않도록 예외를 호출자에게 전달합니다.
        session.rollback()
        raise


def register_user(session: Session, request: SignupRequest) -> User:
    """검증된 가입 입력으로 회원을 생성하고 저장이 확정된 객체를 반환합니다."""

    # schemas.py에서 소문자로 정규화한 아이디가 이미 사용 중인지 확인합니다.
    existing_id = session.scalar(select(User.id).where(User.username == request.username))
    if existing_id is not None:
        raise UsernameAlreadyExistsError("이미 사용 중인 아이디입니다.")

    # DB의 UNIQUE 인덱스와 같은 PostgreSQL lower() 규칙으로 닉네임을 비교합니다.
    # 저장할 닉네임에는 입력한 대소문자를 그대로 유지합니다.
    existing_id = session.scalar(
        select(User.id).where(func.lower(User.nickname) == func.lower(request.nickname))
    )
    if existing_id is not None:
        raise NicknameAlreadyExistsError("이미 사용 중인 닉네임입니다. 다른 닉네임을 입력해 주세요.")

    # SecretStr에서 원문을 꺼내 해싱하고, 회원 객체에는 해시 문자열을 담습니다.
    user = User(
        username=request.username,
        nickname=request.nickname,
        password_hash=hash_password(request.password.get_secret_value()),
    )

    try:
        # add는 저장 대상을 세션에 등록하며, commit은 INSERT와 트랜잭션 확정을 수행합니다.
        # PostgreSQL의 INSERT RETURNING으로 id와 created_at도 회원 객체에 반영됩니다.
        session.add(user)
        session.commit()
    except IntegrityError as error:
        # 사전 조회를 통과한 동시 가입도 DB의 UNIQUE 제약에서 최종적으로 차단됩니다.
        # 실패한 트랜잭션을 먼저 정리하고, 위반한 제약조건에 맞는 오류를 전달합니다.
        session.rollback()
        if isinstance(error.orig, UniqueViolation):
            constraint_name = error.orig.diag.constraint_name
            if constraint_name == "uq_users_username":
                raise UsernameAlreadyExistsError("이미 사용 중인 아이디입니다.") from None
            if constraint_name == "uq_users_nickname_lower":
                raise NicknameAlreadyExistsError(
                    "이미 사용 중인 닉네임입니다. 다른 닉네임을 입력해 주세요."
                ) from None
        raise
    except SQLAlchemyError:
        # 연결 오류 등 다른 DB 저장 실패도 트랜잭션을 정리한 뒤 호출자에게 전달합니다.
        session.rollback()
        raise

    return user
