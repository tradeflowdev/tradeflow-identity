"""전략 활성화 전에 사용할 Upbit 인증·만료·필수 권한 검증입니다."""

from dataclasses import dataclass
from datetime import datetime, timezone
from hmac import compare_digest

from tradeflow_identity.exchange_schemas import UpbitConnectionRequest, UpbitOrderPermissionProbe
from tradeflow_identity.upbit_client import UpbitClient, UpbitClientError


@dataclass(frozen=True)
class UpbitAuthenticationResult:
    """키 원문 없이 인증 확인 시각과 만료 시각만 전달합니다. 권한 검증 결과는 아닙니다."""

    authenticated_at: datetime
    expires_at: datetime


@dataclass(frozen=True)
class UpbitReadPermissionsResult:
    """인증·조회 권한 확인 결과입니다. 주문하기 권한과 실전 사용 가능 여부는 포함하지 않습니다."""

    authentication: UpbitAuthenticationResult
    permissions: frozenset[str]


@dataclass(frozen=True)
class UpbitPermissionValidationResult:
    """인증과 세 권한의 확인 결과입니다. 전략 활성화·계좌 정합성 검증은 별도로 필요합니다."""

    authentication: UpbitAuthenticationResult
    permissions: frozenset[str]
    checked_at: datetime


async def validate_upbit_permissions(
    client: UpbitClient, credentials: UpbitConnectionRequest, probe: UpbitOrderPermissionProbe
) -> UpbitPermissionValidationResult:
    """활성화 전 인증·조회·주문 테스트가 모두 정상일 때만 세 권한 확인 결과를 반환합니다."""
    read_result = await validate_upbit_read_permissions(client, credentials)
    await client.check_order_create_permission(credentials, probe)
    # 여러 외부 요청 중 만료 시각이 지났다면 처음 조회 성공만으로 통과시키지 않습니다.
    checked_at = datetime.now(timezone.utc)
    if read_result.authentication.expires_at <= checked_at:
        raise UpbitClientError("key_expired", "Upbit API Key가 만료되었습니다. 새 키를 등록해 주세요.")
    # 테스트를 통과했다고 실제 주문을 생성하거나 키를 자동 저장하지 않습니다.
    return UpbitPermissionValidationResult(
        authentication=read_result.authentication,
        permissions=read_result.permissions | {"make_orders"},
        checked_at=checked_at,
    )


async def validate_upbit_read_permissions(
    client: UpbitClient, credentials: UpbitConnectionRequest
) -> UpbitReadPermissionsResult:
    """인증 확인 후 자산·주문 조회를 순서대로 수행하고 하나라도 실패하면 중단합니다."""
    authentication = await validate_upbit_authentication(client, credentials)
    await client.check_account_read_permission(credentials)
    await client.check_order_read_permission(credentials)
    return UpbitReadPermissionsResult(
        authentication=authentication,
        permissions=frozenset({"view_account", "view_orders"}),
    )


async def validate_upbit_authentication(
    client: UpbitClient, credentials: UpbitConnectionRequest
) -> UpbitAuthenticationResult:
    """인증 조회에 성공한 뒤 입력 키의 존재·만료를 확인합니다. 저장이나 주문은 하지 않습니다."""
    keys = await client.list_api_keys(credentials)
    # 다른 키가 목록에 있다는 이유로 입력 키를 정상으로 판단하지 않습니다.
    access_key = credentials.access_key.get_secret_value().encode("utf-8")
    matches = [
        key for key in keys
        if compare_digest(key.access_key.get_secret_value().encode("utf-8"), access_key)
    ]
    if not matches:
        raise UpbitClientError("authentication", "입력한 Upbit API Key를 확인할 수 없습니다.")
    if len(matches) != 1:
        raise UpbitClientError("invalid_response", "Upbit API Key 조회 결과를 확인할 수 없습니다.")

    # 서버 응답이 성공해도 응답 목록의 만료 시각을 확인하며, 시간대가 있는 값끼리 비교합니다.
    authenticated_at = datetime.now(timezone.utc)
    expires_at = matches[0].expire_at
    if expires_at <= authenticated_at:
        raise UpbitClientError("key_expired", "Upbit API Key가 만료되었습니다. 새 키를 등록해 주세요.")
    return UpbitAuthenticationResult(
        authenticated_at=authenticated_at, expires_at=expires_at,
    )
