"""Upbit 인증 조회와 외부 장애 분류를 담당합니다. 주문 기능은 제공하지 않습니다."""

from typing import Literal
from urllib.parse import urlencode

import httpx
from pydantic import AwareDatetime, BaseModel, ConfigDict, SecretStr

from tradeflow_identity.exchange_schemas import UpbitConnectionRequest, UpbitOrderPermissionProbe
from tradeflow_identity.upbit_auth import create_upbit_authorization


class UpbitApiKeyInfo(BaseModel):
    """키 목록 응답의 Access Key를 일반 출력에서 숨깁니다."""

    model_config = ConfigDict(hide_input_in_errors=True)
    access_key: SecretStr
    expire_at: AwareDatetime


ErrorKind = Literal[
    "key_expired", "authentication", "permission", "ip_restricted", "network",
    "rate_limited", "unavailable", "request_rejected", "invalid_response", "order_conditions",
]


class UpbitClientError(Exception):
    """외부 응답·요청 원문을 보관하지 않는 안전한 오류입니다."""

    def __init__(self, kind: ErrorKind, message: str) -> None:
        self.kind = kind
        super().__init__(message)


def _response_error(response: httpx.Response) -> UpbitClientError:
    """상태 코드와 알려진 error.name만 확인하고 거래소 메시지는 그대로 전달하지 않습니다."""
    if response.status_code in {418, 429}:
        return UpbitClientError("rate_limited", "Upbit 요청이 제한되었습니다. 잠시 후 다시 시도해 주세요.")
    if response.status_code >= 500:
        return UpbitClientError("unavailable", "Upbit 응답에 문제가 있습니다. 잠시 후 다시 시도해 주세요.")
    try:
        body = response.json()
        error = body.get("error") if isinstance(body, dict) else None
        name = error.get("name") if isinstance(error, dict) else None
    except ValueError:
        name = None
    if not isinstance(name, str):
        name = None
    # 주문 조건 오류만으로 권한이 없거나 정상이라고 확정하지 않습니다.
    if response.status_code in {400, 403} and name in {
        "insufficient_funds_bid", "insufficient_funds_ask", "under_min_total_bid",
        "under_min_total_ask", "over_krw_funds_bid", "market_offline", "notfoundmarket",
    }:
        return UpbitClientError(
            "order_conditions", "잔고·종목·주문금액 조건으로 주문하기 권한 검증을 완료하지 못했습니다."
        )
    # 모든 401을 키 무효화로 취급하지 않습니다. 서명·nonce·IP 설정 문제를 구분합니다.
    if response.status_code in {401, 403}:
        if name == "expired_access_key":
            return UpbitClientError("key_expired", "Upbit API Key가 만료되었습니다. 새 키를 등록해 주세요.")
        if name == "jwt_verification":
            return UpbitClientError("authentication", "Upbit 인증에 실패했습니다. 입력한 키 쌍을 확인해 주세요.")
        if name == "out_of_scope":
            return UpbitClientError("permission", "Upbit API Key에 필요한 권한이 없습니다.")
        if name == "no_authorization_ip":
            return UpbitClientError("ip_restricted", "Upbit API Key의 허용 IP 설정을 확인해 주세요.")
    return UpbitClientError("request_rejected", "Upbit 요청이 거절되었습니다. 요청 및 연결 설정을 확인해 주세요.")


class UpbitClient:
    """async with로 연결 풀을 열고 닫습니다. 한국 Upbit HTTPS 주소로만 요청합니다."""

    def __init__(self, *, transport: httpx.AsyncBaseTransport | None = None) -> None:
        # transport는 외부 호출 없는 테스트를 위한 경계입니다. 인증 헤더를 전역에 저장하지 않습니다.
        # 리다이렉트와 호스트 프록시 설정을 따르지 않으며 TLS 검증은 기본 활성 상태입니다.
        # 타임아웃은 현재 HTTPX 기본값을 사용합니다. 재시도 횟수·간격은 후속 단계에서 정합니다.
        self._http = httpx.AsyncClient(
            base_url="https://api.upbit.com", follow_redirects=False,
            trust_env=False, transport=transport,
        )

    async def __aenter__(self) -> "UpbitClient":
        await self._http.__aenter__()
        return self

    async def __aexit__(self, *args) -> None:
        await self._http.__aexit__(*args)

    async def list_api_keys(self, credentials: UpbitConnectionRequest) -> list[UpbitApiKeyInfo]:
        """별도 권한이 필요 없는 인증 조회입니다. 성공해도 주문 권한까지 검증한 것은 아닙니다."""
        body = await self._get_json("/v1/api_keys", credentials)
        try:
            if not isinstance(body, list):
                raise ValueError("키 목록 형식이 아닙니다.")
            return [UpbitApiKeyInfo.model_validate(item) for item in body]
        except ValueError:
            raise UpbitClientError("invalid_response", "Upbit 응답 형식을 확인할 수 없습니다.") from None

    async def check_account_read_permission(self, credentials: UpbitConnectionRequest) -> None:
        """잔고 조회 성공으로 자산조회 권한을 확인합니다. 잔고 원문은 반환·저장하지 않습니다."""
        await self._check_read_permission("/v1/accounts", credentials, "자산조회")

    async def check_order_read_permission(self, credentials: UpbitConnectionRequest) -> None:
        """체결 대기 주문 조회로 주문조회 권한만 확인합니다. 주문 유무·해제 가능 여부 판단은 아닙니다."""
        # 전체 페이지·예약 주문까지 수집하는 조회가 아니므로 연결 해제 조건 검사에 쓰지 않습니다.
        await self._check_read_permission("/v1/orders/open", credentials, "주문조회")

    async def check_order_create_permission(
        self, credentials: UpbitConnectionRequest, probe: UpbitOrderPermissionProbe
    ) -> None:
        """주문 생성 테스트의 정상 응답으로 주문하기 권한을 확인합니다. 실제 주문은 생성하지 않습니다."""
        body = {
            "market": probe.market, "side": "bid",
            "price": format(probe.quote_amount, "f"), "ord_type": "price",
        }
        # 입력은 영문·숫자·하이픈·소수점뿐이므로 urlencode 결과와 비인코딩 쿼리가 같습니다.
        # 서명한 본문과 실제 JSON 본문은 같은 dict의 순서·문자열 값을 사용합니다.
        authorization = create_upbit_authorization(credentials, query_string=urlencode(body))
        try:
            response = await self._http.post(
                "/v1/orders/test", json=body,
                headers={"Authorization": authorization.get_secret_value()},
            )
        except httpx.RequestError:
            raise UpbitClientError("network", "Upbit에 연결하지 못했습니다. 잠시 후 다시 시도해 주세요.") from None
        if response.status_code != 201:
            error = _response_error(response)
            if error.kind == "permission":
                raise UpbitClientError("permission", "Upbit API Key에 주문하기 권한이 필요합니다.")
            raise error
        try:
            result = response.json()
        except ValueError:
            raise UpbitClientError("invalid_response", "Upbit 응답 형식을 확인할 수 없습니다.") from None
        if (
            not isinstance(result, dict) or not isinstance(result.get("uuid"), str)
            or not result["uuid"] or result.get("market") != probe.market
            or result.get("side") != "bid" or result.get("ord_type") != "price"
        ):
            raise UpbitClientError("invalid_response", "Upbit 주문 테스트 응답을 확인할 수 없습니다.")
        # 테스트 UUID는 실제 주문 조회·취소에 쓸 수 없으므로 저장하거나 반환하지 않습니다.

    async def _check_read_permission(
        self, path: str, credentials: UpbitConnectionRequest, permission_name: str
    ) -> None:
        try:
            body = await self._get_json(path, credentials)
        except UpbitClientError as error:
            if error.kind == "permission":
                raise UpbitClientError("permission", f"Upbit API Key에 {permission_name} 권한이 필요합니다.") from None
            raise
        # 잔고나 주문이 0건인 계좌도 정상입니다. 목록 형식이 아닌 응답은 성공으로 취급하지 않습니다.
        if not isinstance(body, list) or any(not isinstance(item, dict) for item in body):
            raise UpbitClientError("invalid_response", "Upbit 응답 형식을 확인할 수 없습니다.")

    async def _get_json(self, path: str, credentials: UpbitConnectionRequest) -> object:
        """파라미터 없는 내부 조회 요청의 인증·전송·오류 처리를 공유합니다."""
        try:
            response = await self._http.get(
                path,
                headers={"Authorization": create_upbit_authorization(credentials).get_secret_value()},
            )
        except httpx.RequestError:
            # 타임아웃·연결 오류에 딸린 request 객체와 인증 헤더를 외부 예외에 전달하지 않습니다.
            raise UpbitClientError("network", "Upbit에 연결하지 못했습니다. 잠시 후 다시 시도해 주세요.") from None
        if response.status_code != 200:
            raise _response_error(response)
        try:
            return response.json()
        except ValueError:
            raise UpbitClientError("invalid_response", "Upbit 응답 형식을 확인할 수 없습니다.") from None
