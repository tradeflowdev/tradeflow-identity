"""실제 클라이언트 경로로 인증 확인을 검증하되 외부 Upbit 요청은 대체합니다."""

import asyncio
import hashlib
import json
from datetime import datetime, timedelta, timezone
from urllib.parse import urlencode

import httpx
import jwt
import pytest

from tradeflow_identity.exchange_schemas import UpbitConnectionRequest, UpbitOrderPermissionProbe
from tradeflow_identity.upbit_client import UpbitClient, UpbitClientError
from tradeflow_identity.upbit_validation import (
    validate_upbit_authentication, validate_upbit_read_permissions, validate_upbit_permissions,
)


KEYS = UpbitConnectionRequest(access_key="test-validation-access", secret_key="test-validation-secret-" * 8)


def validate_with_response(body):
    async def run():
        transport = httpx.MockTransport(lambda request: httpx.Response(200, json=body))
        async with UpbitClient(transport=transport) as client:
            return await validate_upbit_authentication(client, KEYS)
    return asyncio.run(run())


def key_entry(access_key="test-validation-access", *, expired=False):
    expires_at = datetime.now(timezone.utc) + timedelta(days=-1 if expired else 1)
    return {"access_key": access_key, "expire_at": expires_at.isoformat()}


def test_matches_input_key_and_returns_only_authentication_metadata():
    # 다른 키가 앞에 있어도 입력 키를 찾아야 하며 유효한 다른 키로 만료를 대체하지 않습니다.
    result = validate_with_response([key_entry("another-key"), key_entry()])
    assert result.authenticated_at < result.expires_at
    assert "test-validation-access" not in repr(result)
    assert not hasattr(result, "permissions")


@pytest.mark.parametrize("body,kind", [
    ([], "authentication"),
    ([key_entry("another-key")], "authentication"),
    ([key_entry(), key_entry()], "invalid_response"),
    ([key_entry(expired=True), key_entry("another-key")], "key_expired"),
])
def test_unconfirmed_input_key_never_passes_validation(body, kind):
    with pytest.raises(UpbitClientError) as caught:
        validate_with_response(body)
    assert caught.value.kind == kind


def test_network_error_is_propagated_without_key_invalidation():
    def handler(request):
        raise httpx.ReadTimeout("test timeout", request=request)
    async def run():
        async with UpbitClient(transport=httpx.MockTransport(handler)) as client:
            return await validate_upbit_authentication(client, KEYS)
    with pytest.raises(UpbitClientError) as caught:
        asyncio.run(run())
    assert caught.value.kind == "network"


def run_read_permissions(handler):
    async def run():
        async with UpbitClient(transport=httpx.MockTransport(handler)) as client:
            return await validate_upbit_read_permissions(client, KEYS)
    return asyncio.run(run())


def test_read_permissions_only_use_get_and_fresh_authorization():
    requests = []
    def handler(request):
        requests.append(request)
        body = [key_entry()] if request.url.path == "/v1/api_keys" else []
        return httpx.Response(200, json=body)
    result = run_read_permissions(handler)
    assert [r.url.path for r in requests] == ["/v1/api_keys", "/v1/accounts", "/v1/orders/open"]
    assert all(r.method == "GET" for r in requests)
    assert len({r.headers["Authorization"] for r in requests}) == 3
    assert result.permissions == frozenset({"view_account", "view_orders"})
    assert "make_orders" not in result.permissions


@pytest.mark.parametrize("denied_path,permission", [
    ("/v1/accounts", "자산조회"), ("/v1/orders/open", "주문조회"),
])
def test_missing_read_permission_stops_validation(denied_path, permission):
    paths = []
    def handler(request):
        paths.append(request.url.path)
        if request.url.path == denied_path:
            return httpx.Response(403, json={"error": {"name": "out_of_scope", "message": "private"}})
        return httpx.Response(200, json=[key_entry()] if request.url.path == "/v1/api_keys" else [])
    with pytest.raises(UpbitClientError, match=permission) as caught:
        run_read_permissions(handler)
    assert caught.value.kind == "permission"
    assert paths[-1] == denied_path


def test_invalid_balance_response_does_not_confirm_permission():
    def handler(request):
        return httpx.Response(200, json=[key_entry()] if request.url.path == "/v1/api_keys" else {})
    with pytest.raises(UpbitClientError) as caught:
        run_read_permissions(handler)
    assert caught.value.kind == "invalid_response"


def run_all_permissions(handler):
    async def run():
        async with UpbitClient(transport=httpx.MockTransport(handler)) as client:
            # 가상 응답 검증용 조건이며 실제 API를 호출하지 않습니다. 운영 기본값이 아닙니다.
            probe = UpbitOrderPermissionProbe(market="KRW-BTC", quote_amount="5000")
            return await validate_upbit_permissions(client, KEYS, probe)
    return asyncio.run(run())


def successful_read_response(request):
    return httpx.Response(200, json=[key_entry()] if request.url.path == "/v1/api_keys" else [])


def test_all_permissions_signs_exact_test_body_and_never_calls_real_order_endpoint():
    requests = []
    def handler(request):
        requests.append(request)
        if request.method == "GET":
            return successful_read_response(request)
        assert request.method == "POST"
        assert str(request.url) == "https://api.upbit.com/v1/orders/test"
        body = json.loads(request.content)
        assert body == {"market": "KRW-BTC", "side": "bid", "price": "5000", "ord_type": "price"}
        payload = jwt.decode(
            request.headers["Authorization"].removeprefix("Bearer "),
            KEYS.secret_key.get_secret_value(), algorithms=["HS512"],
        )
        assert payload["query_hash"] == hashlib.sha512(urlencode(body).encode()).hexdigest()
        assert payload["query_hash_alg"] == "SHA512"
        return httpx.Response(201, json=body | {"uuid": "fake-test-uuid"})
    result = run_all_permissions(handler)
    assert result.permissions == frozenset({"view_account", "view_orders", "make_orders"})
    assert len(requests) == 4
    assert len({r.headers["Authorization"] for r in requests}) == 4
    assert "fake-test-uuid" not in repr(result)
    assert "test-validation-access" not in repr(result)


@pytest.mark.parametrize("status,error_name,kind", [
    (403, "out_of_scope", "permission"),
    (400, "insufficient_funds_bid", "order_conditions"),
    (400, "under_min_total_bid", "order_conditions"),
    (403, "market_offline", "order_conditions"),
    (429, "too_many_requests", "rate_limited"),
])
def test_order_test_failure_never_returns_all_permissions(status, error_name, kind):
    def handler(request):
        if request.method == "GET":
            return successful_read_response(request)
        return httpx.Response(status, json={"error": {"name": error_name, "message": "private-marker"}})
    with pytest.raises(UpbitClientError) as caught:
        run_all_permissions(handler)
    assert caught.value.kind == kind
    assert "private-marker" not in str(caught.value)


@pytest.mark.parametrize("failure,kind", [("timeout", "network"), ("malformed", "invalid_response")])
def test_uncertain_test_result_never_confirms_permissions(failure, kind):
    def handler(request):
        if request.method == "GET":
            return successful_read_response(request)
        if failure == "timeout":
            raise httpx.ReadTimeout("private-timeout-marker", request=request)
        return httpx.Response(201, json={})
    with pytest.raises(UpbitClientError) as caught:
        run_all_permissions(handler)
    assert caught.value.kind == kind
    assert "private-timeout-marker" not in str(caught.value)
