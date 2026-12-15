"""실제 키·외부 요청 없이 조회 경로의 인증·실패 분류·민감정보 보호를 검증합니다."""

import asyncio

import httpx
import jwt
import pytest

from tradeflow_identity.exchange_schemas import UpbitConnectionRequest
from tradeflow_identity.upbit_client import UpbitClient, UpbitClientError


KEYS = UpbitConnectionRequest(access_key="fake-client-access", secret_key="fake-client-secret-" * 8)


def run_request(handler):
    async def run():
        async with UpbitClient(transport=httpx.MockTransport(handler)) as client:
            return await client.list_api_keys(KEYS)
    return asyncio.run(run())


def test_signed_read_only_request_and_masked_result():
    def handler(request):
        assert request.method == "GET"
        assert str(request.url) == "https://api.upbit.com/v1/api_keys"
        token = request.headers["Authorization"].removeprefix("Bearer ")
        payload = jwt.decode(token, KEYS.secret_key.get_secret_value(), algorithms=["HS512"])
        assert payload["access_key"] == KEYS.access_key.get_secret_value()
        return httpx.Response(200, json=[{
            "access_key": "fake-client-access", "expire_at": "2027-01-01T00:00:00+09:00",
        }])
    result = run_request(handler)
    assert len(result) == 1
    assert result[0].access_key == KEYS.access_key
    assert "fake-client-access" not in repr(result)


@pytest.mark.parametrize("status,name,kind", [
    (401, "expired_access_key", "key_expired"),
    (401, "jwt_verification", "authentication"),
    (401, "out_of_scope", "permission"),
    (403, "out_of_scope", "permission"),
    (401, "no_authorization_ip", "ip_restricted"),
    (401, "nonce_used", "request_rejected"),
    (401, "unknown", "request_rejected"),
    (429, "expired_access_key", "rate_limited"),
    (418, "unknown", "rate_limited"),
    (503, "expired_access_key", "unavailable"),
])
def test_errors_are_classified_without_echoing_upbit_message(status, name, kind):
    def handler(request):
        return httpx.Response(status, json={"error": {"name": name, "message": "secret-response-marker"}})
    with pytest.raises(UpbitClientError) as caught:
        run_request(handler)
    assert caught.value.kind == kind
    assert "secret-response-marker" not in str(caught.value)
    assert "fake-client-access" not in repr(caught.value)


@pytest.mark.parametrize("error", [httpx.ReadTimeout, httpx.ConnectError])
def test_network_failure_does_not_mean_invalid_key(error):
    def handler(request):
        raise error("secret-exception-marker", request=request)
    with pytest.raises(UpbitClientError) as caught:
        run_request(handler)
    assert caught.value.kind == "network"
    assert "secret-exception-marker" not in str(caught.value)
    assert not hasattr(caught.value, "request")


@pytest.mark.parametrize("body", [{}, [{"access_key": "sensitive-incomplete-value"}]])
def test_invalid_success_response_is_not_accepted_or_exposed(body):
    with pytest.raises(UpbitClientError) as caught:
        run_request(lambda request: httpx.Response(200, json=body))
    assert caught.value.kind == "invalid_response"
    assert "sensitive-incomplete-value" not in str(caught.value)


def test_redirect_is_not_followed_with_credentials():
    calls = []
    def handler(request):
        calls.append(request)
        return httpx.Response(302, headers={"Location": "https://example.com/"})
    with pytest.raises(UpbitClientError):
        run_request(handler)
    assert len(calls) == 1
