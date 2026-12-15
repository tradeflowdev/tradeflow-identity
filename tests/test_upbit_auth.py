"""외부 요청 없이 Upbit JWT 서명·요청 해시·nonce 재사용 방지를 검증합니다."""

import hashlib
from uuid import UUID

import jwt
import pytest

from tradeflow_identity.exchange_schemas import UpbitConnectionRequest
from tradeflow_identity.upbit_auth import create_upbit_authorization


@pytest.fixture
def credentials():
    # 실제 Upbit 키가 아닌 테스트 전용 문자열입니다.
    return UpbitConnectionRequest(access_key="test-access", secret_key="test-secret-" * 8)


def decode_header(header, credentials):
    scheme, token = header.get_secret_value().split(" ", 1)
    assert scheme == "Bearer"
    return jwt.decode(token, credentials.secret_key.get_secret_value(), algorithms=["HS512"])


def test_header_uses_upbit_key_and_new_nonce_without_query_hash(credentials):
    first = create_upbit_authorization(credentials)
    second = create_upbit_authorization(credentials)
    payload = decode_header(first, credentials)
    assert set(payload) == {"access_key", "nonce"}
    assert payload["access_key"] == credentials.access_key.get_secret_value()
    assert UUID(payload["nonce"]).version == 4
    assert payload["nonce"] != decode_header(second, credentials)["nonce"]
    assert first.get_secret_value() not in repr(first)


def test_query_hash_preserves_parameter_order_and_unencoded_arrays(credentials):
    query = "market=KRW-BTC&states[]=wait&states[]=watch"
    payload = decode_header(create_upbit_authorization(credentials, query_string=query), credentials)
    assert payload["query_hash_alg"] == "SHA512"
    assert payload["query_hash"] == hashlib.sha512(query.encode()).hexdigest()
    reordered = "states[]=wait&states[]=watch&market=KRW-BTC"
    assert payload["query_hash"] != hashlib.sha512(reordered.encode()).hexdigest()


def test_wrong_secret_cannot_verify_upbit_signature(credentials):
    header = create_upbit_authorization(credentials)
    token = header.get_secret_value().split(" ", 1)[1]
    with pytest.raises(jwt.InvalidSignatureError):
        jwt.decode(token, "other-test-secret-" * 8, algorithms=["HS512"])
