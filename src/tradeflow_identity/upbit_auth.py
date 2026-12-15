"""Upbit에 보내는 요청마다 별도의 JWT 인증 헤더를 생성합니다."""

import hashlib
from uuid import uuid4

import jwt
from pydantic import SecretStr

from tradeflow_identity.exchange_schemas import UpbitConnectionRequest


def create_upbit_authorization(
    credentials: UpbitConnectionRequest, *, query_string: str = ""
) -> SecretStr:
    """키 쌍과 요청 내용을 서명하고 출력 시 마스킹되는 Bearer 헤더 값을 반환합니다."""
    # TradeFlow 로그인용 RS256 JWT와는 별개입니다. Upbit Secret Key로 HS512 서명합니다.
    # 요청마다 nonce를 새로 만들며 토큰을 캐시하거나 여러 요청에서 재사용하지 않습니다.
    payload = {
        "access_key": credentials.access_key.get_secret_value(),
        "nonce": str(uuid4()),
    }

    # 파라미터·본문이 있는 요청만 해시를 포함합니다. 호출자가 실제 전송 순서를 유지한
    # URL 인코딩 전 쿼리 문자열을 넘겨야 하며 이 함수에서 정렬·인코딩하지 않습니다.
    if query_string:
        payload["query_hash"] = hashlib.sha512(query_string.encode("utf-8")).hexdigest()
        payload["query_hash_alg"] = "SHA512"

    # Upbit Secret Key는 Base64 디코딩 없이 사용합니다. JWT는 서명이며 암호화가 아니므로
    # Access Key가 포함된 결과도 민감정보로 취급하고 원문을 로그·응답에 넣지 않습니다.
    token = jwt.encode(
        payload, credentials.secret_key.get_secret_value(), algorithm="HS512"
    )
    return SecretStr(f"Bearer {token}")
