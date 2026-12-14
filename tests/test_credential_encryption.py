"""Envelope의 왕복 복원과 사용자 간 암호문 교환·변조 거절을 검증합니다."""

import base64
import json
import secrets

import pytest

from tradeflow_identity.credential_encryption import (
    CredentialDecryptionError,
    CredentialEncryption,
    build_credential_encryption,
)
from tradeflow_identity.exchange_schemas import UpbitConnectionRequest
from tradeflow_identity.key_encryption import LocalDataKeyProtector


@pytest.fixture
def encryption():
    return CredentialEncryption(LocalDataKeyProtector(secrets.token_bytes(32)))


def encrypt_sample(encryption):
    # 실제 거래소 키를 사용하지 않고 매 테스트에서 가상의 키 쌍을 암호화합니다.
    keys = UpbitConnectionRequest(access_key="test-access-key", secret_key="test-secret-key")
    return keys, encryption.encrypt(keys, user_id=1)


def test_credentials_round_trip_without_plaintext_in_envelope(encryption):
    keys, envelope = encrypt_sample(encryption)
    assert b"test-access-key" not in envelope
    assert b"test-secret-key" not in envelope
    assert encryption.decrypt(envelope, user_id=1) == keys
    assert encryption.encrypt(keys, user_id=1) != envelope
    assert "test-secret-key" not in repr(encryption.decrypt(envelope, user_id=1))


@pytest.mark.parametrize("failure", ["user", "master_key", "wrapped_key", "nonce",
                                     "ciphertext", "version", "malformed"])
def test_credentials_reject_mismatch_or_corruption(encryption, failure):
    _, envelope = encrypt_sample(encryption)
    user_id = 1
    payload = json.loads(envelope)
    if failure == "user":
        user_id = 2
    elif failure == "master_key":
        encryption = CredentialEncryption(LocalDataKeyProtector(secrets.token_bytes(32)))
    elif failure in {"wrapped_key", "nonce", "ciphertext"}:
        value = base64.b64decode(payload[failure])
        payload[failure] = base64.b64encode(bytes([value[0] ^ 1]) + value[1:]).decode()
        envelope = json.dumps(payload).encode()
    elif failure == "version":
        payload["version"] = 2
        envelope = json.dumps(payload).encode()
    else:
        envelope = b"not-json"
    with pytest.raises(CredentialDecryptionError, match="Upbit API"):
        encryption.decrypt(envelope, user_id=user_id)


def test_local_factory_loads_persisted_key(token_settings, tmp_path):
    path = tmp_path / "master.key"
    path.write_bytes(secrets.token_bytes(32))
    settings = token_settings.model_copy(update={"local_master_key_path": path})
    encryption = build_credential_encryption(settings)
    keys, envelope = encrypt_sample(encryption)
    assert build_credential_encryption(settings).decrypt(envelope, user_id=1) == keys


@pytest.mark.parametrize("updates", [
    {"environment": "production"},
    {"kms_key_arn": "configured-kms-key", "aws_region": "ap-northeast-2"},
])
def test_factory_never_falls_back_to_local_for_production_or_kms(token_settings, updates):
    with pytest.raises(ValueError, match="KMS"):
        build_credential_encryption(token_settings.model_copy(update=updates))
