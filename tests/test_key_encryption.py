"""데이터 키 복원 및 변조·다른 사용자 context 사용 거절을 검증합니다."""

import secrets

import pytest

from tradeflow_identity.key_encryption import KeyDecryptionError, LocalDataKeyProtector


def test_wrap_restores_key_with_fresh_ciphertext():
    protector = LocalDataKeyProtector(secrets.token_bytes(32))
    key = secrets.token_bytes(32)
    context = b"tradeflow:upbit:user:1"
    first = protector.wrap(key, context=context)
    second = protector.wrap(key, context=context)
    assert first != second
    assert protector.unwrap(first, context=context) == key
    assert protector.unwrap(second, context=context) == key


@pytest.mark.parametrize("failure", ["master_key", "context", "tampered", "truncated"])
def test_unwrap_rejects_invalid_ciphertext(failure):
    protector = LocalDataKeyProtector(secrets.token_bytes(32))
    context = b"tradeflow:upbit:user:1"
    wrapped = protector.wrap(secrets.token_bytes(32), context=context)
    if failure == "master_key":
        protector = LocalDataKeyProtector(secrets.token_bytes(32))
    elif failure == "context":
        context = b"tradeflow:upbit:user:2"
    elif failure == "tampered":
        wrapped = wrapped[:-1] + bytes([wrapped[-1] ^ 1])
    else:
        wrapped = wrapped[:-1]
    with pytest.raises(KeyDecryptionError):
        protector.unwrap(wrapped, context=context)


def test_file_loader_preserves_existing_key(tmp_path):
    path = tmp_path / "master.key"
    master_key = secrets.token_bytes(32)
    path.write_bytes(master_key)
    key = secrets.token_bytes(32)
    wrapped = LocalDataKeyProtector.from_file(path).wrap(key, context=b"user:1")
    assert LocalDataKeyProtector.from_file(path).unwrap(wrapped, context=b"user:1") == key
    assert path.read_bytes() == master_key


@pytest.mark.parametrize("content", [None, b"invalid-key"])
def test_file_loader_never_recreates_missing_or_invalid_key(tmp_path, content):
    path = tmp_path / "master.key"
    if content is not None:
        path.write_bytes(content)
    with pytest.raises(ValueError):
        LocalDataKeyProtector.from_file(path)
    assert path.exists() == (content is not None)
    if content is not None:
        assert path.read_bytes() == content
