"""Envelope Encryption의 데이터 키를 보호하는 교체 가능한 경계입니다."""

import secrets
from pathlib import Path
from typing import Protocol

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM


class KeyDecryptionError(Exception):
    """키 불일치·암호문 변조 등으로 안전하게 복호화할 수 없을 때 발생합니다."""


class DataKeyProtector(Protocol):
    """로컬과 향후 KMS 구현이 공통으로 제공할 데이터 키 보호 기능입니다."""

    def wrap(self, data_key: bytes, *, context: bytes) -> bytes:
        """데이터 키를 암호화해 DB에 저장 가능한 바이트로 반환합니다."""
        ...

    def unwrap(self, wrapped_key: bytes, *, context: bytes) -> bytes:
        """동일한 사용자·용도 context를 확인하고 데이터 키를 복원합니다."""
        ...


class LocalDataKeyProtector:
    """로컬 개발에서만 사용할 구현입니다. 운영의 KMS 접근 제어를 재현하지는 않습니다."""

    # 저장 형식을 구분하고, 다른 용도의 암호문을 데이터 키로 사용하지 못하게 합니다.
    _PREFIX = b"TF-LOCAL-KEY-v1\x00"
    _NONCE_SIZE = 12
    _KEY_SIZE = 32

    def __init__(self, master_key: bytes) -> None:
        # 마스터 키는 DB 밖에서 공급받습니다. 객체 출력에 키를 넣지 않습니다.
        if len(master_key) != self._KEY_SIZE:
            raise ValueError("로컬 마스터 키는 32바이트여야 합니다.")
        self._cipher = AESGCM(master_key)

    @classmethod
    def from_file(cls, path: Path) -> "LocalDataKeyProtector":
        """생성해 둔 바이너리 키를 읽습니다. 누락·오류 시 새 키를 자동 생성하지 않습니다."""
        try:
            master_key = path.read_bytes()
        except OSError:
            raise ValueError("로컬 마스터 키 파일을 읽을 수 없습니다.") from None
        return cls(master_key)

    def wrap(self, data_key: bytes, *, context: bytes) -> bytes:
        """AES-256-GCM으로 데이터 키를 암호화하고 nonce를 함께 보관합니다."""
        if len(data_key) != self._KEY_SIZE:
            raise ValueError("데이터 키는 32바이트여야 합니다.")
        # nonce는 비밀값이 아니며 매번 새로 생성합니다. context도 무결성 검증에 묶습니다.
        nonce = secrets.token_bytes(self._NONCE_SIZE)
        ciphertext = self._cipher.encrypt(nonce, data_key, self._PREFIX + context)
        return self._PREFIX + nonce + ciphertext

    def unwrap(self, wrapped_key: bytes, *, context: bytes) -> bytes:
        """변조·키 불일치·다른 context 사용 시 원문을 반환하지 않습니다."""
        # 32바이트 데이터 키와 GCM 검증 태그 16바이트가 포함된 형식만 받습니다.
        expected_size = len(self._PREFIX) + self._NONCE_SIZE + self._KEY_SIZE + 16
        if len(wrapped_key) != expected_size or not wrapped_key.startswith(self._PREFIX):
            raise KeyDecryptionError("데이터 키를 복호화할 수 없습니다.")
        offset = len(self._PREFIX)
        nonce = wrapped_key[offset:offset + self._NONCE_SIZE]
        ciphertext = wrapped_key[offset + self._NONCE_SIZE:]
        try:
            return self._cipher.decrypt(nonce, ciphertext, self._PREFIX + context)
        except InvalidTag:
            # 예외 메시지에는 암호문·키 원문을 포함하지 않습니다.
            raise KeyDecryptionError("데이터 키를 복호화할 수 없습니다.") from None
