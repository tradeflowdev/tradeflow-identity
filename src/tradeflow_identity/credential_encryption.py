"""Upbit 키 쌍과 이를 보호하는 데이터 키를 하나의 Envelope로 묶습니다."""

import base64
import json
import secrets

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from tradeflow_identity.exchange_schemas import UpbitConnectionRequest
from tradeflow_identity.config import Settings
from tradeflow_identity.key_encryption import (
    DataKeyProtector, KeyDecryptionError, LocalDataKeyProtector,
)


class CredentialDecryptionError(Exception):
    """저장된 키 쌍을 검증·복호화할 수 없을 때 발생합니다."""


def build_credential_encryption(settings: Settings) -> "CredentialEncryption":
    """현재 구현된 로컬 방식을 명시적으로 선택하고 운영에서의 사용은 거절합니다."""
    # KMS 구현은 후속 단계에서 연결합니다. 설정 오류를 로컬 키로 우회하지 않습니다.
    if settings.environment != "local" or settings.kms_key_arn is not None:
        raise ValueError("AWS KMS 암호화 구현은 아직 연결되지 않았습니다.")
    if settings.local_master_key_path is None:
        raise ValueError("로컬 마스터 키 파일 경로를 설정해야 합니다.")
    return CredentialEncryption(LocalDataKeyProtector.from_file(settings.local_master_key_path))


class CredentialEncryption:
    """키 보호 구현을 주입받아 로컬과 KMS에서 같은 암호화 흐름을 사용합니다."""

    _VERSION = 1
    _FIELDS = {"version", "wrapped_key", "nonce", "ciphertext"}

    def __init__(self, protector: DataKeyProtector) -> None:
        self._protector = protector

    def _context(self, user_id: int) -> bytes:
        # 사용자 ID는 인증된 회원에서 받아야 합니다. 다른 회원의 암호문 복사를 거절합니다.
        if type(user_id) is not int or user_id <= 0:
            raise ValueError("회원 ID는 양의 정수여야 합니다.")
        return f"tradeflow:identity:upbit:v{self._VERSION}:user:{user_id}".encode()

    def encrypt(self, credentials: UpbitConnectionRequest, *, user_id: int) -> bytes:
        """매번 새 데이터 키로 키 쌍을 암호화하고, 보호된 데이터 키를 함께 반환합니다."""
        context = self._context(user_id)
        data_key = AESGCM.generate_key(bit_length=256)
        nonce = secrets.token_bytes(12)
        # SecretStr의 마스킹 문자열이 아닌 실제 값을 이 암호화 경계 안에서만 꺼냅니다.
        plaintext = json.dumps({
            "access_key": credentials.access_key.get_secret_value(),
            "secret_key": credentials.secret_key.get_secret_value(),
        }).encode()
        ciphertext = AESGCM(data_key).encrypt(nonce, plaintext, context)
        wrapped_key = self._protector.wrap(data_key, context=context)

        # Base64는 바이너리를 JSON에 담기 위한 인코딩이며 암호화를 대신하지 않습니다.
        # 모델의 encrypted_credentials BYTEA 컬럼에 이 바이트 전체를 저장합니다.
        return json.dumps({
            "version": self._VERSION,
            "wrapped_key": base64.b64encode(wrapped_key).decode("ascii"),
            "nonce": base64.b64encode(nonce).decode("ascii"),
            "ciphertext": base64.b64encode(ciphertext).decode("ascii"),
        }, separators=(",", ":")).encode()

    def decrypt(self, envelope: bytes, *, user_id: int) -> UpbitConnectionRequest:
        """Envelope와 사용자 정보를 검증한 뒤 마스킹 가능한 키 쌍 객체로 복원합니다."""
        context = self._context(user_id)
        try:
            payload = json.loads(envelope)
            if (
                not isinstance(payload, dict) or set(payload) != self._FIELDS
                or type(payload["version"]) is not int
                or payload["version"] != self._VERSION
            ):
                raise ValueError("지원하지 않는 Envelope 형식입니다.")
            # 형식이 다른 데이터는 키 복호화 전에 거절합니다.
            decoded = {}
            for name in ("wrapped_key", "nonce", "ciphertext"):
                if not isinstance(payload[name], str):
                    raise ValueError("잘못된 바이너리 인코딩입니다.")
                decoded[name] = base64.b64decode(payload[name], validate=True)
            if len(decoded["nonce"]) != 12 or len(decoded["ciphertext"]) < 16:
                raise ValueError("잘못된 암호문 길이입니다.")
            data_key = self._protector.unwrap(decoded["wrapped_key"], context=context)
            plaintext = AESGCM(data_key).decrypt(
                decoded["nonce"], decoded["ciphertext"], context
            )
            return UpbitConnectionRequest.model_validate_json(plaintext)
        except (ValueError, TypeError, KeyDecryptionError, InvalidTag):
            # 내부 예외에 입력값이 포함될 수 있어 외부에는 고정 메시지만 전달합니다.
            raise CredentialDecryptionError("Upbit API 키를 복호화할 수 없습니다.") from None
