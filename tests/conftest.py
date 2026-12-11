"""토큰·인증 API 테스트에서 사용할 임시 RSA 키와 설정입니다."""

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
import pytest

from tradeflow_identity.config import Settings
from tradeflow_identity import tokens


@pytest.fixture
def token_settings(tmp_path, monkeypatch):
    """로컬 개발 키와 DB를 사용하지 않고 테스트 전용 키 쌍을 준비합니다."""

    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    private_path = tmp_path / "private.pem"
    public_path = tmp_path / "public.pem"
    private_path.write_bytes(
        private_key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    public_path.write_bytes(
        private_key.public_key().public_bytes(
            serialization.Encoding.PEM,
            serialization.PublicFormat.SubjectPublicKeyInfo,
        )
    )
    private_path.chmod(0o600)
    public_path.chmod(0o600)
    settings = Settings(
        environment="local",
        _env_file=None,
        database_url="postgresql+psycopg://test:test@localhost/test",
        jwt_private_key_path=private_path,
        jwt_public_key_path=public_path,
        jwt_issuer="test-identity",
        jwt_audience="test-api",
        access_token_expire_minutes=15,
    )
    monkeypatch.setattr(tokens, "get_settings", lambda: settings)
    tokens._load_private_key.cache_clear()
    tokens._load_public_key.cache_clear()
    yield settings
    tokens._load_private_key.cache_clear()
    tokens._load_public_key.cache_clear()
