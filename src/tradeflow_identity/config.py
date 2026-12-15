"""환경변수와 로컬 .env 파일에서 Identity 서비스 설정을 읽습니다."""

from functools import lru_cache
from typing import Literal
from urllib.parse import urlsplit

from pydantic import Field, FilePath, SecretStr, field_validator, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    """필요한 설정을 선언하고, 값을 읽을 때 필수 여부와 형식을 검사합니다."""

    # 서비스 전용 접두사로 환경변수를 구분합니다.
    # .env는 현재 작업 디렉터리에서 읽으며, 환경변수에 같은 값이 있으면 우선합니다.
    # .env에 다른 용도의 설정이 함께 있어도 이 클래스에 없는 항목은 무시합니다.
    model_config = SettingsConfigDict(
        env_prefix="TRADEFLOW_IDENTITY_",
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    # DB 접속 주소는 기본값 없이 필수로 받으며, 빈 문자열을 허용하지 않습니다.
    # 비밀번호가 포함될 수 있어 SecretStr로 일반 출력 시 원문을 가립니다.
    database_url: SecretStr = Field(min_length=1)

    # 토큰 헤더가 지정한 알고리즘을 따르지 않고 서비스가 허용한 RS256만 사용합니다.
    # 개인키는 Identity의 서명용, 공개키는 서명 검증용이며 키 내용 대신 경로를 받습니다.
    # FilePath는 실행 시 지정한 파일이 존재하는지도 검사합니다.
    jwt_algorithm: Literal["RS256"] = "RS256"
    jwt_private_key_path: FilePath
    jwt_public_key_path: FilePath

    # 이 토큰의 발급자와 사용 대상을 확인해 다른 용도의 토큰이 섞이지 않게 합니다.
    jwt_issuer: str = Field(default="tradeflow-identity", min_length=1)
    jwt_audience: str = Field(default="tradeflow-api", min_length=1)

    # Access는 API 요청 인증에, Refresh는 Access 재발급에 사용할 유효기간입니다.
    # 단위를 필드명에 명시하고 0 이하의 값은 설정 오류로 거절합니다.
    access_token_expire_minutes: int = Field(default=15, gt=0)
    refresh_token_expire_days: int = Field(default=7, gt=0)

    # 명시적으로 local을 선택할 때만 HTTP 쿠키를 허용합니다. 운영은 기본적으로 Secure입니다.
    environment: Literal["local", "production"] = "production"
    trusted_origins: list[str] = Field(default_factory=list)

    # Upbit 키 암호화에 사용할 리전과 KMS 키 ARN입니다. 암호화 키 원문은 받지 않습니다.
    # 아직 KMS를 준비하지 않아도 기존 회원 인증은 실행할 수 있도록 기본값은 None입니다.
    aws_region: str | None = Field(default=None, min_length=1)
    kms_key_arn: str | None = Field(default=None, min_length=1)

    # 로컬 Envelope Encryption 마스터 키의 파일 경로입니다. JWT PEM과 별도로 관리합니다.
    # 아직 키 등록 기능을 쓰지 않는 환경에서는 파일을 요구하지 않습니다.
    local_master_key_path: FilePath | None = None

    # Trading만 내부 키 조회 API를 호출할 수 있게 하는 별도의 서버 간 인증값입니다.
    # 사용자 JWT와 구분하며 미설정이면 내부 키 조회를 허용하지 않습니다.
    trading_service_token: SecretStr | None = Field(default=None, min_length=1)

    @field_validator("aws_region", "kms_key_arn")
    @classmethod
    def validate_kms_setting_whitespace(cls, value: str | None) -> str | None:
        """복사한 설정에 공백이 섞이면 AWS 호출 전에 거절합니다."""
        if value is not None and any(character.isspace() for character in value):
            raise ValueError("AWS 리전과 KMS 키 ARN에는 공백을 포함할 수 없습니다.")
        return value

    @model_validator(mode="after")
    def validate_kms_settings(self) -> "Settings":
        """암호화 설정을 사용할 때 리전과 키 식별자를 함께 요구합니다."""
        if (self.aws_region is None) != (self.kms_key_arn is None):
            raise ValueError("AWS 리전과 KMS 키 ARN은 함께 설정해야 합니다.")
        return self

    @field_validator("trusted_origins")
    @classmethod
    def validate_origins(cls, values: list[str]) -> list[str]:
        """와일드카드 대신 스킴·호스트·포트로 이루어진 정확한 출처만 허용합니다."""
        for value in values:
            parts = urlsplit(value)
            if (
                parts.scheme not in {"http", "https"} or not parts.hostname
                or parts.username is not None or parts.password is not None
                or parts.path or parts.query or parts.fragment
                or value != f"{parts.scheme}://{parts.netloc}" or "*" in value
            ):
                raise ValueError("허용 출처는 경로 없는 http(s)://호스트[:포트] 형식이어야 합니다.")
            _ = parts.port  # 잘못된 포트 번호도 설정 단계에서 거절합니다.
        return values

    @model_validator(mode="after")
    def validate_environment(self) -> "Settings":
        """운영 출처는 HTTPS를 요구하고 로컬 기본 목록은 운영에 적용하지 않습니다."""
        if self.environment == "local" and not self.trusted_origins:
            self.trusted_origins = [
                "http://localhost:5173", "http://127.0.0.1:5173",
                "http://localhost:8000", "http://127.0.0.1:8000",
            ]
        if self.environment == "production" and (
            not self.trusted_origins or any(not value.startswith("https://") for value in self.trusted_origins)
        ):
            raise ValueError("운영 환경은 HTTPS 허용 출처를 명시해야 합니다.")
        return self

    @property
    def refresh_cookie_secure(self) -> bool:
        """TLS 종료 프록시 뒤에서도 운영 쿠키에는 항상 Secure를 설정합니다."""
        return self.environment != "local"


# 프로세스 안에서 설정 객체를 재사용해, 호출할 때마다 .env를 다시 읽지 않습니다.
@lru_cache(maxsize=1)
def get_settings() -> Settings:
    return Settings()
