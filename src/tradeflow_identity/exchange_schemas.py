"""거래소 계정 연결 API에서 받을 입력 형식을 정의합니다."""

from pydantic import BaseModel, ConfigDict, Field, SecretStr, field_validator


class UpbitConnectionRequest(BaseModel):
    """로그인한 회원이 연결할 Upbit API 키 쌍입니다."""

    # 회원 ID는 요청으로 받지 않고 인증된 사용자 정보에서 가져올 예정입니다.
    # 정의하지 않은 필드는 거절하고 검증 예외 문자열에서 입력값을 가립니다.
    model_config = ConfigDict(extra="forbid", hide_input_in_errors=True)

    # SecretStr은 객체 출력 시 키를 가립니다. DB 암호화는 별도 단계에서 처리합니다.
    access_key: SecretStr = Field(min_length=1)
    secret_key: SecretStr = Field(min_length=1)

    @field_validator("access_key", "secret_key")
    @classmethod
    def validate_key_whitespace(cls, value: SecretStr) -> SecretStr:
        """붙여넣기 공백을 거절하며 키 원문을 임의로 바꾸지 않습니다."""
        if any(character.isspace() for character in value.get_secret_value()):
            raise ValueError("API 키에는 공백을 포함할 수 없습니다.")
        return value
