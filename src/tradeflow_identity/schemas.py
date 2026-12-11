"""회원가입·로그인 API의 입력과 응답 형식을 정의합니다."""

from datetime import datetime
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, SecretStr, field_serializer, field_validator


class SignupRequest(BaseModel):
    """회원가입에 필요한 입력을 검사합니다."""

    # 가입에 필요한 필드만 받고, 검증 예외를 문자열로 출력할 때 입력값을 가립니다.
    model_config = ConfigDict(extra="forbid", hide_input_in_errors=True)

    # DB에 저장할 수 있는 길이와 문자만 받습니다. 아이디의 대문자는 검증 후 소문자로 바꿉니다.
    username: str = Field(min_length=4, max_length=20, pattern=r"^[A-Za-z0-9_]+$")
    nickname: str = Field(min_length=2, max_length=20)

    # 비밀번호는 8~20자로 제한하고, 객체를 출력할 때는 원문을 가립니다.
    password: SecretStr = Field(min_length=8, max_length=20)

    @field_validator("username")
    @classmethod
    def normalize_username(cls, value: str) -> str:
        """대소문자가 다른 아이디도 같은 값으로 저장되도록 정규화합니다."""
        return value.lower()

    @field_validator("nickname")
    @classmethod
    def validate_nickname(cls, value: str) -> str:
        """공백뿐인 닉네임을 거절하고, 유효한 닉네임은 입력한 그대로 사용합니다."""
        if not value.strip():
            raise ValueError("닉네임을 입력해 주세요.")
        return value


class LoginRequest(BaseModel):
    """로그인에 필요한 아이디와 비밀번호의 입력 형식을 검사합니다."""

    # 로그인에 필요한 필드만 받고, 검증 예외의 문자열 표현에서 입력값을 가립니다.
    model_config = ConfigDict(extra="forbid", hide_input_in_errors=True)

    # 아이디는 영문·숫자·밑줄로 이루어진 4~20자를 받습니다.
    # 비밀번호는 회원가입과 동일하게 8~20자를 받고, 출력 시 SecretStr로 가립니다.
    username: str = Field(min_length=4, max_length=20, pattern=r"^[A-Za-z0-9_]+$")
    password: SecretStr = Field(min_length=8, max_length=20)

    @field_validator("username")
    @classmethod
    def normalize_username(cls, value: str) -> str:
        """가입 때와 같은 소문자 아이디로 회원을 조회할 수 있게 정규화합니다."""
        return value.lower()


class UserResponse(BaseModel):
    """회원가입·내 정보 조회 시 공개할 회원 정보만 정의합니다."""

    # SQLAlchemy User 객체에서 응답에 선언한 속성만 읽습니다.
    model_config = ConfigDict(from_attributes=True)

    id: int
    username: str
    nickname: str
    created_at: datetime


class TokenResponse(BaseModel):
    """로그인·갱신 성공 시 회원 ID와 API 요청에 사용할 Access Token을 전달합니다."""

    user_id: int
    access_token: SecretStr
    token_type: Literal["bearer"] = "bearer"
    expires_in: int = Field(gt=0, description="Access Token의 유효기간(초)")

    # Python 객체 출력에서는 가리고, 클라이언트로 보내는 JSON에만 실제 토큰을 담습니다.
    @field_serializer("access_token", when_used="json")
    def serialize_access_token(self, value: SecretStr) -> str:
        return value.get_secret_value()
