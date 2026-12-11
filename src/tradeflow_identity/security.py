"""Identity 서비스에서 사용할 비밀번호 해싱과 일치 여부 검증을 담당합니다."""

from pwdlib import PasswordHash


# 설치된 pwdlib의 권장 설정인 Argon2id를 사용합니다.
# 해싱 설정 객체는 프로세스 안에서 재사용합니다.
_password_hasher = PasswordHash.recommended()


def hash_password(password: str) -> str:
    """입력받은 비밀번호를 DB에 저장할 Argon2id 해시 문자열로 변환합니다."""

    # 길이와 형식 검증을 통과한 비밀번호를 그대로 해싱합니다.
    # 라이브러리가 호출마다 무작위 salt를 생성하므로 같은 비밀번호도 해시값이 달라집니다.
    # 반환값에는 알고리즘, 비용 설정, salt, 해시가 포함되어 이후 검증에 사용됩니다.
    return _password_hasher.hash(password)


def verify_password(password: str, password_hash: str) -> bool:
    """입력받은 비밀번호가 저장된 Argon2id 해시와 일치하는지 반환합니다."""

    # 저장된 해시에 포함된 salt와 비용 설정을 사용해 라이브러리가 검증합니다.
    # 새로 해싱한 문자열은 salt가 달라질 수 있으므로 문자열끼리 직접 비교하지 않습니다.
    return _password_hasher.verify(password, password_hash)
