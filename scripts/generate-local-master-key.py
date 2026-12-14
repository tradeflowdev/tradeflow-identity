"""로컬 개발용 마스터 키를 생성하며 기존 파일은 덮어쓰지 않습니다."""

import os
from pathlib import Path
import secrets


def main() -> None:
    # 실행 위치에 관계없이 Identity의 Git 제외 디렉터리를 사용합니다.
    key_dir = Path(__file__).resolve().parent.parent / ".secrets"
    key_path = key_dir / "upbit-master.key"
    key_dir.mkdir(mode=0o700, parents=True, exist_ok=True)

    # 배타적 생성으로 동시 실행에서도 기존 마스터 키를 교체하지 않습니다.
    try:
        descriptor = os.open(key_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    except FileExistsError:
        if key_path.is_symlink() or not key_path.is_file() or key_path.stat().st_size != 32:
            raise SystemExit("기존 마스터 키 파일 형식이 올바르지 않습니다. 파일을 유지합니다.")
        print("로컬 마스터 키가 이미 있습니다. 기존 파일을 유지합니다.")
        return

    # AES-256용 32바이트 난수를 저장하고 원문은 터미널에 출력하지 않습니다.
    with os.fdopen(descriptor, "wb") as key_file:
        key_file.write(secrets.token_bytes(32))
    print("로컬 마스터 키를 .secrets/upbit-master.key에 생성했습니다.")


if __name__ == "__main__":
    main()
