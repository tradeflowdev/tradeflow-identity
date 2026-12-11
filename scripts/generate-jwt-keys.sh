#!/usr/bin/env bash
# 로컬 개발에 사용할 RS256 서명용 RSA 키 쌍을 생성합니다.
set -euo pipefail

# 어느 디렉터리에서 호출해도 Identity 저장소의 .secrets 아래에 생성합니다.
project_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
key_dir="$project_dir/.secrets"
private_key_path="$key_dir/jwt-private.pem"
public_key_path="$key_dir/jwt-public.pem"

# 기존 키를 교체하면 발급된 토큰의 검증에 영향을 주므로 덮어쓰지 않습니다.
if [[ -e "$private_key_path" || -e "$public_key_path" ]]; then
  printf '%s\n' 'JWT 키 파일이 이미 있습니다. 기존 키를 유지하고 생성을 중단합니다.' >&2
  exit 1
fi

# 새 디렉터리와 파일은 현재 사용자만 접근하도록 만들고 키 원문은 출력하지 않습니다.
umask 077
mkdir -p "$key_dir"
openssl genrsa -out "$private_key_path" 2048
openssl pkey -in "$private_key_path" -pubout -out "$public_key_path"

printf '%s\n' '로컬 JWT 키 쌍을 .secrets/jwt-private.pem과 .secrets/jwt-public.pem에 생성했습니다.'
