# TradeFlow Identity

회원·Access/Refresh 인증·Upbit 키 등록과 암호화 보관을 소유합니다. 전역 동작은 [요구사항/정책](https://github.com/tradeflowdev/tradeflow-docs), 환경/키 파일 준비는 [Infra](https://github.com/tradeflowdev/tradeflow-infra/blob/main/README.md)를 따릅니다. 기능 현황의 기준일은 2026-12-17입니다.

## 로컬 설치·실행

Python 3.12 가상환경에서 pip install -e '.[dev]'로 설치합니다. .env.example의 항목으로 .env를 준비하되 실제 DB 비밀번호와 PEM은 Git에 넣지 않습니다. 기존 .secrets/jwt-private.pem·jwt-public.pem·upbit-master.key를 덮어쓰지 않습니다. 새 환경 준비와 kind migration/배포 명령은 Infra/GitOps README를 따릅니다.

Uvicorn 진입점은 tradeflow_identity.main:app, 앱/Service 포트는 8000입니다. API 스키마는 /docs를 참고합니다. /health/live는 DB를 검사하지 않고 /health/ready는 별도 비동기 연결에서 제한 시간 내 SELECT 1을 확인합니다. 현재 kind Identity migration은 0003입니다.

## 로그인 쿠키와 환경 설정


`POST /auth/login`은 Access Token을 JSON 응답에, Refresh Token을 `tradeflow_refresh` HttpOnly 쿠키에 전달합니다. 쿠키는 `SameSite=Lax`, `Path=/auth`, 호스트 전용이며, 만료는 DB에 저장한 최초 로그인 시점부터 7일입니다. Rotation에서도 새 쿠키에 기존 만료 시각을 사용하며 수명을 다시 7일로 늘리지 않습니다.

로컬 Helm values는 `TRADEFLOW_IDENTITY_ENVIRONMENT=local`로 HTTP를 허용합니다. 호스트에서 Python으로 실행할 때도 Identity `.env`에 같은 설정을 둡니다. 운영 배포에서는 다음처럼 지정하며, HTTPS 허용 출처를 누락하거나 HTTP 출처를 지정하면 시작 시 거절합니다. 운영 쿠키는 항상 `Secure`입니다.

```dotenv
# 실제 배포 도메인이 정해지면 해당 HTTPS 출처로 교체합니다.
TRADEFLOW_IDENTITY_ENVIRONMENT=production
TRADEFLOW_IDENTITY_TRUSTED_ORIGINS=["https://tradeflow.example.com"]
```

출처는 스킴·호스트·포트가 모두 일치해야 하며 경로나 와일드카드는 넣지 않습니다. 로컬 기본값은 `localhost`와 `127.0.0.1`의 5173·8000 포트입니다. 포트를 변경하면 GitOps 로컬 Identity values의 `env`에 `TRADEFLOW_IDENTITY_TRUSTED_ORIGINS`도 지정합니다. 프런트 요청에는 `credentials: "include"`가 필요하고, 브라우저 주소와 API의 호스트 표기도 통일합니다. 현재 `Lax` 정책은 프런트와 API가 같은 사이트인 구성을 전제로 합니다.

로그인은 `Origin`을 먼저 검사하고 없으면 `Referer` 출처를 검사하며 둘 다 없으면 403을 반환합니다. Swagger는 API 주소의 `/docs`에서 사용할 수 있습니다. curl에서는 허용된 `Origin` 헤더를 직접 지정합니다.

```bash
# 응답 토큰을 출력하지 않고 생존 상태와 마이그레이션을 확인합니다.
kubectl --context kind-tradeflow-local -n tradeflow exec deployment/identity -- alembic current
curl http://127.0.0.1:8000/health/live
```

`POST /auth/refresh`에는 `Depends(require_refresh_csrf)`를 연결했습니다. 이 검증은 허용 출처와 `X-CSRF-Protection: 1` 헤더를 모두 요구합니다. 전용 헤더는 비밀 토큰이 아니라 교차 출처 요청의 사전 검증을 요구하는 장치입니다. CORS는 정확한 허용 출처에만 credentials와 해당 헤더를 허용하며, 단순 HTML 폼·허용되지 않은 출처·출처 또는 전용 헤더가 없는 Refresh 요청은 거절합니다.

갱신은 쿠키의 토큰 해시로 기존 행을 `SELECT ... FOR UPDATE`로 잠근 후 만료·폐기 상태를 확인합니다. 새 행 INSERT, 기존 행 폐기와 교체 ID 기록을 한 트랜잭션으로 확정하므로 같은 토큰의 동시 요청은 하나만 성공합니다. 성공 응답은 새 Access Token과 교체 쿠키를 전달하고, 이미 사용한 토큰은 401로 거절합니다. 실패 응답은 성공한 동시 요청의 새 쿠키를 지우지 않도록 쿠키를 변경하지 않습니다.

`POST /auth/logout`도 같은 출처·CSRF 검증을 사용합니다. 현재 로그인에서 이어진 Refresh Token을 DB에서 폐기한 뒤 동일한 이름·Path·호스트 범위의 쿠키를 삭제하고, 본문 없는 204를 반환합니다. 쿠키 누락·알 수 없는 토큰·반복 요청도 204이며, DB 폐기 실패 시에는 쿠키를 지우지 않습니다. 갱신과 겹쳐 이미 교체됐다면 `replaced_by_id`를 따라 새 토큰까지 잠그고 폐기합니다. 같은 회원의 다른 로그인은 유지합니다.

Access Token은 DB 조회 없이 검증하는 JWT이므로 이미 발급된 토큰 자체는 만료까지 유효합니다(기본 최대 15분). 프런트는 로그아웃 시 메모리의 Access Token을 지우고, 로그아웃 전에 시작한 갱신 응답을 다시 반영하지 않습니다.

Swagger에서는 먼저 로그인한 뒤 `/auth/refresh` 또는 `/auth/logout`의 `X-CSRF-Protection`에 `1`을 입력합니다. Refresh Token은 브라우저가 저장한 쿠키로 전송하며 본문에 넣지 않습니다. 로그아웃 뒤 갱신을 요청하면 401을 반환합니다.

`GET /auth/me`는 프런트에서 현재 회원의 아이디·닉네임 등을 표시할 때 사용합니다. 요청 본문 없이 `Authorization: Bearer <Access Token>` 헤더를 보내면 `id`, `username`, `nickname`, `created_at`만 반환합니다. 토큰 누락·만료·변조 또는 회원이 없는 경우 401입니다. 이 조회는 Refresh 쿠키를 인증 수단으로 사용하지 않으며 CSRF 헤더도 요구하지 않습니다.

Swagger에서는 로그인 응답의 `access_token` 값을 복사한 뒤 상단 **Authorize**에 토큰 문자열만 입력합니다. 이후 `/auth/me`를 실행하면 Swagger가 Bearer 헤더를 붙입니다. `/auth/me`는 다른 서비스에 인증 완료 표시를 보내는 API가 아니며, Asset은 공개키로 Access Token을 검증합니다.

```bash
# Identity 저장소에서 실행합니다. 통합 테스트는 전용 데이터를 만든 뒤 정리합니다.
TRADEFLOW_IDENTITY_TEST_POSTGRES=1 .venv/bin/python -m pytest -q
```

## Upbit 키 연결

로그인한 사용자 API는 GET /auth/upbit, POST /auth/upbit/register, POST /auth/upbit/disconnect입니다. 변경 요청은 Bearer 인증과 출처/CSRF 검사를 사용하고 응답은 no-store입니다. 상세 요청 스키마는 OpenAPI와 exchange_schemas.py를 따릅니다.

등록은 upbit_validation.py에서 입력 Access Key의 일치/만료·실제 자산조회·주문조회 권한을 확인한 뒤, 회원 행 잠금으로 중복 연결/기존 연결 덮어쓰기를 차단하고 암호화 저장합니다. 입력/암호문은 공개 응답이나 로그에 넣지 않습니다. 등록된 원문은 화면에 다시 표시하지 않습니다.

validate_upbit_permissions 함수의 주문하기 테스트는 전략 활성화 전 사용할 별도 경로입니다. POST /v1/orders/test의 본문 해시와 새 nonce로 검증하며 네트워크·잔고/최소금액 조건을 키 무효화와 구분합니다. 등록 UI에서는 이 테스트를 호출하지 않으며 실제 활성화 연동은 미구현입니다.

등록된 키의 해제는 활성 전략/포지션/주문 조건을 확인할 서비스 경로가 없어 현재 거절합니다. 화면도 사유와 함께 비활성화합니다. 교체 API는 아직 없습니다. 목표 정책을 구현 완료로 혼동하지 않도록 [실전 정책](https://github.com/tradeflowdev/tradeflow-docs/blob/main/policies/live-investment.md)을 참고합니다.

## 암호화와 내부 키 조회

credential_encryption.py/key_encryption.py는 Envelope 형식과 로컬 파일 마스터 키 경계를 관리합니다. 운영 KMS 연동/운영 배포는 미완료이며 로컬 구현으로 KMS 장애를 우회하지 않습니다. SecretStr은 마스킹이며 저장 암호화를 대신하지 않습니다.

GET /internal/credentials/upbit/{user_id}는 별도 TRADEFLOW_IDENTITY_TRADING_SERVICE_TOKEN의 X-Service-Token으로 인증된 실전 Trading에만 복호화 키를 반환합니다. 사용자 JWT만으로는 접근할 수 없고 설정 누락도 차단합니다. 의도적으로 키 원문을 포함하는 내부 경계이므로 브라우저·Asset·Strategy에 노출하지 않습니다. Swagger 비노출은 인증/TLS를 대신하지 않습니다.

## 검증 범위

사용자가 회원가입·로그인·갱신/로그아웃·닉네임 중복·실제 키 등록/재조회 유지를 확인했습니다. DB 중단 시 readiness 제외와 복구도 확인했습니다. 전체 pytest와 Runner 전용 PostgreSQL·일회용 JWT 키 준비는 PR CI가 수행합니다. 실제 키/PEM을 CI에 공급하지 않습니다. 운영 HTTPS·KMS·전체 전략 수명주기는 별도 검증 대상입니다.
