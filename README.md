# Personal Bridge

개인 일정·연락처·메일을 여러 앱에서 사용할 수 있는 Python 서비스입니다. REST와 무세션 MCP가 같은 권한 검사와 승인 절차를 사용합니다. iCloud는 CalDAV와 CardDAV로, 메일 계정은 IMAP과 SMTP로 연결합니다.

- 일정 목록·기간 조회, 생성, 시리즈·한 회차·이후 회차 수정
- 주소록 선택, 이름 공백을 무시하는 연락처 검색·조회·생성·수정
- 계정별 메일 검색·본문 조회·읽음 처리·발송·전달, 발신 UTC와 서울 시각 및 서버 기록 시각 구분
- Cloudflare Access로 보호하는 승인 화면, Discord 알림, PostgreSQL 기반 중복 방지

종료일과 횟수 제한이 모두 없는 반복 일정을 처음 만들 때는 웹 승인이 필요합니다. MCP 도구별 속성은 클라이언트 판단을 돕고, 서버는 전송 경로와 관계없이 같은 승인 정책을 적용합니다. 삭제·휴지통 이동·첨부파일 전송·참석자 추가는 제공하지 않습니다. [API와 MCP 사용법](API.md)을 참고하세요.

## Python을 선택한 이유

표준 라이브러리에서 IMAP, SMTP와 MIME을 처리하고, iCalendar의 반복 규칙과 시간대 처리는 기존 라이브러리로 검증할 수 있습니다. vCard는 변경할 속성만 교체해 사진과 알 수 없는 확장 필드를 보존합니다. 동기식 제공자 호출은 웹 이벤트 루프와 분리합니다. 작은 서비스에서 프로토콜 호환성과 유지보수를 우선한 선택입니다.

## 로컬 개발

Python 3.13과 테스트용 PostgreSQL이 필요합니다. 메일·일정 제공자 시험에는 모의 데이터를 사용합니다. TEST_DATABASE_URL에는 운영 DB를 지정하지 마세요. 테스트가 스키마를 만들고 만료된 테스트 기록을 정리합니다.

```sh
python3.13 -m venv .venv
. .venv/bin/activate
python -m pip install -r requirements-dev.txt
export TEST_DATABASE_URL=postgresql://localhost/bridge_test
python -m pytest -q
docker build -t personal-bridge:dev .
```

DB 변수가 없으면 PostgreSQL 통합 테스트가 생략됩니다. GitHub Actions는 main 푸시에서 테스트를 통과한 후 컨테이너를 빌드하고 GHCR에 전체 커밋 ID 태그와 main 태그를 게시합니다. PR에서는 게시하지 않습니다.

## 설정과 실행

[config.example.json](config.example.json)은 형식 예시입니다. 실제 비밀과 개인 설정은 저장소, 이미지, CI에 넣지 마세요. 런타임에 Secret으로 주입합니다.

| 변수 | 용도 |
| --- | --- |
| `BRIDGE_CONFIG` | 예시 형식을 따르는 JSON 문자열. 클라이언트별 토큰, 메일 계정, Access와 Discord 설정 |
| `ICLOUD_USERNAME`, `ICLOUD_APP_PASSWORD` | DAV용 Apple 계정과 앱 전용 암호 |
| `DATABASE_URL` | TLS로 서버를 검증하는 PostgreSQL 연결 문자열 |

각 클라이언트 토큰과 `secret`은 서로 독립적인 32바이트 이상 난수로 생성해 URL-safe Base64로 인코딩합니다. 각 앱에 고유한 클라이언트 이름을 사용하세요. 이 이름은 멱등성의 경계입니다. 서버의 `secret`은 불투명 ID와 멱등 지문을 결정하므로 토큰과 별도로 관리합니다. 키를 교체하면 기존 ID와 지문에 접근할 수 없습니다. 설정 변경이나 토큰 폐기는 프로세스 재시작으로 반영합니다.

리소스 허용 목록은 생략하면 기본 거부합니다. `["*"]`는 해당 종류의 모든 대상을 허용합니다. 초기 설정 시 제한된 읽기 토큰으로 목록을 확인하고 실제 ID를 `calendar`, `contacts`에 지정하세요. 일정 생성에는 실제 캘린더 ID가 필수이며 생략하거나 `default`로 지정하면 `calendar_id_required`로 거부합니다. 기본 주소록은 `defaults.contacts`에 주소록 ID를 지정합니다. 메일 계정은 소문자 닉네임으로 추가합니다. `sent_mailbox`에는 IMAP의 실제 보낸편지함 이름을 설정합니다. 제공자의 자동 저장을 확인한 후 필요한 계정만 `save_sent`를 켜세요.

```sh
# Run once using a migration role, then switch to restricted credentials.
python -m bridge.store
python -m uvicorn bridge.app:build --factory --host 0.0.0.0 --port 8080 --no-access-log --no-proxy-headers --workers 1
```

실행 역할은 전용 데이터베이스에서 스키마 사용 권한과 `bridge_requests`, `bridge_generation`, `bridge_audit` 테이블의 SELECT·INSERT·UPDATE·DELETE 권한만 필요합니다. 런타임에 스키마 소유자 권한을 부여하지 마세요.

## 운영 경계

1. TLS와 요청 크기·호출량 제한을 적용한 API 호스트에는 `/api/v1`과 `/mcp`만 노출합니다. `/healthz`는 내부 전용입니다. 정적 Bearer 헤더를 설정할 수 있는 클라이언트가 필요하며 OAuth 인증 서버는 제공하지 않습니다.
2. 별도 승인 호스트의 `/approvals`는 사용자 전용 Cloudflare Access 앱으로 보호합니다. `admin_url`과 `issuer`에는 마지막 슬래시 없이 HTTPS origin을 지정합니다. 브리지가 Access JWT와 지정된 승인자도 검증합니다. 브라우저의 원래 Host와 Origin을 보존하세요.
3. 인그레스와 프록시의 본문·URL·헤더 로깅, 외부 캐시, 임시 디스크 버퍼링을 비활성화합니다. Discord에는 승인 화면의 고정 링크만 보냅니다. Tailscale 전용으로 바꿀 때는 API 호스트를 사설 DNS와 사설 진입점으로 전환하고 클라이언트의 경로를 확인합니다. 인증과 승인 검사는 유지합니다.
4. 승인 원문은 메모리에만 두므로 한 프로세스, 한 복제본으로 운영하고 교체 전 대기 요청을 확인합니다. 프로세스가 종료되면 대기 원문은 복원할 수 없고 기존 승인 건은 만료됩니다. DB의 중복 방지 기록에는 본문이나 받는 주소를 저장하지 않습니다.
5. 일반 기록은 30일, 결과 불명은 90일 보관합니다. 명시적으로 결과를 확정하면 그 시점부터 30일입니다. 보관 기간 이후에는 기존 기록으로 중복을 막을 수 없습니다.

## 검증 범위

모의 제공자와 테스트 DB의 동작을 실제 계정의 지원 범위와 구분하세요. 특히 iCloud의 `RANGE=THISANDFUTURE`, 서버 정규화 후 ETag, 기존 초대 일정의 통지, 메일함의 한글 검색 및 Sent 자동 저장은 대상 계정에서 확인해야 합니다. 예외를 보존할 수 없는 수정은 거부합니다. SMTP 최종 응답이 유실되면 결과 불명으로 보류하며 자동으로 다시 보내지 않습니다.
