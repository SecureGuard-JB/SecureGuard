# SecureGuard

## 로컬 실행

메인 사이트는 프로젝트 루트의 `.env.local`에 `MONGODB_URI`와 `AUTH_SECRET`이 필요합니다. PowerShell에서 터미널 두 개를 열어 각각 실행하세요.

```powershell
npm.cmd run dev
```

```powershell
npm.cmd run lab:sql
```

SQL Injection 미션의 **공격 대상 서버 열기** 버튼은 개발 환경에서 `http://127.0.0.1:4000/`을 엽니다. 이 주소는 메인 Next.js 사이트와 별도로 실행되는 Node 서버입니다. 브라우저에서 아이디를 입력하거나 `POST /login`으로 직접 요청할 수 있습니다. 서버가 취약한 쿼리를 실행한 뒤 HTTP 응답을 돌려줍니다. 정상 로그인 시도에는 401, SQL Injection으로 계정이 조회되면 200을 반환합니다.

미션의 **브라우저에서 실행**은 기존처럼 브라우저 안의 가짜 SQLite DB를 사용합니다. **실습 서버에서 실행**은 같은 입력을 LABDESK 서버에 직접 보내고 HTTP 상태·SQL·조회 결과를 미션 화면에 보여줍니다. 둘 다 실행하면 결과가 일치하는지도 표시합니다. 로컬에서는 메인 사이트를 `http://localhost:3000` 또는 `http://127.0.0.1:3000`으로 열면 됩니다. 다른 로컬 포트를 사용한다면 실습 서버의 `SQL_LAB_ALLOWED_ORIGINS`에 메인 사이트의 정확한 출처를 설정하세요.

실습 서버는 `data/missions.seed.json`의 SQL 미션 설정을 사용하고, 요청마다 새로 만든 가짜 SQLite 데이터에만 접근합니다. `MONGODB_URI`와 `AUTH_SECRET`은 실습 서버에 필요하지 않습니다. 실습 서버에서 성공을 확인한 뒤 원래 미션 탭에서 같은 값을 입력하고 **공격 시뮬레이션 실행**을 눌러 판정과 FLAG를 받으세요. 두 서버 간 학습 기록은 자동으로 공유되지 않습니다.

## 별도 서버 배포

`Dockerfile.sql-lab`로 실습 서버를 메인 사이트와 **별개의 서비스**로 배포할 수 있습니다. 서비스는 컨테이너 안에서 `0.0.0.0:$PORT`로 실행되며, 배포 서비스가 제공하는 공개 HTTPS 주소를 받아야 합니다.

```powershell
docker build -f Dockerfile.sql-lab -t secureguard-sql-lab .
docker run --rm -p 4000:4000 secureguard-sql-lab
```

현재 배포는 Render의 공개 SQL 실습 서버 주소를 기본값으로 사용합니다. 다른 서버로 바꾸려면 메인 사이트 배포 환경에 다음 값을 추가하고 **메인 사이트를 다시 빌드·배포**하세요.

`https://secure-guard-sigma.vercel.app/`처럼 공개된 사이트에서 `http://127.0.0.1:4000/`을 실습 서버 주소로 쓰면 방문자 각자의 컴퓨터를 가리킵니다. 로컬 서버는 배포 사이트의 공용 실습 대상으로 사용할 수 없습니다. 별도 서비스에 LABDESK를 배포하고 실제 공개 HTTPS 주소를 넣어야 합니다.

```text
NEXT_PUBLIC_SQL_LAB_URL=https://배포한-실습-서버-주소/
```

실습 서버에는 메인 사이트의 HTTPS 출처를 허용하도록 다음 환경변수도 설정하세요. 여러 출처는 쉼표로 구분합니다. 이 설정이 있어야 미션 화면에서 직접 보낸 요청의 응답을 브라우저가 읽을 수 있습니다.

```text
SQL_LAB_ALLOWED_ORIGINS=https://배포한-메인-사이트-주소
```

메인 사이트에는 기존대로 `MONGODB_URI`와 `AUTH_SECRET`을 설정합니다. 실습 서버에는 이 값을 전달하지 마세요. 배포 플랫폼이 Node 프로세스를 직접 실행할 수 있다면 `npm run lab:sql`을 시작 명령으로 사용하고 `HOST=0.0.0.0`, `PORT`를 설정하면 됩니다. 실습 서버는 실행 중 상태 저장이 없으므로 영구 데이터베이스가 필요하지 않습니다.

## CSRF 실제 서버 실습

PowerShell 터미널 두 개에서 메인 사이트와 CSRF 실습 서버를 각각 실행합니다.

```powershell
npm.cmd run dev
```

```powershell
npm.cmd run lab:csrf
```

CSRF 미션의 **가짜 계정 사이트 열기** 또는 `http://127.0.0.1:4100/`에 접속합니다. 데모 계정으로 로그인한 뒤, 피해 사이트의 **공격자 페이지 열기** 링크를 누릅니다. 공격자 페이지는 `http://127.0.0.1:4101/`에서 열립니다. 이메일을 입력하고 취약한 서버 공격을 선택하면 별도 출처의 HTML 폼이 `POST /vulnerable/account/email`로 자동 제출됩니다. 브라우저의 세션 쿠키가 실제 HTTP 요청에 실리고 서버의 가짜 이메일이 바뀝니다. 보호된 서버 공격은 `POST /protected/account/email`로 같은 폼을 보내지만 Origin 또는 세션별 CSRF 토큰 검증에서 403으로 차단됩니다. 피해 사이트의 정상 변경 폼은 올바른 토큰을 넣어 통과합니다.

두 로컬 주소는 포트가 달라 **서로 다른 출처**이지만 호스트가 같아 **같은 사이트**입니다. 따라서 이 실습은 SameSite=Lax만으로는 막을 수 없는 요청을 보여줍니다. 로컬에서는 쿠키의 호스트도 공유하므로 공격자 서버가 요청 헤더를 읽지 않도록 구현했습니다. 실제 배포에서는 공격자와 피해 사이트를 서로 다른 호스트로 나눠야 합니다. 기존 미션의 `evil.example` 교차 사이트 시뮬레이션과 브라우저 쿠키 조건은 다릅니다. 세션과 이메일은 이 Node 프로세스의 메모리에만 저장되며 재시작하면 사라집니다. 실제 계정, MongoDB, AUTH_SECRET은 사용하지 않습니다. 서버 실습의 성공 여부는 메인 미션 점수와 자동 동기화되지 않습니다.

기본 포트가 사용 중이라면 `CSRF_LAB_VICTIM_PORT`와 `CSRF_LAB_ATTACKER_PORT` 환경 변수를 설정할 수 있습니다. 메인 사이트의 개발 모드 링크는 기본 피해 사이트 주소(4100)를 가리킵니다. 포트를 바꾸면 `NEXT_PUBLIC_CSRF_LAB_URL`도 피해 사이트의 전체 주소로 설정하고 메인 개발 서버를 다시 시작하세요.

공개 배포에는 공격자와 피해 사이트가 실제로 접근 가능한 별도 HTTPS 출처, 세션을 유지하는 Node 호스팅이 필요합니다. 단일 포트만 제공하는 서비스에는 `CSRF_LAB_MODE=victim`과 `CSRF_LAB_MODE=attacker`로 두 서비스를 만들 수 있습니다. 두 서비스 모두 `CSRF_LAB_VICTIM_ORIGIN`과 `CSRF_LAB_ATTACKER_ORIGIN`에 정확한 공개 출처를 설정해야 합니다. 공개 HTTPS 배포에서는 교차 사이트 POST 실습을 위해 가짜 세션 쿠키에 `SameSite=None; Secure`를 사용합니다. 브라우저가 교차 사이트 쿠키를 차단하는 환경에서는 공격이 로그인 상태로 전달되지 않을 수 있습니다. 실습 서버는 가짜 데이터만 다루지만 의도적으로 취약하므로 메인 서비스의 계정과 데이터베이스를 연결하지 마세요.

## XSS 실제 게시판 서버 실습

메인 사이트와 별도 터미널에서 다음 명령을 실행합니다.

```powershell
npm.cmd run lab:xss
```

개발 모드 XSS 미션의 **가짜 게시판 열기** 또는 `http://127.0.0.1:4200/`에 접속하세요. **XSS 예제 입력** → **댓글 저장 후 비교**를 누르면 브라우저가 `POST /comments`로 댓글을 서버에 보냅니다. 서버는 마지막 댓글 하나를 메모리에 저장하고, `GET /render/vulnerable`에서는 입력을 HTML 그대로, `GET /render/secure`에서는 HTML 특수 문자를 이스케이프해 반환합니다. 두 결과를 한 화면에서 비교할 수 있습니다. 예제의 `alert("XSS")` 호출은 화면 아래 실행 기록으로 표시됩니다.

댓글을 실행하는 프레임은 `sandbox="allow-scripts"`와 응답의 CSP `sandbox allow-scripts`로 격리되어 있습니다. 실제 계정 쿠키, MongoDB, 메인 사이트의 저장소에 접근하지 않습니다. 외부 네트워크 요청도 CSP로 차단합니다. 이 실습의 댓글은 재시작하면 사라지며, 실습 결과는 메인 미션 점수와 자동 동기화되지 않습니다.

공개 배포를 하려면 이 Node 서버를 별도 서비스에 올리고 `XSS_LAB_ORIGIN`에 그 서비스의 공개 HTTPS 출처를 설정해야 합니다. 그렇지 않으면 댓글 저장 요청의 Origin 검사가 거부됩니다. `HOST=0.0.0.0`과 호스팅 서비스의 `PORT`로 리슨합니다. 현재 Render 주소는 메인 사이트의 기본값이며, 다른 서버를 쓰려면 `NEXT_PUBLIC_XSS_LAB_URL`을 설정하고 다시 빌드하세요. 로컬 서버 주소를 공개 사이트의 실습 주소로 설정하지 마세요.

## Render에 실습 서버 배포하기

이 저장소의 `render.yaml`은 SQL, XSS, CSRF 피해 사이트, CSRF 공격자 사이트를 **서로 다른 네 개의 웹 서비스**로 만듭니다. [Render Blueprint 안내](https://render.com/docs/infrastructure-as-code)에 따라 Render 대시보드의 **New → Blueprint**에서 이 GitHub 저장소와 `render.yaml`을 선택하세요. 각 웹 서비스에 자동으로 부여된 `https://...onrender.com` 주소를 서비스 화면에서 확인합니다. 별도 도메인을 구매할 필요는 없습니다.

Blueprint는 Render가 제공하는 `RENDER_EXTERNAL_URL`을 참조해 실습 서버의 공개 주소를 환경변수에 자동으로 넣습니다. 별도 서비스를 수동으로 만드는 경우에만 아래 값을 Render의 **Environment**에 입력하세요. 출처 값은 `https://호스트명` 형태입니다.

| 서비스 | 환경변수 |
| --- | --- |
| SQL | `SQL_LAB_ALLOWED_ORIGINS=https://secure-guard-sigma.vercel.app` (`render.yaml`에 기본값 포함) |
| XSS | `XSS_LAB_ORIGIN=https://XSS-서비스-주소` (Blueprint가 자동 설정) |
| CSRF 피해 사이트 | `CSRF_LAB_MODE=victim`, `CSRF_LAB_VICTIM_ORIGIN=https://피해-사이트-주소`, `CSRF_LAB_ATTACKER_ORIGIN=https://공격자-사이트-주소` (Blueprint가 자동 설정) |
| CSRF 공격자 사이트 | `CSRF_LAB_MODE=attacker`, 위와 같은 두 공개 출처 (Blueprint가 자동 설정) |

CSRF 두 서비스의 공개 출처가 설정되지 않으면 상태 확인 주소(`/health`)만 200을 반환하고 실습 화면에는 설정 중(503)이 표시됩니다. XSS도 `XSS_LAB_ORIGIN`이 있어야 댓글을 저장할 수 있습니다. Blueprint 배포 후 서비스별 `/health`가 200인지 확인한 뒤 XSS 댓글 저장과 CSRF 데모 로그인을 직접 확인하세요.

메인 사이트는 아래 네 서비스 중 SQL, XSS, CSRF 피해 사이트의 현재 Render 주소를 배포 기본값으로 사용합니다. 같은 GitHub 브랜치에서 Vercel이 다시 빌드하면 세 미션의 실습 서버 버튼이 나타납니다. Render 서비스 이름이나 주소를 바꾼 경우에만 메인 **Vercel 프로젝트 → Settings → Environment Variables**의 Production 환경에 다음 세 값을 설정하고 **새로 배포**하세요. `NEXT_PUBLIC_` 값은 빌드할 때 브라우저 코드에 포함됩니다.

```text
NEXT_PUBLIC_SQL_LAB_URL=https://SQL-서비스-주소/
NEXT_PUBLIC_XSS_LAB_URL=https://XSS-서비스-주소/
NEXT_PUBLIC_CSRF_LAB_URL=https://CSRF-피해-사이트-주소/
```

Render 무료 웹 서비스는 일정 시간 사용하지 않으면 잠들고, 다시 열릴 때 시작 시간이 걸립니다. 재시작하면 XSS 댓글과 CSRF 가짜 로그인 상태도 초기화됩니다. CSRF는 브라우저가 교차 사이트 쿠키를 막는 경우 HTTP 401로 보일 수 있으므로, 공개 실습 전 사용하는 브라우저에서 요청 흐름을 확인하세요. 실습 서버에는 `MONGODB_URI`와 `AUTH_SECRET`을 설정하지 않습니다.
