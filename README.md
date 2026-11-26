# SiteLens

SiteLens는 브라우저에서 저장한 HTTP 요청·응답 기록(HAR)을 분석하고, 코드와 접근 권한 기록의 검토 지점을 보여주는 도구입니다. React 화면, FastAPI 서버, SQLite 데이터베이스를 사용합니다.

- **HAR 분석** — 이미 수집한 기록에 ZAP 패시브 규칙을 적용합니다. 결과는 경고 유형과 개별 증거로 열고 JSON 또는 Markdown 보고서로 내려받을 수 있습니다.
- **집중 점검** — Python SQL 작성 방식, JavaScript·TypeScript·React의 화면 출력 코드, 직접 입력한 역할별 접근 권한 기록을 브라우저에서 검토합니다.
- **공식 자료** — OWASP·ZAP 문서를 검색하고 NVD 공개 취약점 정보를 조회합니다. 설명 화면은 지원 경고에 연결된 공식 근거를 보여줍니다.
- **계정·기록** — 개인 계정, 공용 검사 키 요청·등록, 사이트별 작업 이력과 마스킹된 증거를 관리합니다.

## 로컬 실행

Python 3.12와 Node.js를 설치한 뒤 다음을 실행합니다.

```powershell
py -3.12 -m venv .venv
.\.venv\Scripts\python.exe -m pip install -e .
npm.cmd --prefix frontend ci
npm.cmd --prefix frontend run build
.\.venv\Scripts\python.exe -m sitelens.cli serve
```

[SiteLens](http://127.0.0.1:8000)를 엽니다. 로컬 관리자 키는 별도 터미널에서 `sitelens operator-key`로 확인할 수 있습니다. 회원에게 검사 권한을 부여하려면 관리 화면에서 공용 키를 확인하거나 발급합니다.

### HAR 분석기

Docker가 실행 중인 환경에서 프로젝트 디렉터리를 기준으로 아래 명령을 실행합니다.

```powershell
docker build -f config/Dockerfile.zap -t sitelens-zap:2.17.0 .
.\.venv\Scripts\python.exe -m sitelens.cli doctor
.\.venv\Scripts\python.exe -m sitelens.cli worker
```

사이트를 등록한 뒤 사용자 브라우저에서 내보낸 HAR를 가져옵니다. 합성 기록으로 시작하려면 첫 화면의 **예시로 둘러보기**에서 HAR를 내려받아 예제 프로젝트에 올립니다. 한 번 더 확인할 때는 수정 후 새로 수집한 HAR를 가져옵니다.

### 공식 자료와 검증

`sitelens knowledge-build --lexical-only`로 검토된 문서의 키워드 색인을 준비합니다. `sitelens knowledge-sync`로 OWASP·ZAP 공개 저장소의 문서 색인을 준비합니다. `sitelens knowledge-status`에서 준비 상태를 확인할 수 있습니다.

```powershell
.\.venv\Scripts\python.exe -m unittest discover -s tests
node --experimental-strip-types --test tests/focus_checks.mjs
```
