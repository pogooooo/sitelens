# SiteLens

**보안 경고가 2건에서 0건으로 줄었다. 정말 고쳐진 걸까?**

수정 후 로그인 요청이 기록에서 빠졌다면 쿠키 설정을 확인할 길이 없습니다. SiteLens는 로컬 웹 프로젝트에서 얻은 두 브라우저 기록(HAR)을 대조합니다. 어떤 요청을 확인했는지, 경고가 남았는지, 다시 확인할 조건이 무엇인지 보여줍니다.

[실행과 검증 기록](docs/validation.md) · [실제 출력 형식](docs/evidence/recorded-example.md) · [검색 평가 원본](docs/evidence/retrieval.json) · [사용성 평가 방법](docs/evaluation.md)

![합성 쇼핑몰 사례에서 세 가지 판정을 직접 비교하는 데모](docs/evidence/demo.png)

## 1분 체험

이미 `SiteLens-demo.html`을 받았다면 브라우저로 여세요. 소스에서 만들 때는 Node.js 24.4 이상을 사용합니다.

```powershell
npm.cmd --prefix frontend ci
npm.cmd --prefix frontend run demo
Start-Process .\frontend\demo-dist\SiteLens-demo.html
```

1. **다시 관찰**에서 같은 상품 목록의 두 응답을 비교합니다.
2. **비교 보류**에서 쿠키 설정 헤더가 빠진 이유를 읽고 **재확인 방법**을 엽니다.
3. **이번에 미관찰**에서 이전 기록과 달라진 점을 확인한 뒤 **예제 보고서 저장**을 누릅니다.

합성 쇼핑몰 자료를 사용하는 읽기 전용 체험입니다. 로그인, 서버, 외부 AI 연결 없이 동작합니다. 원문 링크를 직접 열면 외부 사이트로 이동합니다. 서버 실행 후에는 로그인 화면의 **로그인 없이 체험하기**로 같은 사례를 볼 수 있습니다.

## 구현한 흐름

| 화면 | 할 수 있는 일 | 판단의 한계 |
|---|---|---|
| 프로젝트 | HAR 출처별 요청 선택, 분석 이력 확인, 기준 기록 선택, JSON·Markdown 출력 | 저장한 응답 범위만 분석 |
| 대시보드 | 문제별 응답 증거, 재확인 방법, 조치 이력 확인. 점검 요약에서 최근 8회 경고 확인 | 경고 건수와 묶인 문제 수는 다름 |
| 문제 상세 | 담당자, 목표일, 메모, 상태 이력 저장. 종료한 항목이 다시 보이면 재확인 | 종료와 오탐 판단은 담당자가 기록 |
| 집중 점검 | Python SQL 작성 방식과 JS·TS·React 출력 방식 검토, 역할별 기대 결과와 관찰 기록 대조 | 한 파일과 사용자가 입력한 기록에 한정 |
| 의존성 | npm·Python 잠금 파일과 기존 권고 JSON 대조, 조치 이력 저장·복원 | 권고 자료에 없는 버전은 미확인 |
| 공식 자료 | OWASP·ZAP 근거 검색, 경고별 설명·수정·재검사·주의사항 확인 | NVD 조회와 외부 AI 생성은 별도 요청 |

![검토 대기열에서 선택한 문제의 응답 헤더와 조치 상태 확인](docs/evidence/board.png)

**검토 대기열**에서 문제를 선택하면 같은 화면에서 저장된 응답과 조치 이력을 볼 수 있습니다. **조치 관리**에서 담당자와 목표일을 지정합니다. 데스크톱에서는 `/` 키로 검색창에 이동합니다. [모바일 화면](docs/evidence/board-mobile.png)에서는 문제 카드를 좌우로 넘기고 **필터**에서 검색할 수 있습니다.

<details>
<summary>모바일 화면과 의존성 대조 화면</summary>

| 기록 비교 | 조치 관리 | 공식 근거 |
|---|---|---|
| ![두 항목을 비교 보류한 사유](docs/evidence/compared.png) | ![담당자와 조치 상태 저장](docs/evidence/triage.png) | ![HttpOnly 재확인 근거](docs/evidence/proof.png) |

![브라우저에서 잠금 파일과 기존 권고 자료 대조](docs/evidence/inventory.png)

화면은 격리한 Chrome에서 촬영했습니다. HAR 분석기 상태와 경고는 모의 데이터입니다. 문서 검색 화면은 고정한 공식 문서로 만든 색인을 사용했습니다.
</details>

## 기술 설계

```mermaid
flowchart LR
    A[브라우저 HAR] --> B[React 출처 선택]
    B --> C[FastAPI 권한과 범위 확인]
    C --> D[SQLite 작업 대기열]
    D --> E[격리된 ZAP 패시브 분석]
    E --> F[가린 증거와 경고]
    F --> G[이전 기록 비교와 조치 관리]
    G --> H[JSON 및 Markdown]
    I[공식 문서 색인] --> J[경고와 승인된 근거 연결]
    F --> J
    K[코드와 잠금 파일] --> L[브라우저 내부 비교]
```

- **같은 조건인지 먼저 확인합니다.** 프로젝트와 요청 출처, 방식, 경로 식별값, 응답 상태와 유형, 수집 범위, 분석기 설정을 대조합니다. 같은 요청이 반복되거나 본문이 빠지면 비교를 보류할 수 있습니다. 화면과 보고서가 [같은 판단 코드](backend/sitelens/har_review.py)를 사용합니다.
- **사람의 판단과 관찰 결과를 분리합니다.** 같은 문제는 여러 번 관찰될 수 있습니다. [조치 기록](backend/sitelens/triage.py)은 이전 버전 수정 요청을 거부하고, 완료한 문제가 다시 보이면 재확인을 표시합니다. 공유 보고서에서 담당자와 메모를 제외합니다.
- **검토할 위치를 보존합니다.** 두 파일에서 관찰 건수가 같아도 함수, 문장, 줄 위치가 달라질 수 있습니다. [비교 코드](frontend/src/focus/delta.ts)는 이동과 변경을 구분하고 중복으로 대응이 모호하면 결론을 보류합니다. 원문 문장과 함수명은 내보내기 대상에서 제외합니다.
- **근거를 확인합니다.** 공개 문서의 고정 리비전과 검증값을 확인합니다. FTS5 검색과 경고별 근거 검증을 분리합니다. 선택적으로 E5를 추가할 수 있습니다. [검색 시험](tests/evaluate_evidence.py)은 FTS5로 측정했습니다.

## 로컬에서 시작하기

Python 3.12, uv, Node.js 24.4 이상을 사용합니다. 아래는 저장소 루트에서 실행하는 Windows PowerShell 예시입니다.

```powershell
uv sync --locked --python 3.12
npm.cmd --prefix frontend ci
npm.cmd --prefix frontend run build
.\.venv\Scripts\python.exe -m sitelens.cli serve
```

[로컬 워크스페이스](http://127.0.0.1:8000)에서 시작합니다. 다른 터미널에서 `.\.venv\Scripts\python.exe -m sitelens.cli operator-key`를 실행하면 이 PC의 관리자 키를 확인할 수 있습니다. 로그인에서 **내 PC 관리자 시작**을 펼치세요. 회원은 별도로 가입하고 관리자가 발급한 공용 검사 키로 검사 권한을 등록합니다. 관리자 키는 회원과 공유하지 않습니다.

**Docker 없이** 집중 점검과 의존성의 예제를 먼저 사용할 수 있습니다. 의존성 화면은 `package-lock.json` v2·v3 또는 일반적인 `uv.lock` v1과 OSV-Scanner 또는 pip-audit의 JSON을 대조합니다. 화면을 떠나기 전에 조치 이력을 저장하세요. 코드 초안도 새로고침, 로그아웃, 계정 변경, 탭 닫기 시 사라집니다.

**HAR 분석**은 Docker가 실행 중인 PC에서 별도 터미널로 워커를 시작합니다.

```powershell
docker build -f config/Dockerfile.zap -t sitelens-zap:2.17.0 .
.\.venv\Scripts\python.exe -m sitelens.cli doctor
.\.venv\Scripts\python.exe -m sitelens.cli worker
```

1. **프로젝트**에서 자신의 테스트 사이트를 등록합니다. `localhost`와 `127.0.0.1`, 포트가 다른 주소는 별개 출처입니다.
2. **브라우저 기록 열기**에서 포함할 출처와 경로를 확인합니다. 선택한 요청과 응답에는 쿼리, 쿠키, 인증 헤더, 본문이 포함될 수 있습니다. 시험 계정으로 기록하고 민감한 자료는 가져오기 전에 제거하세요.
3. 같은 계정과 화면에서 다시 기록합니다. **이 결과를 기준으로 새 HAR 가져오기** 또는 **이전 HAR와 비교**에서 비교한 뒤 보고서를 저장합니다. 보고서에도 출처와 식별값이 남으므로 공유 전에 검토하세요.

**공식 자료**는 `.\.venv\Scripts\python.exe -m sitelens.cli knowledge-build --lexical-only`로 한 번 수집하고 `knowledge-status`로 확인합니다. 확장 라이브러리 동기화 명령은 `knowledge-sync`입니다. 인덱스, 모델, DB, 개인 키는 저장소에 포함하지 않습니다.

## 확인한 결과

같은 8개 회귀 시험에서 초기 공개 커밋 `a413514`는 3개, 수정본은 8개를 통과했습니다. 저장에 실패하던 1건·31건 사례를 포함합니다. 공식 문서 60개에서 발췌한 138개 구절을 검증했습니다. 기존 질문 16개 중 14개에서 첫 검색 결과에 기대한 근거가 나왔습니다.

[재현 명령, 누락된 근거가 있는 경우, 사람의 평가가 필요한 부분](docs/validation.md)을 함께 기록했습니다. 실제 ZAP 실행, 외부 AI 답변 품질, 실제 프로젝트의 탐지율은 이 수치에 포함되지 않습니다.
