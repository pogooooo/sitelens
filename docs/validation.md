# SiteLens 검증 기록

2026년 12월 22일 · Windows · Python 3.12.16 · Node.js 24.19.0 · Chrome 159

**검증한 질문은 두 가지다.** 분석기가 경고를 돌려준 뒤 저장·비교·조치·보고까지 같은 근거가 이어지는가? 수집 범위가 달라졌을 때 화면과 보고서 모두 판단을 보류하는가?

[실행한 시험 목록](evidence/checks.json) · [검색 결과와 168개 근거 목록](evidence/retrieval.json) · [보고서 예시](evidence/recorded-example.md) · [JSON 원본](evidence/recorded-example.json) · [독립 평가 절차](evaluation.md)

## 한 사례를 끝까지 따라가기

1. 합성 기록에 출처 두 개를 포함했다. 첫 분석 결과에 같은 유형의 경고 2건을 넣고 담당자와 조치 메모를 저장했다.
2. 두 번째 분석에서는 경고가 0건이다. 기록을 일부만 확인할 수 있었다. 비교 화면은 두 항목 모두 **비교 보류**로 분류했다.
3. 브라우저에서 내려받은 JSON의 `comparison.summary.uncertain` 값이 2인지 확인했다. 내부 메모에만 넣은 식별 문자열이 보고서에 없음을 검사했다.
4. [별도의 완전한 합성 사례](../tests/test_portfolio.py)는 경고가 2건에서 1건으로 줄어든다. 한 건은 다시 관찰, 한 건은 이번에 미관찰이다. 같은 규칙이라도 가린 경로 번호가 다르다. 위 보고서 예시는 이 사례를 실제 API로 생성한 결과다.

| 비교 보류 | 진행 상태 | 근거 검색 |
|---|---|---|
| ![불완전한 수집에 따른 비교 보류](evidence/compared.png) | ![상태 및 담당자와 조치 근거](evidence/triage.png) | ![검증한 로컬 색인의 문서 검색](evidence/proof.png) |

브라우저, FastAPI, SQLite, 비교 코드와 파일 다운로드를 실제로 실행했다. 브라우저 시험의 ‘ZAP 준비됨’ 표시와 경고 응답은 모의 값이다. 설치 없이 열리는 쇼핑몰 데모는 위 두 사례와 별개로 만든 설명용 예제다.

## 고치기 전과 후

초기 공개 커밋 `a413514`를 별도 폴더에 풀었다. 같은 [8개 회귀 시험](../tests/verify_regression.py)을 각 버전에서 새 임시 DB로 실행했다. 통과 수는 **3/8 → 8/8**이다.

| 시험 조건 | 초기 | 수정 후 |
|---|---|---|
| 경고 0건 | 통과 | 통과 |
| 경고 1건 저장 | 예외 발생 | 통과 |
| 경고 31건 저장·다시 읽기 | 예외 발생 | 통과 |
| 일부 완료 사유 유지 | 사유 유실 | 통과 |
| 요청 재전송 시 원래 접수 결과 유지 | 통과 | 통과 |
| 취소한 검사의 대기·취소 이력 | 이력 누락 | 통과 |
| 등록 출처만 포함 | 통과 | 통과 |
| 보고서에 가져오기·분석 단계 표시 | 단계 누락 | 통과 |

초기 코드의 경고 저장 경로에서 `uuid4`를 찾지 못했다. 예외 직후 DB에 `running` 상태가 남았다. 경고가 없을 때만 성공하던 이유다. [워커](../backend/sitelens/worker.py)와 [보고서](../backend/sitelens/reports.py)의 저장 경로 및 상태 표현을 함께 확인했다.

## 검증 범위와 한계

| 대상 | 직접 확인한 결과 | 남은 범위 |
|---|---|---|
| 공개용 소스 | Python 70건 통과. 별도 빈 폴더에 잠금 파일 기준으로 설치, 앱 빌드, 회귀 시험과 Chrome 실행 성공 | 원격 CI 실행 |
| 로컬 개발본 | Python 115건 중 114건 통과. Windows 링크 생성 권한을 요구하는 배포 파일 시험 1건 건너뜀 | 링크 생성이 허용되는 환경에서 재실행 |
| 두 버전 공통 | Node 27건 통과. 저장소의 두 잠금 파일, 패키지 버전과 생태계 불일치, 코드 이동·중복·내보내기 시험 포함 | 임의의 TOML 문법이나 다른 잠금 파일 형식 |
| 브라우저 | 320·390·1280·1366px 중 화면별 지정 폭에서 총 19개 상태 확인. 로그인, 권한, 조치, 보고서, 자료 복원, 실제 색인 검색 | 실기기 및 사용자 관찰 |
| 독립 HTML | 네트워크를 차단한 Chrome에서 2가지 폭, 각 3개 사례와 3개 탭, Markdown 저장. 자동 HTTP 요청 0건 | 직접 클릭한 원문 링크는 외부 연결 |
| 문제 관리 | 다른 계정 차단, 오래된 수정 요청 거부, 재발 시 재확인, 최근 및 진행 중인 조치의 보관 확인 | 대규모 장기 이력 부하 시험 |
| 공식 자료 | 검토 문서 60개, 발췌문 138개. 발췌문 138개 모두 고정 검증값과 일치 | 선택형 E5 모델 및 확장 문서 동기화는 이번 실행에서 제외 |
| AI 연동 | [모의 공급자 시험](../tests/test_explanations.py)에서 미승인 인용, 중복 호출, 불확실한 타임아웃, 승인 취소, 응답 형식 등을 검증 | 외부 생성 서버, 생성 문장의 정확성 및 유용성 |
| ZAP | 모의 경고로 후처리 확인. 실제 엔진 시험 스크립트의 모듈 로딩 확인 | 이 PC에 Docker 실행 환경이 없어 실제 엔진 미실행 |
| 사용자 효과 | 익명 양식과 집계기의 예외 처리를 검증 | 실제 참여 0명. 시간 단축과 오탐률에 관한 결론 없음 |

두 버전의 시험에는 겹치는 사례가 많다. 개수를 합산하지 않는다. 이번 실행에서 외부 AI·NVD나 실제 대상 사이트로 검사 요청을 보내지 않았다. 검색에 필요한 고정 공식 문서를 내려받았고, 평가 중에는 네트워크 연결을 차단했다.

## 공식 자료 검색

[기존 질문 세트](../tests/retrieval_cases.json)의 해시를 확인한 뒤 FTS5로 재실행했다. 답이 있는 질문은 문서 식별자 접두사와 일부 역할 조건을 평가 기준으로 삼았다. 기존 개발 중 사용한 소규모 자료다.

| 측정 항목 | 결과 |
|---|---|
| 첫 검색 결과에 기대한 근거가 있음 | 14/16 |
| 상위 6개 중 기대한 근거가 있음 | 16/16 |
| 관련 없는 8개 질문에서 결과를 반환함 | 0/8 |
| 패시브 규칙 14개, 경고 세부 유형 42개 × 설명 목적 4종 | 168/168 승인된 근거 준비 |
| 분석기 식별값이 다를 때 | 근거 연결 거부 |

**첫 결과가 빗나간 질문도 남겼다.** HSTS 비활성화 관련 질문은 기대한 구절이 5위, 유효하지 않은 SameSite 속성 질문은 2위였다. 근거 준비 여부는 실제 AI가 쓴 문장의 품질을 측정하지 않는다. 이 숫자로 미지의 사이트에서 취약점을 찾는 비율을 추정할 수 없다.

## 재현하기

저장소 루트에서 실행한다. Python 3.12와 uv, Node.js 24.4 이상, Chrome이 필요하다. Chrome 위치가 다르면 `SITELENS_CHROME`에 실행 파일 경로를 지정한다.

```powershell
uv sync --locked --python 3.12
npm.cmd --prefix frontend ci
npm.cmd --prefix frontend run build
npm.cmd --prefix frontend run demo
.\.venv\Scripts\python.exe -m unittest discover -s tests -v
.\.venv\Scripts\python.exe tests\verify_regression.py
node --experimental-strip-types --test tests/focus_checks.mjs
node tests/ui_demo.cjs
node tests/ui_review.cjs
```

회귀 시험에 다른 버전의 소스 폴더 경로를 인자로 주면 그 버전에서 같은 사례를 실행한다. 초기 커밋과 비교할 때는 현재 시험 파일을 사용한다.

### 공식 원문과 검색 재현

색인 준비 명령은 고정된 공개 문서를 받는다. 이미 색인이 준비됐다면 색인 준비 단계를 건너뛴다. 운영 색인과 분리하려면 먼저 `SITELENS_KNOWLEDGE_DIR`에 별도 폴더를 지정한다. 평가 결과를 기존 증거 파일과 다른 이름으로 저장한다.

```powershell
New-Item -ItemType Directory -Force .\var | Out-Null
.\.venv\Scripts\python.exe -m sitelens.cli knowledge-build --lexical-only
.\.venv\Scripts\python.exe tests\evaluate_evidence.py --out .\var\retrieval-new.json
$env:SITELENS_TEST_INDEX = (Resolve-Path .\var\knowledge).Path
node tests/ui_review.cjs
Remove-Item Env:\SITELENS_TEST_INDEX
```

위 예시는 기본 색인 경로를 사용한다. 건너뛴 질문, 잘못된 근거 연결이나 검색 성능 하락이 있으면 결과 파일을 남긴 뒤 시험을 실패 처리한다.

### 실제 패시브 분석기 확인

```powershell
docker build -f config/Dockerfile.zap -t sitelens-zap:2.17.0 .
.\.venv\Scripts\python.exe -m sitelens.cli init-db
.\.venv\Scripts\python.exe tests\verify_zap.py
```

[이 시험](../tests/verify_zap.py)은 동시에 실행 중인 워커가 없는 Docker 환경에서 사용한다. 합성 HAR의 범위 밖 항목 1건 제외, 대상 응답 64건 연결, 14개 규칙 일치, 연결되지 않은 경고 0건 등을 검사한다. **기대 조건**이며 이 PC의 통과 기록으로 계산하지 않았다.

공개용 [검증 워크플로](../.github/workflows/check.yml)에는 일반 빌드와 브라우저 시험, main 반영 또는 수동 실행 시 패시브 분석기 시험, 수동 실행 시 공식 자료 재검증을 분리했다. 빌드한 HTML은 별도 아티팩트로 보관하도록 구성했다. 로컬에서 YAML 구조를 확인했다.
