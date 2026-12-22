import hmac
import json
import os
import re
from contextlib import asynccontextmanager
from secrets import token_urlsafe
from typing import Literal
from uuid import uuid4

from cryptography.fernet import Fernet
from fastapi import APIRouter, Depends, FastAPI, Header, Query, Request, Response
from fastapi.exceptions import RequestValidationError
from fastapi.responses import FileResponse, JSONResponse
from pydantic import BaseModel, ConfigDict, Field, StrictBool
from starlette.concurrency import run_in_threadpool
from starlette.staticfiles import StaticFiles

from .ai import Intent, load_ai_config
from .catalog import ENGINE, ENGINE_HASH, LABELS, REGISTRY, RULES
from .db import audit, connect, encode, event, initialize, now
from .explanations import (ExplanationQueueFull, ExplanationBudgetExceeded, ExplanationRetryUnavailable,
                           ExplanationWorkerUnavailable, find_explanation, find_finding_explanation,
                           finding_knowledge, queue_explanation)
from .har import HarError, digest, normalized_url, prepare
from .example import HAR_NAME, HAR_PATH, ORIGIN as EXAMPLE_ORIGIN
from .knowledge import KnowledgeStore, reference_terms
from .nvd import NvdCatalog
from .reference_library import store as reference_store
from .settings import MAX_UPLOAD, ROOT, knowledge_directory, local_secret, public_origin
from .workflow import worker_status

COOKIE = "sitelens_session"
LOOPBACK_HOST = re.compile(r"(?:localhost|127\.0\.0\.1|\[::1\])(?::([1-9][0-9]{0,4}))?", re.ASCII | re.IGNORECASE)
SESSION_SECONDS = 12 * 3600
LOGIN_HISTORY_LIMIT = 1_000
QUEUE_LIMIT = 5
SEVERITIES = Literal["informational", "low", "medium", "high"]
app_dist = ROOT / "frontend" / "dist"


from .errors import ApiError
from . import auth
from .auth import require_operator
from .release import RELEASE, VERSION


@asynccontextmanager
async def lifespan(app):
    app.state.public_origin = public_origin()
    knowledge = knowledge_directory()
    app.state.knowledge = KnowledgeStore(knowledge / "index.sqlite3", knowledge / "models" / "e5")
    app.state.references = reference_store(knowledge)
    app.state.nvd = NvdCatalog(os.environ.get('NVD_API_KEY', ''))
    app.state.ai_config = load_ai_config()
    initialize()
    local_secret("operator.key")
    auth.initialize_auth()
    app.state.cipher = Fernet((local_secret("queue.key") + "=").encode("ascii"))
    yield


app = FastAPI(title="SiteLens API", version="0.2.0", lifespan=lifespan, docs_url=None, redoc_url=None)
router = APIRouter(prefix="/api/v1")


@app.middleware("http")
async def browser_boundary(request: Request, call_next):
    hosts = request.headers.getlist("host")
    host = hosts[0] if len(hosts) == 1 else ""
    configured_origin = request.app.state.public_origin
    public_request = configured_origin is not None and host.lower() == configured_origin.removeprefix("https://")
    if public_request:
        expected_origin = configured_origin
    else:
        match = LOOPBACK_HOST.fullmatch(host)
        if not match or (match[1] and int(match[1]) > 65535):
            return JSONResponse({"error": {"code": "HOST_DENIED", "message": "허용된 호스트를 사용해 주세요."}}, 400)
        expected_origin = f"{request.url.scheme}://{host}"

    request.state.secure_session = public_request or request.url.scheme == "https"
    request.state.public_request = public_request
    if request.method in {"POST", "PUT", "PATCH", "DELETE"}:
        origins = request.headers.getlist("origin")
        if (public_request or origins) and origins != [expected_origin]:
            return JSONResponse({"error": {"code": "ORIGIN_DENIED", "message": "같은 출처에서 요청해 주세요."}}, 403)
        if not request.url.path.endswith('/har-import'):
            payload = bytearray()
            async for chunk in request.stream():
                if len(payload) + len(chunk) > 128 * 1024:
                    return JSONResponse({'error': {'code': 'REQUEST_TOO_LARGE', 'message': '입력 요청은 128 KiB 이하여야 합니다.'}}, 413)
                payload.extend(chunk)
            request._body = bytes(payload)
    response = await call_next(request)
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "no-referrer"
    if request.url.path.startswith("/api/"):
        response.headers["Cache-Control"] = "no-store"
    else:
        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'; object-src 'none'"
        )
    return response


@app.exception_handler(ApiError)
async def api_error(request: Request, exc: ApiError):
    return JSONResponse(exc.error, exc.status)


@app.exception_handler(RequestValidationError)
async def schema_error(request: Request, exc: RequestValidationError):
    return JSONResponse({"error": {"code": "INVALID_INPUT", "message": "입력값의 형식과 필수 항목을 확인해 주세요."}}, 422)


class ProjectInput(BaseModel):
    model_config = ConfigDict(extra="forbid")
    url: str = Field(min_length=1, max_length=2048)
    environment: Literal["production", "test", "unknown"]
    confirm_authorized: StrictBool
    alias: str = Field(default="", max_length=60)
    start_mode: Literal['har'] = 'har'


class EnvironmentReview(BaseModel):
    model_config = ConfigDict(extra='forbid')
    environment: Literal['production', 'unknown', 'test']
    confirm_authorized: StrictBool
    revision: int = Field(ge=1)


auth.install(router)


@router.get('/health/live')
def live():
    with connect() as db:
        db.execute('SELECT 1').fetchone()
    return {'service': 'SiteLens', 'version': VERSION, 'release': RELEASE, 'database': True}


protected = APIRouter(dependencies=[Depends(require_operator)])


def one(db, sql, params):
    row = db.execute(sql, params).fetchone()
    if row is None:
        raise ApiError(404, "NOT_FOUND", "요청한 항목을 찾을 수 없습니다.")
    return dict(row)


def project(db, project_id):
    return one(db, "SELECT * FROM projects WHERE id=?", (project_id,))


def project_view(row):
    result = dict(row)
    result['archived'] = bool(result.get('archived'))
    result['is_example'] = bool(result['is_example'])
    if isinstance(result.get('scope_paths'), str):
        result['scope_paths'] = json.loads(result['scope_paths'])
    return result


def public_run(row):
    run = dict(row)
    run["coverage"] = json.loads(run["coverage"])
    run["cancel_requested"] = bool(run["cancel_requested"])
    return run


@protected.get("/health/ready")
def ready(request: Request):
    with connect() as db:
        worker, engine = worker_status(db)
        from .explanations import ai_worker_ready
        ai_ready = ai_worker_ready(db, request.app.state.ai_config)
    knowledge = request.app.state.knowledge.status()
    references = request.app.state.references.status()
    knowledge.update(reference_ready=references["search_ready"], reference_documents=references["documents"],
                     reference_chunks=references["chunks"])
    knowledge["reference_at"] = references.get("indexed_at")
    knowledge.update(ai_configured=request.app.state.ai_config is not None, ai_worker_ready=ai_ready)
    return {"database": True, "worker": worker, "har_ready": engine, "online_ready": False, 'release': RELEASE,
            "knowledge": knowledge,
            "engine": {"core": ENGINE["core"]["version"], "pscanrules": REGISTRY["engine"]["addon_version"],
                       "groups": len(REGISTRY["groups"]), "rules": len(RULES), "threshold": REGISTRY["threshold"]}}


@protected.get("/projects")
def projects(request: Request):
    with connect() as db:
        user = request.state.principal
        rows = db.execute("""SELECT p.*, r.id AS last_run_id, r.kind AS last_kind, r.state AS last_state, r.created_at AS last_at, (SELECT count(*) FROM findings f WHERE f.run_id=r.id) AS last_count
                             FROM projects p LEFT JOIN runs r ON r.id=(
                                 SELECT id FROM runs WHERE project_id=p.id ORDER BY created_at DESC,id DESC LIMIT 1)
                             WHERE ?='admin' OR p.owner_id=? ORDER BY COALESCE(r.created_at,p.created_at) DESC,p.id DESC""",
                          (user['role'], user['id']))
        return [project_view(row) for row in rows]


@protected.post("/projects", status_code=201)
def register(payload: ProjectInput, request: Request):
    if not payload.confirm_authorized:
        raise ApiError(403, "AUTHORIZATION_REQUIRED", "사이트 검사 권한을 확인해 주세요.")
    try:
        url, origin = normalized_url(payload.url, registration=True, offline=payload.start_mode == "har")
    except (ValueError, UnicodeError):
        raise ApiError(422, "INVALID_URL", "HTTP(S) 주소만 입력하세요. 로그인 정보와 ? 또는 # 뒤의 값은 지워 주세요. 로컬 IP는 HAR 기록 분석에서만 지원합니다.") from None
    if origin == EXAMPLE_ORIGIN:
        raise ApiError(422, 'EXAMPLE_PROJECT_REQUIRED', '내장 시험 주소는 프로젝트 화면의 예제 검사로 시작해 주세요.')
    stamp = now()
    row = dict(id=uuid4().hex, url=url, origin=origin, environment=payload.environment,
               authorized_at=stamp, created_at=stamp, owner_id=request.state.principal['id'], revision=1,
               scope_paths=[__import__('urllib.parse', fromlist=['urlsplit']).urlsplit(url).path or '/'])
    with connect(write=True) as db:
        row['start_mode'] = payload.start_mode
        row['alias'] = payload.alias.strip()
        db.execute("""INSERT INTO projects(id,url,origin,environment,authorized_at,created_at,owner_id,revision,scope_paths,start_mode,alias)
                   VALUES(:id,:url,:origin,:environment,:authorized_at,:created_at,:owner_id,:revision,:scope_paths,:start_mode,:alias)""",
                   dict(row, scope_paths=encode(row['scope_paths'])))
    return row


class ProjectLabel(BaseModel):
    model_config = ConfigDict(extra="forbid")
    alias: str = Field(max_length=60)
    archived: StrictBool


@protected.patch("/projects/{project_id}/label")
def label_project(project_id: str, payload: ProjectLabel, request: Request):
    with connect(write=True) as db:
        auth.assert_project(db, project_id, request.state.principal)
        if project(db, project_id)["is_example"]:
            raise ApiError(409, "EXAMPLE_READ_ONLY", "내장 예제의 이름과 보관 여부는 변경할 수 없습니다.")
        db.execute("UPDATE projects SET alias=?, archived=? WHERE id=?",
                   (payload.alias.strip(), payload.archived, project_id))
        return project_view(project(db, project_id))


@protected.patch("/projects/{project_id}/environment")
def review_environment(project_id: str, payload: EnvironmentReview, request: Request):
    user = request.state.principal
    auth.require_scan(user)
    if not payload.confirm_authorized:
        raise ApiError(403, 'AUTHORIZATION_REQUIRED', '이 사이트의 환경과 검사 권한을 확인해 주세요.')
    with connect(write=True) as db:
        current = auth.assert_project(db, project_id, user)
        if current['revision'] != payload.revision:
            raise ApiError(409, 'PROJECT_CHANGED', '설정이 바뀌었습니다. 새로고침 후 다시 확인하세요.')
        if db.execute("SELECT 1 FROM runs WHERE project_id=? AND state IN ('queued','running')", (project_id,)).fetchone():
            raise ApiError(409, 'PROJECT_BUSY', '대기·실행 중인 작업이 끝난 뒤 환경을 수정하세요.')
        # Correcting a label must never expand a previously authorized execution scope.
        effective = current['environment'] if payload.environment == 'test' else payload.environment
        db.execute("""UPDATE projects SET environment=?,reviewed_environment=?,authorized_at=?,revision=revision+1
                   WHERE id=?""", (effective, payload.environment, now(), project_id))
        db.execute("UPDATE plans SET status='expired' WHERE project_id=? AND status!='expired'", (project_id,))
        audit(db, 'environment_reviewed', user_id=user['id'], project_id=project_id,
              details={'previous': current['reviewed_environment'] or current['environment'], 'current': payload.environment})
        return project_view(project(db, project_id))


@protected.get("/projects/{project_id}")
def get_project(project_id: str):
    with connect() as db:
        return project_view(project(db, project_id))


@protected.get('/examples/sample.har')
def download_example_har():
    return FileResponse(HAR_PATH, media_type='application/json', filename=HAR_NAME)


@protected.get("/projects/{project_id}/runs")
def list_runs(project_id: str, limit: int = Query(50, ge=1, le=100), offset: int = Query(0, ge=0, le=1_000_000),
              before_har: str | None = None):
    with connect() as db:
        project(db, project_id)
        until = None
        if before_har:
            until = one(db, "SELECT created_at FROM runs WHERE id=? AND project_id=? AND kind='har'",
                        (before_har, project_id))["created_at"]
        rows = db.execute(
            """SELECT r.*, (SELECT COUNT(*) FROM findings WHERE run_id=r.id) AS finding_count
               FROM runs r WHERE project_id=? AND (? IS NULL OR (kind='har' AND state IN ('completed','partial') AND created_at<?))
               ORDER BY created_at DESC,id DESC LIMIT ? OFFSET ?""",
            (project_id, until, until, limit, offset),
        )
        return [public_run(row) for row in rows]


@protected.get("/activity/logins")
def login_history(request: Request, limit: int = Query(25, ge=1, le=100), offset: int = Query(0, ge=0, le=1_000_000)):
    with connect() as db:
        rows = db.execute("SELECT l.id,l.kind,l.created_at,l.user_id,u.username FROM login_events l LEFT JOIN users u ON u.id=l.user_id WHERE ?='admin' OR l.user_id=? ORDER BY l.id DESC LIMIT ? OFFSET ?",
                          (request.state.principal['role'], request.state.principal['id'], limit + 1, offset)).fetchall()
    return {"items": [dict(row) for row in rows[:limit]], "has_more": len(rows) > limit}


@protected.get("/activity/runs")
def run_history(request: Request, limit: int = Query(25, ge=1, le=100), offset: int = Query(0, ge=0, le=1_000_000)):
    with connect() as db:
        rows = db.execute(
            """SELECT r.id,p.origin,r.state,r.created_at,r.started_at,r.finished_at,r.kind,r.requested_by,u.username,p.alias AS project_alias,json_extract(r.coverage,'$.note') AS note,coalesce(json_extract(r.coverage,'$.sample_kind'),json_extract(r.coverage,'$.example')) AS sample_kind,
                      (SELECT COUNT(*) FROM findings WHERE run_id=r.id) AS finding_count
               FROM runs r JOIN projects p ON p.id=r.project_id LEFT JOIN users u ON u.id=r.requested_by
               WHERE ?='admin' OR p.owner_id=? ORDER BY r.created_at DESC,r.id DESC LIMIT ? OFFSET ?""",
            (request.state.principal['role'], request.state.principal['id'], limit + 1, offset),
        ).fetchall()
    return {"items": [dict(row) for row in rows[:limit]], "has_more": len(rows) > limit}


def replay(db, project_id, key, body_hash):
    row = db.execute("SELECT body_hash,run_id FROM idempotency WHERE project_id=? AND key=?", (project_id, key)).fetchone()
    if not row:
        return None
    if row["body_hash"] != body_hash:
        raise ApiError(409, "IDEMPOTENCY_CONFLICT", "같은 요청 키로 다른 파일을 가져올 수 없습니다.")
    return {"id": row["run_id"], "state": "queued"}


def enqueue(project_id, key, data, cipher, requested_by=None):
    body_hash = digest(data)
    with connect() as db:
        target = project(db, project_id)
        scope = target["origin"]
        previous = replay(db, project_id, key, body_hash)
        if previous:
            return previous
        if not worker_status(db)[1]:
            raise ApiError(503, "ENGINE_UNVERIFIED", "격리된 ZAP 실행기와 워커를 준비해 주세요.", retryable=True)
    try:
        analysis, evidence, coverage = prepare(data, scope, project_url=target["url"])
    except HarError as exc:
        raise ApiError(422, "INVALID_HAR", str(exc)) from None
    if target['is_example'] and set(coverage["origin_counts"]) != {scope}:
        raise ApiError(422, "EXAMPLE_SCOPE", "예제에서는 예제 주소의 기록만 선택하세요.")
    if target['is_example'] or EXAMPLE_ORIGIN in coverage['origin_counts']:
        sample = HAR_PATH.read_bytes()
        original = coverage.get("original_sha256", body_hash)
        known = original == digest(sample)
        if known:
            source = json.loads(sample)["log"]["entries"]
            known = coverage["total"] == len(source) and all(
                item["entry_sha256"] == digest(encode(source[item["entry_index"] - 1]).encode())
                for item in evidence)
        if known or target['is_example']:
            coverage["sample_kind"] = "built_in" if known else "example_upload"
    if 'original_sha256' in coverage:
        note = json.loads(data)["log"]["_sitelens"].get("note", "")
        if isinstance(note, str):
            coverage["note"] = note.strip()[:80]
    encrypted = cipher.encrypt(analysis)
    with connect(write=True) as db:
        previous = replay(db, project_id, key, body_hash)
        if previous:
            return previous
        if not worker_status(db)[1]:
            raise ApiError(503, "ENGINE_UNVERIFIED", "격리된 ZAP 실행기와 워커를 준비해 주세요.", retryable=True)
        if db.execute("SELECT COUNT(*) FROM runs WHERE state='queued'").fetchone()[0] >= QUEUE_LIMIT:
            raise ApiError(429, "QUEUE_FULL", "대기열이 가득 찼습니다. 실행이 끝난 후 다시 시도해 주세요.", retryable=True)
        run_id = uuid4().hex
        coverage.update(source="user_supplied", origin=scope, engine={
            "core": ENGINE["core"]["version"], "pscanrules": REGISTRY["engine"]["addon_version"],
            "threshold": REGISTRY["threshold"], "lock_sha256": ENGINE_HASH,
        })
        db.execute("INSERT INTO runs(id,project_id,state,stage,created_at,coverage,requested_by) VALUES(?,?,'queued','queued',?,?,?)",
                   (run_id, project_id, now(), encode(coverage), requested_by))
        db.execute("INSERT INTO idempotency VALUES(?,?,?,?)", (project_id, key, body_hash, run_id))
        event(db, run_id, "queued", "HAR 분석을 대기열에 등록했습니다.")
        db.execute("INSERT INTO queued_har VALUES(?,?)", (run_id, encrypted))
        db.executemany("INSERT INTO evidence VALUES(?,?,?)",
                       ((run_id, row["entry_index"], encode(row)) for row in evidence))
    return {"id": run_id, "state": "queued"}


@protected.post("/projects/{project_id}/har-import", status_code=202)
async def har_import(project_id: str, request: Request,
                     key: str = Header(alias="Idempotency-Key", pattern=r"^[a-zA-Z0-9_-]{8,128}$")):
    auth.require_scan(request.state.principal)
    if request.headers.get("content-type", "").split(";", 1)[0] != "application/json":
        raise ApiError(415, "HAR_MEDIA_TYPE", "HAR 파일을 application/json 요청 본문으로 보내 주세요.")
    data = bytearray()
    async for chunk in request.stream():
        if len(data) + len(chunk) > MAX_UPLOAD:
            raise ApiError(413, "HAR_TOO_LARGE", "HAR 파일은 25 MiB 이하여야 합니다.")
        data.extend(chunk)
    return await run_in_threadpool(enqueue, project_id, key, bytes(data), request.app.state.cipher, request.state.principal['id'])


@protected.get("/runs/{run_id}")
def get_run(run_id: str):
    with connect() as db:
        row = one(db, """SELECT r.*, (SELECT COUNT(*) FROM findings WHERE run_id=r.id) AS finding_count
                         FROM runs r WHERE id=?""", (run_id,))
        return public_run(row)


@protected.post("/runs/{run_id}/cancel")
def cancel_run(run_id: str):
    with connect(write=True) as db:
        row = one(db, "SELECT * FROM runs WHERE id=?", (run_id,))
        if row["state"] == "queued":
            db.execute("UPDATE runs SET state='cancelled',stage='finished',finished_at=? WHERE id=?", (now(), run_id))
            db.execute("DELETE FROM queued_har WHERE run_id=?", (run_id,))
            db.execute("DELETE FROM queued_online WHERE run_id=?", (run_id,))
            event(db, run_id, "cancelled", "대기 중인 작업을 취소했습니다.")
        elif row["state"] == "running":
            db.execute("UPDATE runs SET cancel_requested=1 WHERE id=?", (run_id,))
        return public_run(one(db, "SELECT * FROM runs WHERE id=?", (run_id,)))


def finding(row):
    result = dict(row)
    from .workflow import CUSTOM
    if result['plugin_id'] in CUSTOM:
        group, title = CUSTOM[result['plugin_id']]
        result.update(group=group, title=title, known_variant=True,
                      verification=result.get('verification') or 'candidate')
        return result
    group, variants = RULES[result["plugin_id"]]
    result.update(group=group["name"], title=LABELS[result["plugin_id"]],
                  known_variant=result["alert_ref"] in variants,
                  verification="candidate" if result["plugin_id"] == "10023" else "observation")
    return result


@protected.get("/runs/{run_id}/finding-groups")
def finding_groups(run_id: str):
    with connect() as db:
        one(db, "SELECT id FROM runs WHERE id=?", (run_id,))
        rows = db.execute("""
            SELECT plugin_id, alert_ref, severity, verification, count, id
            FROM (
                SELECT plugin_id,alert_ref,severity,verification,id,
                       count(*) OVER family AS count,
                       row_number() OVER (family ORDER BY entry_index,id) AS position
                FROM findings WHERE run_id=?
                WINDOW family AS (PARTITION BY plugin_id,alert_ref,severity,verification)
            ) WHERE position=1
            ORDER BY CASE severity WHEN 'high' THEN 0 WHEN 'medium' THEN 1 WHEN 'low' THEN 2 ELSE 3 END,
                     count DESC, plugin_id, alert_ref, verification
        """, (run_id,)).fetchall()
    return [finding(row) for row in rows]


@protected.get("/runs/{run_id}/findings")
def findings(run_id: str, cursor: str = Query("", pattern=r"^(?:[a-f0-9]{32})?$"),
             limit: int = Query(50, ge=1, le=100), severity: SEVERITIES | None = None,
             group: str | None = Query(None, pattern=r'^[a-f0-9]{32}$')):
    with connect() as db:
        one(db, "SELECT id FROM runs WHERE id=?", (run_id,))
        selector = ''
        after = (-1, "", "", "")
        if cursor:
            point = one(db, "SELECT entry_index,plugin_id,alert_ref,id FROM findings WHERE id=? AND run_id=?", (cursor, run_id))
            after = tuple(point[k] for k in ("entry_index", "plugin_id", "alert_ref", "id"))
        args = [run_id, *after, severity, severity]
        if group:
            ref = one(db, 'SELECT plugin_id,alert_ref,severity,verification FROM findings WHERE run_id=? AND id=?', (run_id, group))
            selector = ' AND f.plugin_id=? AND f.alert_ref=? AND f.severity=? AND f.verification IS ?'
            args.extend(ref[key] for key in ('plugin_id', 'alert_ref', 'severity', 'verification'))
        rows = db.execute(
            """SELECT f.*, json_extract(e.metadata, '$.path') AS path,
                      json_extract(e.metadata, '$.path_tag') AS path_tag
               FROM findings f JOIN evidence e USING(run_id,entry_index)
               WHERE f.run_id=? AND (f.entry_index,f.plugin_id,f.alert_ref,f.id)>(?,?,?,?) AND (? IS NULL OR f.severity=?)""" + selector + ' ORDER BY f.entry_index,f.plugin_id,f.alert_ref,f.id LIMIT ?',
            (*args, limit + 1),
        ).fetchall()
    return {"items": [finding(row) for row in rows[:limit]],
            "next_cursor": rows[limit - 1]["id"] if len(rows) > limit else None}


@protected.get("/findings/{finding_id}")
def get_finding(finding_id: str):
    with connect() as db:
        row = one(db, """SELECT f.*, e.metadata AS evidence, r.coverage, r.project_id
                         FROM findings f JOIN evidence e USING(run_id,entry_index)
                         JOIN runs r ON r.id=f.run_id WHERE f.id=?""", (finding_id,))
        if row.get('case_id'):
            case = db.execute('SELECT data FROM cases WHERE id=?', (row['case_id'],)).fetchone()
            row['case'] = json.loads(case['data']) if case else None
    row["evidence"] = json.loads(row["evidence"])
    coverage = json.loads(row.pop("coverage"))
    row["engine"] = coverage.get("engine")
    return finding(row)


@protected.get("/runs/{run_id}/har-comparison")
def har_comparison(run_id: str, before: str = Query(pattern="^[a-f0-9]{32}$")):
    from .har_review import compare
    with connect() as db:
        return compare(db, before, run_id)


@protected.get("/knowledge/search")
def knowledge_search(request: Request, q: str = Query(min_length=1, max_length=1000)):
    query = q.strip()
    if not query:
        raise ApiError(422, "INVALID_INPUT", "검색어를 입력해 주세요.")
    result = request.app.state.knowledge.search(query)
    references = request.app.state.references.search_reference_documents(reference_terms(query))
    if not result["snapshot"] and not references["snapshot"]:
        raise ApiError(503, "KNOWLEDGE_UNAVAILABLE", "공식 문서 색인을 먼저 준비해 주세요.")
    return {**{field: result[field] for field in ("items", "mode", "snapshot")},
            "references": references["items"], "reference_snapshot": references["snapshot"]}


class NvdSearchInput(BaseModel):
    model_config = ConfigDict(extra='forbid', strict=True)
    query: str = Field(min_length=2, max_length=80)
    page: int = Field(default=0, ge=0, le=9999)


@protected.post('/knowledge/cves/search')
def search_cves(request: Request, payload: NvdSearchInput):
    auth.rate_limit(request, 'nvd_lookup', request.state.principal['id'], limit=20, window=60)
    return request.app.state.nvd.search(payload.query, payload.page)


def finding_reference(finding_id):
    with connect() as db:
        return one(db, """SELECT f.id AS finding_id,f.run_id,f.plugin_id,f.alert_ref,
                                 json_extract(r.coverage,'$.engine.lock_sha256') AS engine_lock_hash,
                                 json_extract(r.coverage,'$.template_version') AS template_version
                          FROM findings f JOIN runs r ON r.id=f.run_id WHERE f.id=?""", (finding_id,))


@protected.get("/findings/{finding_id}/knowledge")
def approved_knowledge(finding_id: str, request: Request, intent: Intent = "explain"):
    finding = finding_reference(finding_id)
    evidence, _ = finding_knowledge(request.app.state.knowledge, finding, intent)
    return evidence


class ExplanationInput(BaseModel):
    model_config = ConfigDict(extra="forbid")
    intent: Intent
    retry: StrictBool = False


@protected.get('/findings/{finding_id}/explanations')
def cached_explanation(finding_id: str, intent: Intent = 'explain'):
    return find_finding_explanation(finding_id, intent)


@protected.post("/findings/{finding_id}/explanations", status_code=202)
def create_explanation(finding_id: str, payload: ExplanationInput, request: Request, response: Response):
    existing = find_finding_explanation(finding_id, payload.intent)
    if existing and not payload.retry:
        response.status_code = 200
        return existing
    finding = finding_reference(finding_id)
    evidence, facts = finding_knowledge(request.app.state.knowledge, finding, payload.intent)
    config = request.app.state.ai_config
    if evidence["status"] == "ready":
        if evidence["mode"] != "hybrid":
            raise ApiError(503, "EMBEDDING_UNAVAILABLE", "E5 임베딩 색인을 먼저 준비해 주세요.")
        if config is None:
            raise ApiError(503, "AI_NOT_CONFIGURED", "외부 AI 서버 설정이 필요합니다.")
    try:
        job = queue_explanation(finding, payload.intent, evidence, facts, config, retry=payload.retry, require_worker=True)
    except ExplanationQueueFull:
        raise ApiError(429, "AI_QUEUE_FULL", "설명 생성 대기열이 가득 찼습니다.", retryable=True) from None
    except ExplanationBudgetExceeded:
        raise ApiError(429, 'AI_RUN_BUDGET', '이 검사의 AI 신규 호출 한도에 도달했습니다.') from None
    except ExplanationRetryUnavailable:
        raise ApiError(409, 'AI_RETRY_UNAVAILABLE', '현재 요청은 다시 보낼 수 없습니다. 상태와 대기 시간을 확인해 주세요.') from None
    except ExplanationWorkerUnavailable:
        raise ApiError(503, 'AI_WORKER_UNAVAILABLE', 'AI 설명 실행기를 준비해 주세요.', retryable=True) from None
    if job["status"] not in {"queued", "running"}:
        response.status_code = 200
    return job


@protected.get("/explanations/{explanation_id}")
def explanation_detail(explanation_id: str):
    job = find_explanation(explanation_id)
    if job is None:
        raise ApiError(404, "NOT_FOUND", "설명 요청을 찾을 수 없습니다.")
    return job


from .workflow_api import install as install_workflow
install_workflow(protected)

from .triage import install as install_triage
install_triage(protected)
router.include_router(protected)
app.include_router(router)

if (app_dist / "assets").is_dir():
    app.mount("/assets", StaticFiles(directory=app_dist / "assets"), name="assets")


@app.get("/{path:path}", include_in_schema=False)
def frontend(path: str):
    if path == "api" or path.startswith("api/"):
        raise ApiError(404, "NOT_FOUND", "요청한 API를 찾을 수 없습니다.")
    index = app_dist / "index.html"
    if not index.is_file():
        return Response("Build the React frontend first or use the Vite dev server.", status_code=503)
    return FileResponse(index, headers={"Cache-Control": "no-cache"})
