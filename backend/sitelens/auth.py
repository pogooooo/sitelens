"""Member identities, revocable scan grants and project authorization."""
import hashlib
import hmac
import re
import time
import os
import threading
from contextlib import contextmanager
from secrets import token_urlsafe
from uuid import uuid4

from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError
from fastapi import Request, Response
from pydantic import BaseModel, ConfigDict, Field, model_validator

from .db import audit, connect, now
from .errors import ApiError
from .settings import local_secret

COOKIE = 'sitelens_session'
SESSION_SECONDS = 12 * 3600
PASSWORDS = PasswordHasher(time_cost=3, memory_cost=65536, parallelism=2)
DUMMY_HASH = PASSWORDS.hash(token_urlsafe(32))
_PASSWORD_SLOTS = threading.BoundedSemaphore(2)


@contextmanager
def password_slot():
    if not _PASSWORD_SLOTS.acquire(timeout=1):
        raise ApiError(429, 'AUTH_BUSY', '로그인 처리가 많습니다. 잠시 후 다시 시도해 주세요.', retryable=True)
    try:
        yield
    finally:
        _PASSWORD_SLOTS.release()


def verifier(token):
    return hmac.digest(local_secret('session.key').encode(), token.encode(), 'sha256').hex()


def operator_verifier(token):
    return hmac.digest(local_secret('operator.key').encode(), b'session:v2:' + token.encode('ascii'), 'sha256').hex()


def key_version():
    return hashlib.sha256(local_secret('scan.key').encode()).hexdigest()


def initialize_auth():
    version = key_version()
    with connect(write=True) as db:
        db.execute('INSERT OR IGNORE INTO scan_key_state VALUES(1,?,?)', (version, int(time.time()) + 90 * 86400))


def rate_limit(request, kind, identity='', *, limit=10, window=900):
    address = request.client.host if request.client else 'local'
    proxy_token = os.environ.get('SITELENS_EDGE_TOKEN', '')
    supplied = request.headers.get('x-sitelens-proxy-token', '')
    client_hash = request.headers.get('x-sitelens-client', '')
    if (proxy_token and getattr(request.state, 'public_request', False)
            and hmac.compare_digest(supplied.encode(), proxy_token.encode())
            and re.fullmatch('[a-f0-9]{64}', client_hash)):
        address = client_hash
    bucket = hmac.digest(local_secret('session.key').encode(), (address + ':' + identity.casefold()).encode(), 'sha256').hex()
    timestamp = time.time()
    with connect(write=True) as db:
        db.execute('DELETE FROM auth_attempts WHERE occurred_at<?', (timestamp - 86400,))
        count = db.execute('SELECT COUNT(*) FROM auth_attempts WHERE bucket=? AND kind=? AND occurred_at>?',
                           (bucket, kind, timestamp - window)).fetchone()[0]
        if count >= limit:
            raise ApiError(429, 'AUTH_RATE_LIMITED', '요청이 많습니다. 잠시 후 다시 시도해 주세요.', retryable=True)
        db.execute('INSERT INTO auth_attempts VALUES(?,?,?)', (bucket, kind, timestamp))


def principal(request):
    token = request.cookies.get(COOKIE, '')
    if re.fullmatch(r'[A-Za-z0-9_-]{43}', token):
        with connect() as db:
            if db.execute('SELECT 1 FROM operator_sessions WHERE verifier=? AND expires_at>?',
                          (operator_verifier(token), int(time.time()))).fetchone():
                return {'id': 'local-admin', 'username': '관리자', 'role': 'admin'}
            row = db.execute('''SELECT u.id,u.username,u.role FROM users u JOIN member_sessions s ON s.user_id=u.id
                                WHERE s.verifier=? AND s.expires_at>? AND u.disabled=0''',
                             (verifier(token), int(time.time()))).fetchone()
            if row:
                return dict(row)
    raise ApiError(401, 'LOGIN_REQUIRED', '로그인해 주세요.')


def grant_status(db, user):
    if user['role'] == 'admin':
        return True, None
    row = db.execute('''SELECT g.expires_at FROM scan_grants g JOIN scan_key_state k ON k.id=1
                       WHERE g.user_id=? AND g.key_version=k.version AND k.version=?
                       AND g.expires_at>? AND k.expires_at>?''',
                     (user['id'], key_version(), int(time.time()), int(time.time()))).fetchone()
    return (True, row['expires_at']) if row else (False, None)


def session_view(user):
    with connect() as db:
        allowed, expiry = grant_status(db, user)
    return {'authenticated': True, 'user': user, 'scan_authorized': allowed, 'grant_expires_at': expiry}


def require_scan(user):
    with connect() as db:
        if not grant_status(db, user)[0]:
            raise ApiError(403, 'SCAN_KEY_REQUIRED', '관리자에게 받은 공용 검사 키를 먼저 입력해 주세요.')


def assert_project(db, project_id, user, *, write=False):
    row = db.execute('SELECT * FROM projects WHERE id=?', (project_id,)).fetchone()
    if row is None or (user['role'] != 'admin' and row['owner_id'] != user['id']):
        raise ApiError(404, 'NOT_FOUND', '요청한 항목을 찾을 수 없습니다.')
    return dict(row)


def require_operator(request: Request):
    user = principal(request)
    request.state.principal = user
    parts = request.url.path.removeprefix('/api/v1/').split('/')
    if parts[0] == 'admin' and user['role'] != 'admin':
        raise ApiError(403, 'ADMIN_REQUIRED', '관리자 권한이 필요합니다.')
    if len(parts) < 2:
        return user
    resource, identifier = parts[:2]
    queries = {
        'projects': 'SELECT id AS project_id FROM projects WHERE id=?',
        'runs': 'SELECT project_id FROM runs WHERE id=?',
        'findings': 'SELECT r.project_id FROM findings f JOIN runs r ON r.id=f.run_id WHERE f.id=?',
        'actors': 'SELECT project_id FROM target_actors WHERE id=?',
        'inputs': 'SELECT project_id FROM discovered_inputs WHERE id=?',
        'resources': 'SELECT project_id FROM test_resources WHERE id=?',
        'plans': 'SELECT project_id FROM plans WHERE id=?',
        'reports': 'SELECT r.project_id FROM reports p JOIN runs r ON r.id=p.run_id WHERE p.id=?',
    }
    if resource == 'explanations':
        with connect() as db:
            rows = db.execute('''SELECT r.project_id FROM finding_explanations l JOIN findings f ON f.id=l.finding_id
                                 JOIN runs r ON r.id=f.run_id WHERE l.explanation_id=?''', (identifier,)).fetchall()
            allowed = user['role'] == 'admin' or any(db.execute('SELECT 1 FROM projects WHERE id=? AND owner_id=?',
                                                             (r['project_id'], user['id'])).fetchone() for r in rows)
        if not allowed:
            raise ApiError(404, 'NOT_FOUND', '요청한 항목을 찾을 수 없습니다.')
    elif resource in queries:
        with connect() as db:
            row = db.execute(queries[resource], (identifier,)).fetchone()
            if row is None:
                raise ApiError(404, 'NOT_FOUND', '요청한 항목을 찾을 수 없습니다.')
            project = assert_project(db, row['project_id'], user)
        if project['is_example'] and request.method in {'POST', 'PUT', 'PATCH', 'DELETE'}:
            if resource in {'actors', 'inputs', 'resources', 'plans'} or (
                resource == 'projects' and parts[2:] != ['har-import']
            ):
                raise ApiError(409, 'EXAMPLE_SETUP_FIXED', '내장 예제의 시험 대상과 검사 설정은 고정되어 있습니다.')
        if user['role'] == 'admin' and project.get('owner_id') not in (None, 'local-admin', user['id']):
            with connect(write=True) as db:
                audit(db, 'admin_project_access', user_id=user['id'], project_id=project['id'],
                      details={'method': request.method, 'resource': resource})
    return user


class LoginInput(BaseModel):
    model_config = ConfigDict(extra='forbid')
    username: str | None = Field(None, min_length=3, max_length=40, pattern=r'^[A-Za-z0-9_.-]+$')
    password: str | None = Field(None, min_length=1, max_length=128)
    key: str | None = Field(None, min_length=1, max_length=128)

    @model_validator(mode='after')
    def either(self):
        if not ((self.key is not None and self.username is None and self.password is None)
                or (self.key is None and self.username is not None and self.password is not None)):
            raise ValueError('Provide username/password or an administrative key')
        return self


class SignupInput(BaseModel):
    model_config = ConfigDict(extra='forbid')
    username: str = Field(min_length=3, max_length=40, pattern=r'^[A-Za-z0-9_.-]+$')
    password: str = Field(min_length=12, max_length=128)


class KeyInput(BaseModel):
    model_config = ConfigDict(extra='forbid')
    key: str = Field(min_length=1, max_length=128)


class RotationInput(BaseModel):
    model_config = ConfigDict(extra='forbid')
    valid_days: int = Field(default=90, ge=1, le=365)


def record_login(db, kind, user_id=None):
    db.execute('INSERT INTO login_events(kind,created_at,user_id) VALUES(?,?,?)', (kind, now(), user_id))
    db.execute('DELETE FROM login_events WHERE id <= (SELECT id FROM login_events ORDER BY id DESC LIMIT 1 OFFSET 1000)')


def install(router):
    @router.post('/signup', status_code=201)
    def signup(payload: SignupInput, request: Request):
        rate_limit(request, 'signup', limit=5, window=3600)
        username = payload.username.casefold()
        with password_slot():
            password_hash = PASSWORDS.hash(payload.password)
        with connect(write=True) as db:
            if db.execute('SELECT 1 FROM users WHERE username=?', (username,)).fetchone():
                raise ApiError(409, 'USERNAME_UNAVAILABLE', '사용할 수 없는 아이디입니다.')
            user = {'id': uuid4().hex, 'username': username, 'role': 'member'}
            db.execute('INSERT INTO users(id,username,password_hash,role,created_at) VALUES(?,?,?,?,?)',
                       (user['id'], username, password_hash, 'member', now()))
            audit(db, 'signup', user_id=user['id'])
        return user

    @router.post('/session', status_code=204)
    def login(payload: LoginInput, request: Request, response: Response):
        if payload.key is not None and request.state.public_request:
            raise ApiError(403, 'LOCAL_ADMIN_ONLY', '공개 주소에서는 개인 관리자 계정으로 로그인해 주세요.')
        rate_limit(request, 'login', limit=20)
        rate_limit(request, 'login_identity', payload.username or 'admin', limit=10)
        token = token_urlsafe(32)
        user_id = None
        valid = False
        if payload.key is not None:
            valid = hmac.compare_digest(payload.key.encode('utf-8'), local_secret('operator.key').encode())
            table, token_hash = 'operator_sessions', operator_verifier(token)
        else:
            with connect() as db:
                row = db.execute('SELECT * FROM users WHERE username=?', (payload.username.casefold(),)).fetchone()
            try:
                with password_slot():
                    valid = PASSWORDS.verify(row['password_hash'] if row else DUMMY_HASH, payload.password)
            except (VerificationError, InvalidHashError):
                valid = False
            valid = bool(valid and row and not row['disabled'])
            user_id = row['id'] if row else None
            table, token_hash = 'member_sessions', verifier(token)
        with connect(write=True) as db:
            record_login(db, 'login_success' if valid else 'login_failure', user_id)
            if valid:
                previous = request.cookies.get(COOKIE, '')
                if re.fullmatch(r'[A-Za-z0-9_-]{43}', previous):
                    db.execute('DELETE FROM operator_sessions WHERE verifier=?', (operator_verifier(previous),))
                    db.execute('DELETE FROM member_sessions WHERE verifier=?', (verifier(previous),))
                expiry = int(time.time()) + SESSION_SECONDS
                db.execute(f'DELETE FROM {table} WHERE expires_at<=?', (int(time.time()),))
                if table == 'member_sessions':
                    db.execute('INSERT INTO member_sessions VALUES(?,?,?)', (token_hash, user_id, expiry))
                else:
                    db.execute('INSERT INTO operator_sessions VALUES(?,?)', (token_hash, expiry))
        if not valid:
            raise ApiError(401, 'INVALID_CREDENTIALS', '로그인 정보를 확인해 주세요.')
        response.set_cookie(COOKIE, token, max_age=SESSION_SECONDS, httponly=True, samesite='strict',
                            secure=request.state.secure_session, path='/api')

    @router.get('/session')
    def current(request: Request):
        user = principal(request)
        token = request.cookies[COOKIE]
        operator = user['id'] == 'local-admin'
        table = 'operator_sessions' if operator else 'member_sessions'
        key = operator_verifier(token) if operator else verifier(token)
        with connect() as db:
            record = db.execute(f'SELECT expires_at FROM {table} WHERE verifier=?', (key,)).fetchone()
        if not record:
            raise ApiError(401, 'LOGIN_REQUIRED', '로그인해 주세요.')
        return dict(session_view(user), session_expires_at=record[0])

    @router.delete('/session', status_code=204)
    def logout(request: Request, response: Response):
        token = request.cookies.get(COOKIE, '')
        if re.fullmatch(r'[A-Za-z0-9_-]{43}', token):
            with connect(write=True) as db:
                row = db.execute('SELECT user_id FROM member_sessions WHERE verifier=?', (verifier(token),)).fetchone()
                member = db.execute('DELETE FROM member_sessions WHERE verifier=?', (verifier(token),)).rowcount
                admin = db.execute('DELETE FROM operator_sessions WHERE verifier=?', (operator_verifier(token),)).rowcount
                if member or admin:
                    record_login(db, 'logout', row['user_id'] if row else None)
        response.delete_cookie(COOKIE, path='/api', httponly=True, samesite='strict', secure=request.state.secure_session)

    @router.get('/scan-key-requests/me')
    def own_request(request: Request):
        user = principal(request)
        with connect() as db:
            row = db.execute('SELECT requested_at,handled_at FROM scan_key_requests WHERE user_id=?', (user['id'],)).fetchone()
        return dict(row) if row else None

    @router.post('/scan-key-requests/me')
    def request_key(request: Request):
        user = principal(request)
        if user['role'] == 'admin':
            raise ApiError(409, 'ALREADY_AUTHORIZED', '관리자 계정은 이미 검사할 수 있습니다.')
        with connect(write=True) as db:
            db.execute('''INSERT INTO scan_key_requests(user_id,requested_at) VALUES(?,?)
                          ON CONFLICT(user_id) DO UPDATE SET requested_at=excluded.requested_at, handled_at=NULL
                          WHERE scan_key_requests.handled_at IS NOT NULL''', (user['id'], now()))
            return dict(db.execute('SELECT requested_at,handled_at FROM scan_key_requests WHERE user_id=?', (user['id'],)).fetchone())

    @router.get('/admin/scan-key-requests')
    def pending_requests(request: Request):
        require_operator(request)
        with connect() as db:
            return [dict(row) for row in db.execute('''SELECT q.user_id,u.username,q.requested_at
                    FROM scan_key_requests q JOIN users u ON u.id=q.user_id
                    WHERE q.handled_at IS NULL ORDER BY q.requested_at''')]

    @router.post('/admin/scan-key-requests/{user_id}/handled', status_code=204)
    def mark_request_handled(user_id: str, request: Request):
        require_operator(request)
        with connect(write=True) as db:
            db.execute('UPDATE scan_key_requests SET handled_at=? WHERE user_id=? AND handled_at IS NULL', (now(), user_id))

    @router.post('/scan-grant')
    def authorize_scan(payload: KeyInput, request: Request):
        user = principal(request)
        rate_limit(request, 'scan_key', user['id'], limit=10)
        valid = hmac.compare_digest(payload.key.encode('utf-8'), local_secret('scan.key').encode())
        issued = False
        with connect(write=True) as db:
            row = db.execute('SELECT * FROM scan_key_state WHERE id=1').fetchone()
            if not valid or not row or row['expires_at'] <= time.time() or row['version'] != key_version():
                audit(db, 'scan_grant_denied', user_id=user['id'])
            else:
                if user['role'] != 'admin':
                    db.execute('''INSERT INTO scan_grants VALUES(?,?,?) ON CONFLICT(user_id) DO UPDATE
                                  SET key_version=excluded.key_version,expires_at=excluded.expires_at''',
                               (user['id'], row['version'], min(row['expires_at'], int(time.time()) + SESSION_SECONDS)))
                db.execute('DELETE FROM scan_key_requests WHERE user_id=?', (user['id'],))
                audit(db, 'scan_grant_issued', user_id=user['id'])
                issued = True
        if not issued:
            raise ApiError(403, 'INVALID_SCAN_KEY', '검사 키가 잘못되었거나 만료되었습니다.')
        return session_view(user)

    @router.delete('/scan-grant', status_code=204)
    def revoke_grant(request: Request):
        user = principal(request)
        with connect(write=True) as db:
            db.execute('DELETE FROM scan_grants WHERE user_id=?', (user['id'],))
            audit(db, 'scan_grant_revoked', user_id=user['id'])

    @router.get('/admin/scan-key')
    def scan_key_info(request: Request):
        user = require_operator(request)
        with connect() as db:
            row = db.execute('SELECT version,expires_at FROM scan_key_state WHERE id=1').fetchone()
        return {'configured': bool(row), **dict(row or {})}

    @router.post('/admin/scan-key/rotate')
    def rotate_scan_key(payload: RotationInput, request: Request):
        user = require_operator(request)
        from .settings import rotate_secret
        key = rotate_secret('scan.key')
        expiry = int(time.time()) + payload.valid_days * 86400
        with connect(write=True) as db:
            db.execute('INSERT INTO scan_key_state VALUES(1,?,?) ON CONFLICT(id) DO UPDATE SET version=excluded.version,expires_at=excluded.expires_at',
                       (key_version(), expiry))
            db.execute('DELETE FROM scan_grants')
            audit(db, 'scan_key_rotated', user_id=user['id'])
        return {'key': key, 'version': key_version(), 'expires_at': expiry}
