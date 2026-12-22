import json
import sqlite3
from contextlib import contextmanager
from datetime import UTC, datetime

from .settings import DATA

SCHEMA = """
CREATE TABLE IF NOT EXISTS operator_sessions (
    verifier TEXT PRIMARY KEY,
    expires_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS login_events (
    id INTEGER PRIMARY KEY,
    kind TEXT NOT NULL CHECK(kind IN ('login_success','login_failure','logout')),
    created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS projects (
    id TEXT PRIMARY KEY,
    url TEXT NOT NULL,
    origin TEXT NOT NULL,
    environment TEXT NOT NULL CHECK(environment IN ('production','test','unknown')),
    authorized_at TEXT NOT NULL,
    created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS runs (
    id TEXT PRIMARY KEY,
    project_id TEXT NOT NULL REFERENCES projects(id),
    state TEXT NOT NULL CHECK(state IN ('queued','running','completed','partial','failed','cancelled')),
    stage TEXT NOT NULL,
    created_at TEXT NOT NULL,
    started_at TEXT,
    finished_at TEXT,
    cancel_requested INTEGER NOT NULL DEFAULT 0,
    reason_code TEXT,
    coverage TEXT NOT NULL CHECK(json_valid(coverage))
);
CREATE UNIQUE INDEX IF NOT EXISTS active_worker_run ON runs((1)) WHERE state='running';
CREATE INDEX IF NOT EXISTS project_runs ON runs(project_id, created_at DESC, id DESC);
CREATE INDEX IF NOT EXISTS run_history ON runs(created_at DESC, id DESC);
CREATE TABLE IF NOT EXISTS queued_har (
    run_id TEXT PRIMARY KEY REFERENCES runs(id),
    ciphertext BLOB NOT NULL
);
CREATE TABLE IF NOT EXISTS idempotency (
    project_id TEXT NOT NULL REFERENCES projects(id),
    key TEXT NOT NULL,
    body_hash TEXT NOT NULL,
    run_id TEXT NOT NULL REFERENCES runs(id),
    PRIMARY KEY(project_id, key)
);
CREATE TABLE IF NOT EXISTS worker_status (
    id INTEGER PRIMARY KEY CHECK(id=1),
    heartbeat REAL NOT NULL,
    engine_ready INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS evidence (
    run_id TEXT NOT NULL REFERENCES runs(id),
    entry_index INTEGER NOT NULL,
    metadata TEXT NOT NULL CHECK(json_valid(metadata)),
    PRIMARY KEY(run_id, entry_index)
);
CREATE TABLE IF NOT EXISTS findings (
    id TEXT PRIMARY KEY,
    run_id TEXT NOT NULL REFERENCES runs(id),
    entry_index INTEGER NOT NULL,
    plugin_id TEXT NOT NULL,
    alert_ref TEXT NOT NULL,
    severity TEXT NOT NULL CHECK(severity IN ('informational','low','medium','high')),
    confidence TEXT NOT NULL,
    message_id TEXT NOT NULL,
    parameter_tag TEXT NOT NULL,
    matched_text_sha256 TEXT,
    FOREIGN KEY(run_id, entry_index) REFERENCES evidence(run_id, entry_index)
);
CREATE INDEX IF NOT EXISTS run_findings ON findings(run_id, id);
CREATE TABLE IF NOT EXISTS explanations (
    id TEXT PRIMARY KEY,
    canonical_key TEXT NOT NULL UNIQUE,
    status TEXT NOT NULL CHECK(status IN ('queued','running','answered','abstained','failed','unknown_outcome')),
    intent TEXT NOT NULL CHECK(intent IN ('explain','remediate','retest','cautions')),
    snapshot TEXT,
    config_hash TEXT,
    request_json TEXT NOT NULL CHECK(json_valid(request_json)),
    sources_json TEXT NOT NULL CHECK(json_valid(sources_json)),
    paragraphs_json TEXT NOT NULL DEFAULT '[]' CHECK(json_valid(paragraphs_json)),
    reason_code TEXT,
    dispatch_count INTEGER NOT NULL DEFAULT 0 CHECK(dispatch_count IN (0,1)),
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS pending_explanations ON explanations(created_at,id) WHERE status='queued';
"""

WORKFLOW_SCHEMA = """
CREATE TABLE IF NOT EXISTS issue_events (
    id INTEGER PRIMARY KEY,
    project_id TEXT NOT NULL REFERENCES projects(id),
    finding_id TEXT NOT NULL REFERENCES findings(id),
    issue_key TEXT NOT NULL, status TEXT NOT NULL, assignee TEXT NOT NULL, due TEXT, note TEXT NOT NULL,
    actor_id TEXT NOT NULL, created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS issue_timeline ON issue_events(project_id,issue_key,id DESC);

CREATE TABLE IF NOT EXISTS scan_key_requests (
 user_id TEXT PRIMARY KEY REFERENCES users(id), requested_at TEXT NOT NULL, handled_at TEXT
);
CREATE UNIQUE INDEX IF NOT EXISTS owner_example_project ON projects(owner_id) WHERE is_example=1;
CREATE TABLE IF NOT EXISTS users (
 id TEXT PRIMARY KEY, username TEXT NOT NULL UNIQUE, password_hash TEXT NOT NULL,
 role TEXT NOT NULL CHECK(role IN ('admin','member')), disabled INTEGER NOT NULL DEFAULT 0, created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS member_sessions (
 verifier TEXT PRIMARY KEY, user_id TEXT NOT NULL REFERENCES users(id), expires_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS scan_key_state (
 id INTEGER PRIMARY KEY CHECK(id=1), version TEXT NOT NULL, expires_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS scan_grants (
 user_id TEXT PRIMARY KEY REFERENCES users(id), key_version TEXT NOT NULL, expires_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS auth_attempts (bucket TEXT NOT NULL, kind TEXT NOT NULL, occurred_at REAL NOT NULL);
CREATE INDEX IF NOT EXISTS auth_attempt_time ON auth_attempts(bucket,kind,occurred_at);
CREATE TABLE IF NOT EXISTS audit_events (
 id INTEGER PRIMARY KEY, user_id TEXT, kind TEXT NOT NULL, project_id TEXT, run_id TEXT,
 details TEXT NOT NULL DEFAULT '{}' CHECK(json_valid(details)), created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS target_actors (
 id TEXT PRIMARY KEY, project_id TEXT NOT NULL REFERENCES projects(id), label TEXT NOT NULL,
 revision INTEGER NOT NULL DEFAULT 1, ciphertext BLOB, identity TEXT NOT NULL DEFAULT '{}' CHECK(json_valid(identity)),
 verification TEXT NOT NULL DEFAULT 'not_run', verified_at TEXT, reason_code TEXT,
 UNIQUE(project_id,label)
);
CREATE TABLE IF NOT EXISTS test_resources (
 id TEXT PRIMARY KEY, project_id TEXT NOT NULL REFERENCES projects(id), owner_actor_id TEXT NOT NULL REFERENCES target_actors(id),
 url TEXT NOT NULL, expected_access TEXT NOT NULL CHECK(expected_access IN ('private','public','unknown')),
 marker_ciphertext BLOB NOT NULL, revision INTEGER NOT NULL DEFAULT 1
);
CREATE TABLE IF NOT EXISTS discovered_inputs (
 id TEXT PRIMARY KEY, project_id TEXT NOT NULL REFERENCES projects(id), url TEXT NOT NULL, name TEXT NOT NULL,
 label TEXT NOT NULL, method TEXT NOT NULL, type TEXT NOT NULL DEFAULT 'text', discovered_value TEXT NOT NULL DEFAULT '',
 user_value TEXT, excluded INTEGER NOT NULL DEFAULT 0, read_only INTEGER NOT NULL DEFAULT 0,
 revision INTEGER NOT NULL DEFAULT 1, unsupported_reason TEXT, UNIQUE(project_id,url,name,method)
);
CREATE TABLE IF NOT EXISTS discovered_pages (
 project_id TEXT NOT NULL REFERENCES projects(id), url TEXT NOT NULL, actor_id TEXT NOT NULL DEFAULT '',
 metadata TEXT NOT NULL CHECK(json_valid(metadata)), PRIMARY KEY(project_id,url,actor_id)
);
CREATE TABLE IF NOT EXISTS scan_sources (
 project_id TEXT PRIMARY KEY REFERENCES projects(id),
 inventory TEXT NOT NULL CHECK(json_valid(inventory)),
 entries_selected TEXT NOT NULL CHECK(json_valid(entries_selected)),
 xss_selected TEXT NOT NULL CHECK(json_valid(xss_selected))
);
CREATE TABLE IF NOT EXISTS plans (
 id TEXT PRIMARY KEY, project_id TEXT NOT NULL REFERENCES projects(id), plan_hash TEXT NOT NULL,
 status TEXT NOT NULL CHECK(status IN ('draft','approved','expired')), kind TEXT NOT NULL,
 expires_at REAL NOT NULL, created_at TEXT NOT NULL, config TEXT NOT NULL CHECK(json_valid(config)),
 revisions TEXT NOT NULL CHECK(json_valid(revisions)), baseline_run_id TEXT REFERENCES runs(id)
);
CREATE TABLE IF NOT EXISTS queued_online (
 run_id TEXT PRIMARY KEY REFERENCES runs(id), ciphertext BLOB NOT NULL
);
CREATE TABLE IF NOT EXISTS cases (
 id TEXT PRIMARY KEY, run_id TEXT NOT NULL REFERENCES runs(id), kind TEXT NOT NULL, rule_id TEXT NOT NULL,
 verification TEXT NOT NULL, reason_code TEXT, comparison_key TEXT NOT NULL,
 data TEXT NOT NULL CHECK(json_valid(data))
);
CREATE INDEX IF NOT EXISTS case_run ON cases(run_id,id);
CREATE TABLE IF NOT EXISTS run_events (
 id INTEGER PRIMARY KEY, run_id TEXT NOT NULL REFERENCES runs(id), sequence INTEGER NOT NULL,
 kind TEXT NOT NULL, message TEXT NOT NULL, created_at TEXT NOT NULL, UNIQUE(run_id,sequence)
);
CREATE TABLE IF NOT EXISTS reports (
 id TEXT PRIMARY KEY, run_id TEXT NOT NULL REFERENCES runs(id), format TEXT NOT NULL,
 content TEXT NOT NULL, created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS comparisons (
 run_id TEXT PRIMARY KEY REFERENCES runs(id), baseline_run_id TEXT NOT NULL REFERENCES runs(id),
 data TEXT NOT NULL CHECK(json_valid(data))
);
CREATE TABLE IF NOT EXISTS online_worker_status (
 id INTEGER PRIMARY KEY CHECK(id=1), heartbeat REAL NOT NULL, ready INTEGER NOT NULL,
 reason TEXT, runtime TEXT NOT NULL DEFAULT '{}' CHECK(json_valid(runtime))
);
CREATE TABLE IF NOT EXISTS finding_explanations (
 finding_id TEXT NOT NULL REFERENCES findings(id) ON DELETE CASCADE, intent TEXT NOT NULL,
 explanation_id TEXT NOT NULL REFERENCES explanations(id), PRIMARY KEY(finding_id,intent)
);
CREATE TABLE IF NOT EXISTS explanation_attempts (
 id INTEGER PRIMARY KEY, explanation_id TEXT NOT NULL REFERENCES explanations(id), run_id TEXT NOT NULL REFERENCES runs(id),
 status TEXT NOT NULL CHECK(status IN ('queued','running','answered','abstained','failed','unknown_outcome')),
 reason_code TEXT, created_at TEXT NOT NULL, updated_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS explanation_attempt_latest ON explanation_attempts(explanation_id,id DESC);
CREATE INDEX IF NOT EXISTS explanation_attempt_run ON explanation_attempts(run_id,id);
CREATE TABLE IF NOT EXISTS ai_worker_status (
 id INTEGER PRIMARY KEY CHECK(id=1), heartbeat REAL NOT NULL, config_hash TEXT
);
"""

ADDED_COLUMNS = {
    'projects': {'alias': "TEXT NOT NULL DEFAULT ''", 'archived': 'INTEGER NOT NULL DEFAULT 0', 'owner_id': 'TEXT', 'revision': 'INTEGER NOT NULL DEFAULT 1', 'scope_paths': "TEXT NOT NULL DEFAULT '[\"/\"]'",
                 'is_example': 'INTEGER NOT NULL DEFAULT 0', 'reviewed_environment': 'TEXT', 'start_mode': 'TEXT'},
    'runs': {'kind': "TEXT NOT NULL DEFAULT 'har'", 'plan_id': 'TEXT', 'baseline_run_id': 'TEXT', 'requested_by': 'TEXT'},
    'findings': {'case_id': 'TEXT', 'verification': 'TEXT'},
    'login_events': {'user_id': 'TEXT'},
}


def now():
    return datetime.now(UTC).isoformat()


def encode(data):
    return json.dumps(data, ensure_ascii=False, separators=(",", ":"), allow_nan=False)


@contextmanager
def connect(*, write=False):
    DATA.mkdir(parents=True, mode=0o700, exist_ok=True)
    db = sqlite3.connect(DATA / "sitelens.sqlite3", timeout=10)
    db.row_factory = sqlite3.Row
    db.execute("PRAGMA foreign_keys=ON")
    try:
        if write:
            db.execute("BEGIN IMMEDIATE")
        yield db
        if write:
            db.commit()
    finally:
        db.close()


def initialize():
    with connect() as db:
        if db.execute('PRAGMA user_version').fetchone()[0] > 1:
            raise RuntimeError('Database schema is newer than this release')
        db.execute("PRAGMA journal_mode=WAL")
        db.executescript(SCHEMA)
    with connect(write=True) as db:
        for table, columns in ADDED_COLUMNS.items():
            existing = {row[1] for row in db.execute(f'PRAGMA table_info({table})')}
            for name, definition in columns.items():
                if name not in existing:
                    db.execute(f'ALTER TABLE {table} ADD COLUMN {name} {definition}')
        for statement in WORKFLOW_SCHEMA.split(';'):
            if statement.strip():
                db.execute(statement)
        db.execute('PRAGMA user_version=1')


def event(db, run_id, kind, message):
    db.execute('''INSERT INTO run_events(run_id,sequence,kind,message,created_at)
                  VALUES(?,(SELECT COALESCE(MAX(sequence),0)+1 FROM run_events WHERE run_id=?),?,?,?)''',
               (run_id, run_id, kind, message[:300], now()))


def audit(db, kind, *, user_id=None, project_id=None, run_id=None, details=None):
    db.execute('INSERT INTO audit_events(user_id,kind,project_id,run_id,details,created_at) VALUES(?,?,?,?,?,?)',
               (user_id, kind, project_id, run_id, encode(details or {}), now()))
