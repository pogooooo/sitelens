import json
import logging
import os
import threading
import time
from contextlib import contextmanager
from uuid import uuid4

from cryptography.fernet import Fernet, InvalidToken

from .catalog import ENGINE_HASH
from .db import connect, encode, initialize, now, event
from .explanations import explanation_worker
from .settings import DATA, local_secret
from .zap import EngineError, ScanCancelled, container, deadline_guard, remove_previous, resolve_image

log = logging.getLogger("sitelens.worker")


@contextmanager
def worker_lock():
    DATA.mkdir(mode=0o700, parents=True, exist_ok=True)
    with (DATA / "worker.lock").open("a+b") as file:
        file.seek(0)
        try:
            if os.name == "nt":
                import msvcrt
                msvcrt.locking(file.fileno(), msvcrt.LK_NBLCK, 1)
            else:
                import fcntl
                fcntl.flock(file.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            raise RuntimeError("이미 실행 중인 SiteLens 워커가 있습니다.") from None
        yield


def update_heartbeat(ready):
    with connect(write=True) as db:
        db.execute("""INSERT INTO worker_status VALUES(1,?,?)
                      ON CONFLICT(id) DO UPDATE SET heartbeat=excluded.heartbeat, engine_ready=excluded.engine_ready""",
                   (time.time(), ready))


def claim():
    with connect(write=True) as db:
        row = db.execute("""SELECT r.id, q.ciphertext FROM runs r JOIN queued_har q ON q.run_id=r.id
                            WHERE r.state='queued' ORDER BY r.created_at,r.id LIMIT 1""").fetchone()
        if not row:
            return None
        db.execute("UPDATE runs SET state='running',stage='starting',started_at=? WHERE id=?", (now(), row["id"]))
        db.execute("DELETE FROM queued_har WHERE run_id=?", (row["id"],))
        event(db, row["id"], "started", "HAR 분석을 시작했습니다.")
        return row["id"], row["ciphertext"]


def recover_interrupted():
    # State recovery must not depend on Docker availability; never replay claimed payloads.
    with connect(write=True) as db:
        for row in db.execute("SELECT id,coverage FROM runs WHERE state='running'").fetchall():
            coverage = json.loads(row['coverage'])
            has_results = bool(coverage.get('imported') or db.execute('SELECT 1 FROM cases WHERE run_id=? LIMIT 1', (row['id'],)).fetchone())
            state = 'partial' if has_results else 'failed'
            db.execute("UPDATE runs SET state=?,stage='finished',finished_at=?,reason_code='WORKER_INTERRUPTED' WHERE id=?",
                       (state, now(), row['id']))
            event(db, row['id'], 'interrupted', '실행기가 중단되었습니다. 이전 요청을 자동으로 재전송하지 않습니다.')


def execute_run(run_id, analysis, image, container_factory=container, external_guard=None):
    # A failed write rolls back before this separate transaction records the failure.
    try:
        return _execute_har(run_id, analysis, image, container_factory, external_guard)
    except Exception as exc:
        log.error("HAR 작업 %s 처리 실패 (%s)", run_id, type(exc).__name__)
        with connect(write=True) as db:
            changed = db.execute("""UPDATE runs SET state='failed',stage='finished',finished_at=?,
                                    reason_code='RESULT_WRITE_FAILED' WHERE id=? AND state='running'""",
                                 (now(), run_id)).rowcount
            if changed:
                event(db, run_id, 'failed', '결과를 처리하거나 저장하지 못했습니다. 새 작업으로 다시 시도하세요.')


def _execute_har(run_id, analysis, image, container_factory, external_guard):
    def is_cancelled():
        with connect() as db:
            return db.execute("SELECT cancel_requested FROM runs WHERE id=?", (run_id,)).fetchone()[0]

    def stage(name):
        guard()
        with connect(write=True) as db:
            db.execute("UPDATE runs SET stage=? WHERE id=?", (name, run_id))
            event(db, run_id, name, {'importing': '수집한 응답을 분석기로 가져옵니다.', 'scanning': '보안 규칙을 분석합니다.',
                                   'collecting': '결과와 증거를 연결합니다.'}.get(name, '검사를 진행합니다.'))

    guard = external_guard or deadline_guard(is_cancelled)
    results = []
    observed = {}
    state, reason = "failed", None
    with connect() as db:
        expected = {row["entry_index"] for row in db.execute("SELECT entry_index FROM evidence WHERE run_id=?", (run_id,))}
    try:
        with connect() as db:
            stored = json.loads(db.execute('SELECT coverage FROM runs WHERE id=?', (run_id,)).fetchone()[0])
        if stored.get('engine', {}).get('lock_sha256') != ENGINE_HASH:
            raise EngineError('ENGINE_LOCK_CHANGED')
        observed['actual_engine'] = {'image': image, 'lock_sha256': ENGINE_HASH}
        with container_factory(image, guard) as (zap, stage_har):
            results, scan_coverage = zap.scan(lambda: stage_har(analysis), expected, stage)
            observed.update(scan_coverage)
        state = "completed"
    except ScanCancelled:
        state = "cancelled"
    except (EngineError, OSError, ValueError, KeyError, TypeError) as exc:
        reason = str(exc) if isinstance(exc, EngineError) else "ENGINE_FAILURE"
        log.warning("검사 %s 종료 (%s)", run_id, reason)
    finally:
        with connect(write=True) as db:
            row = db.execute("SELECT coverage,cancel_requested FROM runs WHERE id=?", (run_id,)).fetchone()
            coverage = json.loads(row["coverage"])
            coverage.update(observed)
            if row["cancel_requested"]:
                state = "cancelled"
            if state == "completed" and coverage["imported"] == 0:
                state, reason = "failed", "HAR_NOT_IMPORTED"
            if state == "completed" and (
                coverage["imported"] != coverage["included"]
                or any(coverage.get(key) for key in (
                    "invalid", "oversized", "missing_body", "unlinked_alerts", "import_error", "pagination_incomplete",
                ))
                or coverage.get('online', {}).get('reason_codes')
            ):
                state, reason = "partial", "INCOMPLETE_COVERAGE"
            if state in ("completed", "partial"):
                db.executemany("""INSERT INTO findings
                                  (id,run_id,entry_index,plugin_id,alert_ref,severity,confidence,
                                   message_id,parameter_tag,matched_text_sha256)
                                  VALUES(?,?,?,?,?,?,?,?,?,?)""",
                               ((uuid4().hex, run_id, *result) for result in results))
            db.execute("UPDATE runs SET state=?,stage='finished',finished_at=?,reason_code=?,coverage=? WHERE id=?",
                       (state, now(), reason, encode(coverage), run_id))
            event(db, run_id, state, '검사가 종료되었습니다.')


def verify_engine(image):
    with container(image, deadline_guard(lambda: False)) as (zap, stage_har):
        from .har import prepare
        raw = encode({"log": {"version": "1.2", "entries": [{
            "startedDateTime": "2026-11-01T00:00:00Z",
            "request": {"url": "https://probe.example/", "method": "GET", "httpVersion": "HTTP/1.1",
                        "headers": [{"name": "Host", "value": "probe.example"}]},
            "response": {"status": 200, "httpVersion": "HTTP/1.1",
                         "headers": [{"name": "Content-Type", "value": "text/html"}],
                         "content": {"text": "<html><body>SiteLens probe</body></html>"}},
        }]}}).encode()
        analysis, _, _ = prepare(raw, "https://probe.example")
        findings, coverage = zap.scan(lambda: stage_har(analysis), {1}, lambda _stage: None)
        if (coverage["imported"] != 1 or coverage["import_error"] or coverage["unlinked_alerts"]
                or coverage["pagination_incomplete"] or not any(row[1] == "10035" for row in findings)):
            raise EngineError("ZAP_HAR_PROBE_FAILED")


def worker():
    with worker_lock():
        initialize()
        cipher = Fernet((local_secret("queue.key") + "=").encode("ascii"))
        stopping = threading.Event()
        ready = threading.Event()

        def heartbeat():
            while not stopping.is_set():
                update_heartbeat(ready.is_set())
                stopping.wait(3)

        update_heartbeat(False)
        pulse = threading.Thread(target=heartbeat, daemon=True)
        pulse.start()
        explanations = threading.Thread(target=explanation_worker, args=(stopping,), daemon=True)
        explanations.start()
        checked_image = None
        next_probe = 0.0
        recovered = False
        last_error = None
        recover_interrupted()
        try:
            while True:
                if time.monotonic() >= next_probe:
                    next_probe = time.monotonic() + 15
                    try:
                        if not recovered:
                            remove_previous()
                            recovered = True
                        image = resolve_image()
                        if image != checked_image:
                            ready.clear()
                            update_heartbeat(False)
                            verify_engine(image)
                            checked_image = image
                            log.info("ZAP HAR 실행 준비 완료")
                        ready.set()
                        update_heartbeat(True)
                        last_error = None
                    except EngineError as exc:
                        checked_image = None
                        ready.clear()
                        update_heartbeat(False)
                        if str(exc) != last_error:
                            log.warning("ZAP 준비 대기 (%s)", exc)
                            last_error = str(exc)
                    if not explanations.is_alive():
                        explanations = threading.Thread(target=explanation_worker, args=(stopping,), daemon=True)
                        explanations.start()
                job = claim() if ready.is_set() else None
                if not job:
                    time.sleep(0.5)
                    continue
                run_id, ciphertext = job
                try:
                    analysis = cipher.decrypt(ciphertext)
                except InvalidToken:
                    with connect(write=True) as db:
                        db.execute("""UPDATE runs SET state='failed',stage='finished',finished_at=?,
                                      reason_code='QUEUE_PAYLOAD_INVALID' WHERE id=?""", (now(), run_id))
                    continue
                execute_run(run_id, analysis, checked_image)
                del analysis, ciphertext, job
        finally:
            stopping.set()
            pulse.join()
            explanations.join()
            update_heartbeat(False)
