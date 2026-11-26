import asyncio
import hashlib
import json
import logging
import sqlite3
import time
from datetime import UTC, datetime
from uuid import uuid4

from pydantic import ValidationError

from .ai import ADAPTER_VERSION, PROMPT_VERSION, SCHEMA_VERSION, AIError, PublicRequest, generate, load_ai_config
from .catalog import ENGINE_HASH, LABELS, RULES
from .db import connect, encode, now
from .knowledge import KnowledgeStore
from .settings import ROOT, WORKER_STALE_SECONDS, knowledge_directory
from .sources import approved_for_explanation

TEMPLATE_VERSION = "v2"
QUEUE_LIMIT = 8
RUN_ATTEMPT_LIMIT = 20
RETRY_SECONDS = 15
HEARTBEAT_SECONDS = 3
SAFE_RETRY_REASONS = {"AI_RATE_LIMITED", "AI_CONNECTION_FAILED", "AI_CONFIG_CHANGED", "AI_KNOWLEDGE_CHANGED", "AI_INVALID_RESPONSE"}
NO_SEND_REASONS = ("AI_CONFIG_CHANGED", "AI_KNOWLEDGE_CHANGED", "AI_INVALID_REQUEST", "AI_QUEUE_UPGRADE_REQUIRED")
INTENT_QUERIES = {
    "explain": ("definition", "문제의 의미와 관찰 조건 definition detection"),
    "remediate": ("remediation", "보안 설정 수정 방법 remediation configuration"),
    "retest": ("verification", "수정 후 같은 응답에서 재검사 verification response header"),
    "cautions": ("caution", "주의사항과 적용 조건 caution limitation"),
}
_GUIDANCE = json.loads((ROOT / "config" / "knowledge-guidance.json").read_bytes())
if _GUIDANCE["template_version"] != TEMPLATE_VERSION:
    raise ValueError("Reviewed explanation guidance version differs from the template")
log = logging.getLogger(__name__)
ACTIVE = {'SL-XSS-READ-01': ('제한된 반사형 XSS', 'wstg-reflected-definition'),
          'SL-AUTHZ-READ-01': ('A/B 읽기 권한', 'wstg-idor-definition')}


class ExplanationQueueFull(Exception):
    pass


class ExplanationBudgetExceeded(Exception):
    pass


class ExplanationRetryUnavailable(Exception):
    pass


class ExplanationWorkerUnavailable(Exception):
    pass


def binding_key(rule, variant, lock_hash=ENGINE_HASH):
    return 'browser_read' if rule in ACTIVE else 'zap_passive', lock_hash, rule, variant, TEMPLATE_VERSION


def definition_id(variant):
    return ACTIVE[variant][1] if variant in ACTIVE else f'zap-{variant}-summary'


def guide_for(variant, intent):
    guide = _GUIDANCE["variants"].get(variant, {}).get(intent)
    return [guide] if guide is not None else []


def finding_knowledge(store, finding, intent):
    rule, variant, lock_hash = finding["plugin_id"], finding["alert_ref"], finding["engine_lock_hash"]
    status = store.status()
    result = {
        "status": "abstained",
        "reason_code": "KNOWLEDGE_UNAVAILABLE",
        "sources": [],
        "verified_guidance": [],
        "snapshot": status["snapshot"],
        "mode": "lexical",
    }
    if not status["search_ready"]:
        return result, []
    supported = (rule in ACTIVE and variant == rule and finding.get('template_version') == 'sitelens-read-v1') or (rule in RULES and variant in RULES[rule][1])
    if lock_hash != ENGINE_HASH or not supported:
        return dict(result, reason_code="BINDING_UNSUPPORTED"), []

    role, keywords = INTENT_QUERIES[intent]
    guides = guide_for(variant, intent)
    if intent != "explain" and not guides:
        return dict(result, reason_code="INSUFFICIENT_EVIDENCE"), []
    binding = binding_key(rule, variant, lock_hash)
    label = ACTIVE[rule][0] if rule in ACTIVE else LABELS[rule]
    ranked = store.search(f"{label} {rule} {keywords}", roles=(role,), binding=binding)
    if not ranked["snapshot"]:
        return dict(result, snapshot=None), []
    result.update(mode=ranked["mode"], snapshot=ranked["snapshot"])
    if not ranked["binding_found"]:
        return dict(result, reason_code="BINDING_UNSUPPORTED"), []

    required_ids = [definition_id(variant)]
    required_ids.extend(citation_id for guide in guides for citation_id in guide["citation_ids"])
    source_ids = list(dict.fromkeys(required_ids))
    context = store.approved_context(binding, source_ids, snapshot=ranked["snapshot"])
    if context is None:
        return dict(result, reason_code="INSUFFICIENT_EVIDENCE"), []
    sources, facts = context
    if not any(source["role"] == role for source in sources) or not approved_for_explanation(variant, sources, facts):
        return dict(result, reason_code="INSUFFICIENT_EVIDENCE"), []

    # Ranking determines the order of approved passages with the primary role.
    rank = {source["id"]: i for i, source in enumerate(ranked["items"])}
    sources.sort(key=lambda source: (source["id"] not in rank, rank.get(source["id"], 0)))
    return dict(result, status="ready", reason_code=None, sources=sources, verified_guidance=guides), facts


def as_explanation(row):
    sources = json.loads(row["sources_json"])
    response = json.loads(row["paragraphs_json"])
    if isinstance(sources, list):
        sources = {"sources": sources, "verified_guidance": []}
    if isinstance(response, list):
        response = {"paragraphs": response}
    can_retry = row["status"] == "failed" and row["reason_code"] in SAFE_RETRY_REASONS
    retry_after = 0
    if can_retry:
        age = (datetime.now(UTC) - datetime.fromisoformat(row["updated_at"])).total_seconds()
        retry_after = max(0, int(RETRY_SECONDS - age + 0.999))
    return {
        "id": row["id"],
        "status": row["status"],
        "reason_code": row["reason_code"],
        "intent": row["intent"],
        "snapshot": row["snapshot"],
        "sources": sources["sources"],
        "verified_guidance": sources["verified_guidance"],
        "paragraphs": response.get("paragraphs", []) if row["intent"] == "explain" else [],
        "ai_citation_ids": response.get("ai_citation_ids", []),
        "can_retry": can_retry,
        "retry_after_seconds": retry_after,
    }


def find_explanation(explanation_id):
    with connect() as db:
        row = db.execute("SELECT * FROM explanations WHERE id=?", (explanation_id,)).fetchone()
        return as_explanation(row) if row is not None else None


def find_finding_explanation(finding_id, intent):
    with connect() as db:
        row = db.execute(
            """SELECT e.* FROM finding_explanations f JOIN explanations e ON e.id=f.explanation_id
               WHERE f.finding_id=? AND f.intent=?""",
            (finding_id, intent),
        ).fetchone()
        return as_explanation(row) if row is not None else None


def ai_worker_ready(db, config):
    if config is None:
        return False
    row = db.execute("SELECT heartbeat,config_hash FROM ai_worker_status WHERE id=1").fetchone()
    return bool(row and row["config_hash"] == config.fingerprint
                and 0 <= time.time() - row["heartbeat"] <= WORKER_STALE_SECONDS)


def _public_source(source):
    return {name: source[name] for name in ("id", "title", "section", "text")}


def _link_finding(db, finding_id, intent, explanation_id):
    db.execute(
        """INSERT INTO finding_explanations(finding_id,intent,explanation_id) VALUES(?,?,?)
           ON CONFLICT(finding_id,intent) DO UPDATE SET explanation_id=excluded.explanation_id""",
        (finding_id, intent, explanation_id),
    )


def _check_queue(db, run_id, config, require_worker):
    if require_worker and not ai_worker_ready(db, config):
        raise ExplanationWorkerUnavailable
    if db.execute("SELECT count(*) FROM explanations WHERE status IN ('queued','running')").fetchone()[0] >= QUEUE_LIMIT:
        raise ExplanationQueueFull
    excluded = ",".join("?" for _ in NO_SEND_REASONS)
    attempts = db.execute(
        f"""SELECT count(*) FROM explanation_attempts WHERE run_id=?
            AND (reason_code IS NULL OR reason_code NOT IN ({excluded}))""",
        (run_id, *NO_SEND_REASONS),
    ).fetchone()[0]
    if attempts >= RUN_ATTEMPT_LIMIT:
        raise ExplanationBudgetExceeded


def _reserve_attempt(db, explanation_id, run_id, stamp):
    db.execute(
        """INSERT INTO explanation_attempts(explanation_id,run_id,status,created_at,updated_at)
           VALUES(?,?,'queued',?,?)""",
        (explanation_id, run_id, stamp, stamp),
    )


def queue_explanation(finding, intent, evidence, fact_codes, config, *, retry=False, require_worker=False):
    sources = evidence["sources"]
    status = "queued" if evidence["status"] == "ready" else "abstained"
    reason = evidence["reason_code"]
    if status == "queued" and config is None:
        # An existing answer can be read through the finding relationship.
        raise ExplanationWorkerUnavailable
    if retry and status != "queued":
        raise ExplanationRetryUnavailable
    public_request = {
        "schema_version": SCHEMA_VERSION,
        "rule_id": finding["plugin_id"],
        "variant": finding["alert_ref"],
        "template_version": TEMPLATE_VERSION,
        "intent": intent,
        "language": "ko",
        "fact_codes": sorted(set(fact_codes)),
        "sources": [_public_source(source) for source in sources],
    }
    if status == "queued":
        public_request = PublicRequest.model_validate(public_request).model_dump()
    fingerprint = config.fingerprint if config and status == "queued" else None
    verified_guidance = evidence.get("verified_guidance", [])
    key_material = {
        "request": public_request,
        "detector_kind": 'browser_read' if finding['plugin_id'] in ACTIVE else 'zap_passive',
        "engine_lock_hash": finding["engine_lock_hash"],
        "snapshot": evidence["snapshot"],
        "source_revisions": [[source["id"], source["sha256"], source["revision"]] for source in sources],
        "guidance": verified_guidance,
        "adapter": ADAPTER_VERSION,
        "prompt": PROMPT_VERSION,
        "config": fingerprint,
        "reason_code": reason,
    }
    canonical_key = hashlib.sha256(json.dumps(
        key_material, sort_keys=True, ensure_ascii=False, separators=(",", ":"),
    ).encode("utf-8")).hexdigest()
    finding_id, run_id = finding["finding_id"], finding["run_id"]
    with connect(write=True) as db:
        existing = db.execute("SELECT * FROM explanations WHERE canonical_key=?", (canonical_key,)).fetchone()
        stamp = now()
        if existing is not None:
            explanation_id = existing["id"]
            if retry and existing["status"] not in {"queued", "running"}:
                age = (datetime.now(UTC) - datetime.fromisoformat(existing["updated_at"])).total_seconds()
                if existing["status"] != "failed" or existing["reason_code"] not in SAFE_RETRY_REASONS or age < RETRY_SECONDS:
                    raise ExplanationRetryUnavailable
                _check_queue(db, run_id, config, require_worker)
                db.execute(
                    """UPDATE explanations SET status='queued',reason_code=NULL,paragraphs_json='[]',
                       dispatch_count=0,updated_at=? WHERE id=?""",
                    (stamp, explanation_id),
                )
                _reserve_attempt(db, explanation_id, run_id, stamp)
            _link_finding(db, finding_id, intent, explanation_id)
            return as_explanation(db.execute("SELECT * FROM explanations WHERE id=?", (explanation_id,)).fetchone())
        if retry:
            # The request has changed, so it should be generated as a new request.
            raise ExplanationRetryUnavailable
        if status == "queued":
            _check_queue(db, run_id, config, require_worker)
        explanation_id = uuid4().hex
        db.execute(
            """INSERT INTO explanations
               (id,canonical_key,status,intent,snapshot,config_hash,request_json,sources_json,
                reason_code,created_at,updated_at)
               VALUES(?,?,?,?,?,?,?,?,?,?,?)""",
            (explanation_id, canonical_key, status, intent, evidence["snapshot"], fingerprint,
             encode(public_request), encode({"sources": sources, "verified_guidance": verified_guidance}),
             reason, stamp, stamp),
        )
        if status == "queued":
            _reserve_attempt(db, explanation_id, run_id, stamp)
        _link_finding(db, finding_id, intent, explanation_id)
        return as_explanation(db.execute("SELECT * FROM explanations WHERE id=?", (explanation_id,)).fetchone())


def claim_explanation(config):
    with connect(write=True) as db:
        row = db.execute(
            """SELECT e.*,a.id AS attempt_id,a.status AS attempt_status,a.run_id AS attempt_run_id FROM explanations e
               LEFT JOIN explanation_attempts a ON a.id=(
                   SELECT latest.id FROM explanation_attempts latest WHERE latest.explanation_id=e.id
                   ORDER BY latest.id DESC LIMIT 1
               )
               WHERE e.status='queued' ORDER BY e.updated_at,e.id LIMIT 1""",
        ).fetchone()
        if row is None:
            return None
        stamp = now()
        reason = None
        if row["attempt_status"] != "queued" or row["dispatch_count"] != 0:
            reason = "AI_QUEUE_UPGRADE_REQUIRED"
        elif not config or row["config_hash"] != config.fingerprint:
            reason = "AI_CONFIG_CHANGED"
        if reason:
            db.execute("UPDATE explanations SET status='failed',reason_code=?,updated_at=? WHERE id=?",
                       (reason, stamp, row["id"]))
            db.execute(
                """UPDATE explanation_attempts SET status='failed',reason_code=?,updated_at=?
                   WHERE id=? AND status='queued'""",
                (reason, stamp, row["attempt_id"]),
            )
            return None
        db.execute(
            "UPDATE explanations SET status='running',dispatch_count=1,updated_at=? WHERE id=?",
            (stamp, row["id"]),
        )
        db.execute("UPDATE explanation_attempts SET status='running',updated_at=? WHERE id=?", (stamp, row["attempt_id"]))
        return dict(row)


def finish_explanation(job, status, reason=None, *, paragraphs=(), citation_ids=()):
    stamp = now()
    with connect(write=True) as db:
        updated = db.execute(
            """UPDATE explanations SET status=?,reason_code=?,paragraphs_json=?,updated_at=?
               WHERE id=? AND status='running'""",
            (status, reason, encode({"paragraphs": paragraphs, "ai_citation_ids": citation_ids}), stamp, job["id"]),
        ).rowcount
        if updated:
            db.execute(
                """UPDATE explanation_attempts SET status=?,reason_code=?,updated_at=?
                   WHERE id=? AND status='running'""",
                (status, reason, stamp, job["attempt_id"]),
            )


def _preflight(job, store):
    try:
        request = PublicRequest.model_validate_json(job["request_json"])
    except (ValidationError, TypeError, ValueError):
        raise AIError("AI_INVALID_REQUEST") from None
    if request.intent != job["intent"]:
        raise AIError("AI_INVALID_REQUEST")
    with connect() as db:
        linked = db.execute(
            """SELECT 1 FROM finding_explanations l JOIN findings f ON f.id=l.finding_id
               JOIN runs r ON r.id=f.run_id
               WHERE l.explanation_id=? AND l.intent=? AND f.run_id=? AND f.plugin_id=? AND f.alert_ref=?
                 AND json_extract(r.coverage,'$.engine.lock_sha256')=?
                 AND (f.plugin_id NOT LIKE 'SL-%' OR json_extract(r.coverage,'$.template_version')='sitelens-read-v1') LIMIT 1""",
            (job["id"], request.intent, job["attempt_run_id"], request.rule_id, request.variant, ENGINE_HASH),
        ).fetchone()
    if not linked:
        raise AIError("AI_INVALID_REQUEST")
    binding = binding_key(request.rule_id, request.variant)
    source_ids = [source.id for source in request.sources]
    required = {definition_id(request.variant)}
    guides = guide_for(request.variant, request.intent)
    try:
        stored_guides = json.loads(job["sources_json"])["verified_guidance"]
    except (KeyError, TypeError, ValueError):
        raise AIError("AI_INVALID_REQUEST") from None
    if stored_guides != guides:
        raise AIError("AI_KNOWLEDGE_CHANGED")
    required.update(cid for guide in guides for cid in guide["citation_ids"])
    if not required.issubset(source_ids) or (request.intent != "explain" and not guides):
        raise AIError("AI_INVALID_REQUEST")
    context = store.approved_context(binding, source_ids, snapshot=job["snapshot"])
    if context is None:
        raise AIError("AI_KNOWLEDGE_CHANGED")
    sources, facts = context
    if not approved_for_explanation(request.variant, sources, facts):
        raise AIError("AI_KNOWLEDGE_CHANGED")
    if [_public_source(source) for source in sources] != [source.model_dump() for source in request.sources]:
        raise AIError("AI_INVALID_REQUEST")
    if sorted(facts) != sorted(request.fact_codes):
        raise AIError("AI_INVALID_REQUEST")
    return request.model_dump()


def _heartbeat(config):
    with connect(write=True) as db:
        db.execute(
            """INSERT INTO ai_worker_status(id,heartbeat,config_hash) VALUES(1,?,?)
               ON CONFLICT(id) DO UPDATE SET heartbeat=excluded.heartbeat,config_hash=excluded.config_hash""",
            (time.time(), config.fingerprint if config else None),
        )


async def _send(config, public_request, pulse):
    if not pulse:
        return await generate(config, public_request)
    task = asyncio.create_task(generate(config, public_request))
    try:
        while not task.done():
            await asyncio.wait((task,), timeout=HEARTBEAT_SECONDS)
            if not task.done():
                await asyncio.to_thread(_heartbeat, config)
        return await task
    finally:
        if not task.done():
            task.cancel()
            await asyncio.gather(task, return_exceptions=True)


def process_explanation(config, store=None, *, pulse=False):
    job = claim_explanation(config)
    if job is None:
        return False
    if store is None:
        knowledge = knowledge_directory()
        store = KnowledgeStore(knowledge / "index.sqlite3", knowledge / "models" / "e5")
    try:
        public_request = _preflight(job, store)
        answer = asyncio.run(_send(config, public_request, pulse))
    except AIError as exc:
        finish_explanation(job, "unknown_outcome" if exc.uncertain else "failed", exc.reason_code)
    except Exception:
        log.error("AI 설명 처리 중 오류가 발생했습니다.")
        finish_explanation(job, "unknown_outcome", "AI_INTERRUPTED")
    else:
        reason = answer.reason_code.upper() if answer.reason_code else None
        if job["intent"] == "explain":
            paragraphs = [paragraph.model_dump() for paragraph in answer.paragraphs]
            citations = []
        else:
            paragraphs = []
            citations = list(dict.fromkeys(cid for paragraph in answer.paragraphs for cid in paragraph.citation_ids))
        finish_explanation(job, answer.status, reason, paragraphs=paragraphs, citation_ids=citations)
    return True


def _recover_interrupted():
    stamp = now()
    with connect(write=True) as db:
        db.execute(
            """UPDATE explanations SET status='unknown_outcome',reason_code='AI_INTERRUPTED',updated_at=?
               WHERE status='running'""", (stamp,),
        )
        db.execute(
            """UPDATE explanation_attempts SET status='unknown_outcome',reason_code='AI_INTERRUPTED',updated_at=?
               WHERE status='running'""", (stamp,),
        )


def explanation_worker(stopping):
    config = load_ai_config()
    knowledge = knowledge_directory()
    store = KnowledgeStore(knowledge / "index.sqlite3", knowledge / "models" / "e5")
    next_heartbeat = 0.0
    needs_recovery = True
    try:
        while not stopping.is_set():
            try:
                if needs_recovery:
                    _recover_interrupted()
                    needs_recovery = False
                if time.monotonic() >= next_heartbeat:
                    _heartbeat(config)
                    next_heartbeat = time.monotonic() + HEARTBEAT_SECONDS
                with connect() as db:
                    pending = db.execute("SELECT 1 FROM explanations WHERE status='queued' LIMIT 1").fetchone()
                if pending is None or not process_explanation(config, store, pulse=True):
                    stopping.wait(0.5)
            except (sqlite3.Error, OSError):
                needs_recovery = True
                log.error("AI 작업 상태를 갱신할 수 없습니다.")
                stopping.wait(1)
    finally:
        try:
            _heartbeat(None)
        except (sqlite3.Error, OSError):
            pass
