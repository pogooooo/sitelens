"""Render reports from explicit masked fields and trusted citation metadata."""

import json
import re
from datetime import datetime
from urllib.parse import urlsplit

from .catalog import LABELS
from .comparison import build_comparison
from .errors import ApiError
from .har import VISIBLE_HEADERS
from .sources import approved_for_explanation
from .workflow import CUSTOM

RUN_STATES = {"queued", "running", "completed", "partial", "failed", "cancelled"}
RUN_KINDS = {"har", "discover", "scan", "retest", "verify", "identity"}
CASE_STATES = {
    "not_run", "blocked", "inconclusive", "no_violation_observed", "observation", "candidate", "reproduced",
}
CASE_KINDS = {"xss", "authz", "code", "identity", "discovery", "observation"}
RUN_SOURCES = {"browser_collected", "user_supplied"}
HTTP_METHODS = {"GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"}
MEDIA_TYPES = {"text/html", "text/plain", "text/css", "application/json", "application/javascript"}
SEVERITIES = {"informational", "low", "medium", "high"}
CONFIDENCES = {"false_positive", "low", "medium", "high", "confirmed", "unknown"}
MASKED_HEADER_VALUES = {
    "x-frame-options": {"deny", "sameorigin"},
    "x-content-type-options": {"nosniff"},
    "access-control-allow-origin": {"*", "null"},
    "access-control-allow-credentials": {"true"},
    "content-type": MEDIA_TYPES,
}
COVERAGE_COUNTS = {
    "total", "included", "imported", "invalid", "oversized", "missing_body", "out_of_scope", "unlinked_alerts",
    "unknown_variants", "out_of_profile_alerts", "pages", "inputs", "requests", "blocked", "redirects",
    "response_bytes", "bytes", "skipped", "case_count",
}
COVERAGE_FLAGS = {"import_error", "pagination_incomplete", "complete", "cancelled", "deadline_exceeded"}
EVENT_LABELS = {
    "queued": "검사가 대기열에 등록되었습니다.",
    "started": "검사가 시작되었습니다.",
    "resolving": "검사 주소와 네트워크 범위를 확인했습니다.",
    "discovering": "페이지와 입력창을 읽었습니다.",
    "browser_checks": "승인된 브라우저 검사를 실행했습니다.",
    "collecting": "승인된 검사 범위의 응답을 수집했습니다.",
    "passive": "기록된 응답을 수동 분석했습니다.",
    "progress": "검사 진행 상태를 기록했습니다.",
    "completed": "검사가 종료되었습니다.",
    "partial": "일부 검사 기록을 확보했습니다.",
    "failed": "검사 중 오류가 발생했습니다.",
    "cancelled": "검사가 취소되었습니다.",
}
REASON_CODES = {
    "WORKER_INTERRUPTED", "ENGINE_FAILURE", "DOCKER_UNAVAILABLE", "DOCKER_COMMAND_TIMEOUT", "DOCKER_COMMAND_FAILED",
    "ENGINE_IMAGE_INVALID", "ZAP_API_ERROR", "ZAP_INVALID_RESPONSE", "ZAP_VERSION_MISMATCH", "ZAP_ADDON_MISMATCH",
    "ZAP_RULE_CONFIGURATION", "ZAP_MESSAGE_COUNT", "ZAP_ISOLATION_REQUIRED", "ZAP_API_UNAVAILABLE",
    "ZAP_HAR_PROBE_FAILED", "ZAP_IMPORT_EMPTY", "QUEUE_PAYLOAD_INVALID", "HAR_IMPORT_INCOMPLETE", "SCAN_TIMEOUT",
    "SCAN_AUTHORIZATION_REVOKED", "PLAN_EXPIRED", "PLAN_STALE", "PLAN_VERSION_CHANGED", "ONLINE_UNVERIFIED",
    "PUBLIC_RESPONSE_OBSERVED", "NAVIGATION_INCOMPLETE", "IDENTITY_CONFIRMED", "IDENTITY_UNCONFIRMED",
    "IDENTITY_OR_RESOURCES_UNCONFIRMED", "FIXED_TEMPLATE_ONLY", "SHARING_EXPECTED", "DENIED_OR_BLOCKED",
    "PRIVATE_MARKER_OBSERVED", "CONTROL_UNCONFIRMED", "READ_RESULT_INCONCLUSIVE",
    "CONTROL_OR_RESPONSE_UNCONFIRMED", "PRIVATE_TEST_MARKER_OBSERVED", "ACCESS_DENIAL_REQUIRES_REVIEW",
    "PRIVATE_TEST_MARKER_NOT_OBSERVED", "PRIVATE_MARKER_NOT_OBSERVED", "PAGE_INCOMPLETE", "BROWSER_EXECUTION_FAILED",
    "PUBLIC_PATTERN_REVIEW_REQUIRED", "METHOD_OR_STOP_DENIED", "REQUEST_SCOPE_DENIED", "ACTOR_DENIED",
    "REQUEST_BUDGET_EXHAUSTED", "PHASE_BUDGET_EXHAUSTED", "DNS_UNAVAILABLE", "DNS_SCOPE_DENIED",
    "RESPONSE_HEADERS_LIMIT", "RESPONSE_HEADERS_INVALID", "RESPONSE_FRAMING_INVALID", "RESPONSE_STATUS_INVALID",
    "RESPONSE_BODY_INCOMPLETE", "RESPONSE_TOO_LARGE", "UNSUPPORTED_CONTENT_ENCODING", "HTTP_OR_TLS_UNAVAILABLE",
    "TARGET_RATE_LIMITED", "BROWSER_DEADLINE", "NO_HTTP_RESPONSES", "BROWSER_RUN_FAILED", "ENGINE_LOCK_CHANGED",
}
OBSERVATION_FLAGS = {
    "complete", "identity_confirmed", "marker_present", "executed", "escaped", "reflected", "matched",
    "is_login", "is_blocked", "positive_denial",
}


def _object(raw):
    value = json.loads(raw)
    return value if isinstance(value, dict) else {}


def _enum(value, allowed, fallback=None):
    return value if isinstance(value, str) and value in allowed else fallback


def _count(value):
    return value if type(value) is int and 0 <= value <= 2**53 - 1 else None


def _hash(value, length=64):
    return value if isinstance(value, str) and re.fullmatch(rf"[0-9a-f]{{{length}}}", value) else None


def _stamp(value):
    if not isinstance(value, str) or len(value) > 45:
        return None
    try:
        stamp = datetime.fromisoformat(value)
    except ValueError:
        return None
    return stamp.isoformat() if stamp.tzinfo is not None else None


def _version(value):
    return value if isinstance(value, str) and re.fullmatch(r"[0-9]+(?:\.[0-9]+){0,3}", value) else None


def _origin(value):
    if not isinstance(value, str) or len(value) > 280:
        return None
    try:
        parsed = urlsplit(value)
        port = parsed.port
    except ValueError:
        return None
    host = parsed.hostname
    if (
        parsed.scheme not in {"http", "https"} or parsed.username is not None or not host
        or not re.fullmatch(r"[a-z0-9.-]+", host)
    ):
        return None
    authority = f"{host}:{port}" if port is not None else host
    return f"{parsed.scheme}://{authority}"


def _rule(value):
    if value in CUSTOM or (isinstance(value, str) and re.fullmatch(r"[0-9]{5}(?:-[0-9]+)?", value)):
        return value
    return None


def _coverage(value):
    if not isinstance(value, dict):
        return {}
    result = {key: count for key in sorted(COVERAGE_COUNTS) if (count := _count(value.get(key))) is not None}
    result.update((key, value[key]) for key in sorted(COVERAGE_FLAGS) if type(value.get(key)) is bool)
    reasons = value.get("reason_codes")
    if isinstance(reasons, list):
        result["reason_codes"] = list(dict.fromkeys(
            reason for item in reasons if (reason := _enum(item, REASON_CODES)) is not None
        ))
    return result


def _report_coverage(raw):
    value = _object(raw)
    engine = value.get("engine")
    result = {
        **_coverage(value),
        "source": _enum(value.get("source"), RUN_SOURCES),
        "source_sha256": _hash(value.get("source_sha256")),
        "analysis_sha256": _hash(value.get("analysis_sha256")),
        "online": _coverage(value.get("online")),
    }
    template = value.get("template_version")
    if isinstance(template, str) and re.fullmatch(r"sitelens-read-v[0-9]{1,4}", template):
        result["template_version"] = template
    if isinstance(engine, dict):
        result["engine"] = {
            "core": _version(engine.get("core")), "pscanrules": _version(engine.get("pscanrules")),
            "threshold": _enum(engine.get("threshold"), {"LOW", "MEDIUM", "HIGH"}),
            "lock_sha256": _hash(engine.get("lock_sha256")),
        }
    return result


def _masked_headers(value):
    if not isinstance(value, dict):
        return {}
    result = {}
    for name in VISIBLE_HEADERS:
        header = value.get(name)
        if not isinstance(header, dict):
            continue
        result[name] = {"count": _count(header.get("count"))}
        values = header.get("values")
        if name in MASKED_HEADER_VALUES and isinstance(values, list):
            permitted = MASKED_HEADER_VALUES[name]
            result[name]["values"] = [_enum(item, permitted, "[마스킹]") for item in values[:256]]
    return result


def _masked_cookies(value):
    if not isinstance(value, list):
        return []
    return [
        {
            "secure": item["secure"] if type(item.get("secure")) is bool else None,
            "http_only": item["http_only"] if type(item.get("http_only")) is bool else None,
            "same_site": _enum(item.get("same_site"), {"strict", "lax", "none", "invalid"}),
        }
        for item in value[:256] if isinstance(item, dict)
    ]


def _evidence(index, raw):
    value = _object(raw)
    path = value.get("path")
    return {
        "entry_index": index,
        "method": _enum(value.get("method"), HTTP_METHODS, "[마스킹]"),
        "status": _count(value.get("status")),
        "origin": _origin(value.get("origin")),
        "path": path if isinstance(path, str) and re.fullmatch(r"/(?:…(?:/…)*)?", path) else "[마스킹]",
        "path_tag": _hash(value.get("path_tag"), 12),
        "query_present": value.get("query_present") is True,
        "captured_at": _stamp(value.get("captured_at")),
        "request_header_count": _count(value.get("request_header_count")),
        "response_headers": _masked_headers(value.get("response_headers")),
        "set_cookie_attributes": _masked_cookies(value.get("set_cookie_attributes")),
        "body_bytes": _count(value.get("body_bytes")),
        "body_complete": value.get("body_complete") is True,
        **{key: _hash(value.get(key)) for key in ("body_sha256", "entry_sha256", "analysis_sha256")},
    }


def _observation(value):
    if not isinstance(value, dict):
        return {}
    return {
        **{key: value[key] for key in sorted(OBSERVATION_FLAGS) if type(value.get(key)) is bool},
        "status": _count(value.get("status")),
        "entry_index": _count(value.get("entry_index")),
        "reason_code": _enum(value.get("reason_code"), REASON_CODES),
        "content_type": _enum(value.get("content_type"), MEDIA_TYPES),
        **{key: _hash(value.get(key)) for key in ("body_sha256", "response_hash", "sha256")},
    }


def _case(row):
    value = _object(row["data"])
    indices = value.get("evidence_entry_indices")
    return {
        "id": _hash(row["id"], 32),
        "kind": _enum(row["kind"], CASE_KINDS),
        "rule_id": _rule(row["rule_id"]),
        "verification": _enum(row["verification"], CASE_STATES),
        "reason_code": _enum(row["reason_code"], REASON_CODES),
        "positive_control": value.get("positive_control") is True,
        "evidence_entry_indices": (
            [index for item in indices[:10] if (index := _count(item)) is not None]
            if isinstance(indices, list) else []
        ),
        **{phase: _observation(value.get(phase)) for phase in ("baseline", "probe", "recheck")},
        "pattern": _enum(value.get("pattern"), {
            "source-map-reference", "dynamic-eval-call", "html-assignment", "private-key-marker",
        }),
        "file_sha256": _hash(value.get("file_sha256")),
        "line": _count(value.get("line")),
    }


def _finding(row):
    rule = _rule(row["plugin_id"])
    label = CUSTOM[rule][1] if rule in CUSTOM else LABELS.get(rule)
    return {
        "id": _hash(row["id"], 32),
        "rule_id": rule, "rule_label": label,
        "alert_ref": _rule(row["alert_ref"]),
        "severity": _enum(row["severity"], SEVERITIES),
        "confidence": _enum(row["confidence"], CONFIDENCES),
        "verification": _enum(row["verification"], CASE_STATES) or ("candidate" if rule == "10023" else "observation"),
        "case_id": _hash(row["case_id"], 32),
        "evidence_entry_index": _count(row["entry_index"]),
        "matched_text_sha256": _hash(row["matched_text_sha256"]),
    }


def _citations(db, run_id):
    result = {}
    for row in db.execute(
        """SELECT f.alert_ref,e.snapshot,e.sources_json,e.request_json
           FROM finding_explanations l JOIN findings f ON f.id=l.finding_id
           JOIN explanations e ON e.id=l.explanation_id
           WHERE f.run_id=? ORDER BY f.id,l.intent""",
        (run_id,),
    ):
        envelope = json.loads(row["sources_json"])
        passages = envelope.get("sources") if isinstance(envelope, dict) else envelope
        facts = _object(row["request_json"]).get("fact_codes")
        if not isinstance(passages, list) or not isinstance(facts, list):
            continue
        for source in passages[:6]:
            if not isinstance(source, dict) or not approved_for_explanation(row["alert_ref"], [source], facts):
                continue
            result[(row["snapshot"], source["id"])] = {
                **{key: source[key] for key in ("id", "title", "section", "url", "sha256", "license", "revision")},
                "collected_at": _stamp(source.get("collected_at")),
                "snapshot": _hash(row["snapshot"]),
            }
    return list(result.values())


def _comparison(db, run_id):
    data = build_comparison(db, run_id)
    return {
        "baseline_run_id": _hash(data["baseline_run_id"], 32),
        "summary": data["summary"],
        "reason_code": data["reason_code"],
        "items": [{
            **item,
            "rule_id": _rule(item["rule_id"]),
            **{name: _hash(item[name], 32) for name in (
                "before_finding_id", "after_finding_id", "before_case_id", "after_case_id",
            )},
        } for item in data["items"]],
    }


def _markdown(report):
    sections = [
        ("검사 정보", report["run"]), ("검사 범위", report["coverage"]), ("검사 결과", report["findings"]),
        ("마스킹 증거", report["evidence"]), ("검사 케이스", report["cases"]), ("활동 기록", report["events"]),
        ("공식 출처", report["citations"]), ("재검사 비교", report["comparison"]),
    ]
    text = ["# SiteLens 검사 보고서", "", "응답에서 관찰한 결과와 마스킹한 증거를 담았습니다.", ""]
    for heading, data in sections:
        encoded = json.dumps(data, ensure_ascii=False, indent=2)
        # A markdown viewer may allow raw HTML. Keep all report data inside code
        # blocks, with HTML delimiter bytes encoded as JSON escapes.
        encoded = encoded.replace("&", "\\u0026").replace("<", "\\u003c").replace(">", "\\u003e")
        text.extend([f"## {heading}", "", "~~~json", encoded, "~~~", ""])
    return "\n".join(text)


def build_report(db, run_id, format):
    run = db.execute(
        "SELECT r.*,p.origin FROM runs r JOIN projects p ON p.id=r.project_id WHERE r.id=?", (run_id,),
    ).fetchone()
    if run is None:
        raise ApiError(404, "NOT_FOUND", "검사 결과를 찾을 수 없습니다.")
    if format not in {"json", "markdown"}:
        raise ApiError(422, "INVALID_REPORT_FORMAT", "JSON 또는 Markdown 보고서를 선택해 주세요.")

    report = {
        "schema_version": "sitelens.report.v1",
        "run": {
            "id": _hash(run_id, 32),
            "origin": _origin(run["origin"]),
            "kind": _enum(run["kind"], RUN_KINDS),
            "state": _enum(run["state"], RUN_STATES),
            "reason_code": _enum(run["reason_code"], REASON_CODES),
            **{key: _stamp(run[key]) for key in ("created_at", "started_at", "finished_at")},
        },
        "coverage": _report_coverage(run["coverage"]),
        "findings": [_finding(row) for row in db.execute(
            "SELECT * FROM findings WHERE run_id=? ORDER BY id", (run_id,),
        )],
        "evidence": [_evidence(row["entry_index"], row["metadata"]) for row in db.execute(
            "SELECT entry_index,metadata FROM evidence WHERE run_id=? ORDER BY entry_index", (run_id,),
        )],
        "cases": [_case(row) for row in db.execute("SELECT * FROM cases WHERE run_id=? ORDER BY id", (run_id,))],
        "events": [{
            "sequence": _count(row["sequence"]),
            "kind": _enum(row["kind"], EVENT_LABELS, "event"),
            "message": EVENT_LABELS.get(row["kind"], "검사 상태가 기록되었습니다."),
            "created_at": _stamp(row["created_at"]),
        } for row in db.execute(
            "SELECT sequence,kind,created_at FROM run_events WHERE run_id=? ORDER BY sequence", (run_id,),
        )],
        "citations": _citations(db, run_id),
        "comparison": _comparison(db, run_id),
    }
    return _markdown(report) if format == "markdown" else json.dumps(report, ensure_ascii=False, indent=2) + "\n"
