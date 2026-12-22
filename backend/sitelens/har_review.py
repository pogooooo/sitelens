"""Compare saved, masked HAR evidence without replaying requests."""
from collections import Counter, defaultdict
import json

from .catalog import LABELS
from .errors import ApiError


def _read(db, row):
    records, alerts = defaultdict(list), defaultdict(list)
    lookup = {}
    for item in db.execute("SELECT entry_index,metadata FROM evidence WHERE run_id=?", (row["id"],)):
        meta = json.loads(item["metadata"])
        if not all(meta.get(k) for k in ("origin", "method", "path_tag", "status")):
            raise ApiError(409, "EVIDENCE_INCOMPLETE", "저장된 증거가 불완전해 비교할 수 없습니다.")
        key = (meta["origin"], meta["method"], meta["path_tag"])
        records[key].append(meta)
        lookup[item["entry_index"]] = key
    for f in db.execute("SELECT * FROM findings WHERE run_id=? ORDER BY entry_index, id", (row["id"],)):
        key = lookup.get(f["entry_index"])
        if key is not None:
            alerts[(key, f["plugin_id"], f["alert_ref"], f["parameter_tag"])].append(f)
    return records, alerts


def _reason(left, right, rule, same_engine, complete):
    if not left or not right:
        return "이전 기록에 요청 없음" if not left else "이번 기록에 요청 없음"
    if not same_engine:
        return "분석기 버전 또는 설정 차이"
    if not complete:
        return "수집 또는 분석이 불완전함"
    if len(left) != 1 or len(right) != 1:
        return "같은 경로의 요청이 여러 개임"
    a, b = left[0], right[0]
    if a.get("query_present") or b.get("query_present") or a["method"] not in {"GET", "HEAD"}:
        return "마스킹된 요청을 같은 조건으로 식별할 수 없음"
    if not a.get("body_complete") or not b.get("body_complete") or a["status"] != b["status"]:
        return "응답 상태 또는 본문 범위가 다름"
    first = a.get("response_headers", {}).get("content-type")
    second = b.get("response_headers", {}).get("content-type")
    if not first or not first.get("values") or "[마스킹]" in first["values"] or first != second:
        return "응답 유형 차이"
    if rule in {"10010", "10011", "10054"} and not all(x.get("set_cookie_attributes") for x in (a, b)):
        return "쿠키 기록 미확인"
    return None


def compare(db, before, after):
    rows = {r["id"]: r for r in db.execute("SELECT * FROM runs WHERE id IN (?,?)", (before, after))}
    if len(rows) != 2 or rows[before]["project_id"] != rows[after]["project_id"]:
        raise ApiError(404, "BASELINE_NOT_FOUND", "같은 프로젝트의 다른 기록을 선택하세요.")
    older, newer = rows[before], rows[after]
    if older["created_at"] >= newer["created_at"] or any(
            r["kind"] != "har" or r["state"] not in {"completed", "partial"} for r in rows.values()):
        raise ApiError(409, "INVALID_BASELINE", "이전 HAR 분석 결과만 기준으로 선택할 수 있습니다.")
    a, b = (json.loads(r["coverage"]) for r in (older, newer))
    same = bool(a.get("engine", {}).get("lock_sha256")) and a.get("engine") == b.get("engine")
    full = all(r["state"] == "completed" for r in rows.values()) and all(
        c.get("included") == c.get("imported") and not c.get("unknown_variants") for c in (a, b))
    old, previous = _read(db, older)
    new, current = _read(db, newer)
    items = []
    for identity in sorted(previous.keys() | current.keys()):
        key, rule, ref, _ = identity
        left, right = previous.get(identity, []), current.get(identity, [])
        reason = _reason(old.get(key), new.get(key), rule, same, full)
        status = "uncertain" if reason else "retained" if left and right else "new" if right else "absent"
        items.append({"status": status, "reason": reason, "title": LABELS.get(rule, rule), "rule": rule, "ref": ref,
                      "origin": key[0], "method": key[1], "tag": key[2],
                      "before": left[0]["id"] if left else None, "after": right[0]["id"] if right else None,
                      "old_count": len(left), "new_count": len(right)})
    return {"before": before, "after": after, "items": items,
            "summary": dict(Counter(item["status"] for item in items)),
            "shared": len(old.keys() & new.keys()), "missing": len(old.keys() - new.keys()),
            "added": len(new.keys() - old.keys()), "complete": full, "same_engine": same}
