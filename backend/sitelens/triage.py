"""Project-owned review workflow over recorded findings. No target traffic."""
from datetime import date
from typing import Literal

from fastapi import Query, Request
from pydantic import BaseModel, ConfigDict, Field

from . import auth
from .catalog import LABELS
from .db import audit, connect, now
from .errors import ApiError
from .workflow import CUSTOM

Status = Literal["open", "working", "recheck", "resolved", "dismissed", "accepted"]


class Change(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)
    status: Status
    assignee: str = Field(default="", max_length=60)
    note: str = Field(default="", max_length=500)
    due: date | None = None
    version: int = Field(ge=0, strict=True)


# Group observations, not confirmed vulnerabilities. Raw request data never enters this key.
OBSERVATIONS = """
WITH records AS (
 SELECT p.id project_id,coalesce(nullif(p.alias,''),p.origin) project_name,
        p.is_example, p.archived, f.id finding_id, f.plugin_id rule, f.alert_ref ref,
        f.severity, r.id run_id, r.created_at seen, r.state, f.entry_index,
        coalesce(json_extract(e.metadata,'$.origin'),p.origin) origin,
        json_extract(e.metadata,'$.method') method, json_extract(e.metadata,'$.path_tag') tag,
        f.parameter_tag, f.case_id, json_extract(r.coverage,'$.sample_kind') sample
 FROM projects p JOIN runs r ON r.project_id=p.id
 JOIN findings f ON f.run_id=r.id LEFT JOIN evidence e USING(run_id,entry_index)
 WHERE (:admin OR p.owner_id=:uid) AND (:pid IS NULL OR p.id=:pid)
 AND r.state IN ('completed','partial')
), keyed AS (
 SELECT *,json_array(rule,ref,origin,method,tag,parameter_tag,sample,
                     CASE WHEN tag IS NULL OR case_id IS NOT NULL THEN finding_id END) issue_key
 FROM records
), numbered AS (
 SELECT *,min(seen) OVER cluster first_seen, count(*) OVER cluster occurrences,
        row_number() OVER (cluster ORDER BY seen DESC,run_id DESC,entry_index,finding_id) row_no
 FROM keyed WINDOW cluster AS (PARTITION BY project_id,issue_key)
)
"""


def scope(user, pid):
    return {"uid": user["id"], "admin": user["role"] == "admin", "pid": pid}


def group_for(db, user, finding_id):
    row = db.execute("SELECT project_id FROM runs r JOIN findings f ON f.run_id=r.id WHERE f.id=?",
                     (finding_id,)).fetchone()
    if row is None:
        raise ApiError(404, "NOT_FOUND", "기록을 찾을 수 없습니다.")
    auth.assert_project(db, row["project_id"], user)
    args = dict(scope(user, row["project_id"]), fid=finding_id)
    current = db.execute(OBSERVATIONS + """
      SELECT * FROM numbered WHERE row_no=1 AND issue_key=(SELECT issue_key FROM keyed WHERE finding_id=:fid)
    """, args).fetchone()
    if current is None:
        raise ApiError(404, "NOT_FOUND", "완료된 검사 기록이 없습니다.")
    return current


def card(row, event):
    record = {k: row[k] for k in ("project_id", "project_name", "finding_id", "rule", "ref", "severity",
                                  "run_id", "seen", "state", "origin", "method", "tag", "first_seen", "occurrences")}
    rule = row["rule"]
    record["title"] = LABELS.get(rule) or (CUSTOM[rule][1] if rule in CUSTOM else "응답 규칙")
    record.update(status="open", assignee="", due=None, version=0, repeated=False)
    if event:
        record.update(status=event["status"], assignee=event["assignee"], due=event["due"], version=event["id"])
        if event["finding_id"] != row["finding_id"] and event["status"] in ("resolved", "dismissed", "accepted"):
            record.update(status="recheck", repeated=True)
    return record


def history(db, row):
    return [dict(x) for x in db.execute("""
      SELECT h.id,h.status,h.assignee,h.note,h.due,h.created_at,h.finding_id,
             coalesce(u.username,'로컬 관리자') actor
      FROM issue_events h LEFT JOIN users u ON h.actor_id=u.id
      WHERE h.project_id=? AND h.issue_key=? ORDER BY h.id DESC LIMIT 50
    """, (row["project_id"], row["issue_key"]))]


def install(router):
    @router.get("/review-board")
    def board(request: Request, project: str | None = None, samples: bool = False,
              status: Status | None = None, severity: str | None = None,
              q: str = Query("", max_length=100), offset: int = Query(0, ge=0, le=1000000)):
        user = request.state.principal
        args = dict(scope(user, project), sample=int(samples))
        with connect() as db:
            if project:
                auth.assert_project(db, project, user)
            rows = db.execute(OBSERVATIONS + """
              SELECT n.*,h.id event_id,h.finding_id event_fid,h.status,h.assignee,h.due
              FROM numbered n LEFT JOIN issue_events h ON h.id=(
                SELECT max(id) FROM issue_events WHERE project_id=n.project_id AND issue_key=n.issue_key)
              WHERE n.row_no=1 AND n.archived=0 AND (n.is_example OR n.sample IS NOT NULL)=:sample
              ORDER BY n.seen DESC,n.finding_id
            """, args)
            counts = dict.fromkeys(("open", "working", "recheck", "resolved", "dismissed", "accepted"), 0)
            risks = dict.fromkeys(("high", "medium", "low", "informational"), 0)
            matches = []
            query = q.strip().casefold()
            for row in rows:
                event = None if not row["event_id"] else dict(id=row["event_id"], finding_id=row["event_fid"],
                    status=row["status"], assignee=row["assignee"], due=row["due"])
                item = card(row, event)
                counts[item["status"]] += 1
                if item["status"] in ("open", "working", "recheck"):
                    risks[item["severity"]] += 1
                if (status and status != item["status"]) or (severity and severity != item["severity"]):
                    continue
                if query and query not in " ".join(str(item[k]) for k in ("title","origin","rule","project_name","assignee")).casefold():
                    continue
                matches.append(item)
            priority = list(risks)
            matches.sort(key=lambda i: (i["status"] not in ("open", "working", "recheck"),
                                        priority.index(i["severity"]), i["due"] or "9999"))
            trend = [dict(r) for r in db.execute("""
              SELECT r.id,coalesce(nullif(p.alias,''),p.origin) name,r.created_at,r.state,
                     json_extract(r.coverage,'$.included') included,
                     (SELECT count(*) FROM findings f WHERE f.run_id=r.id) alerts
              FROM projects p JOIN runs r ON p.id=r.project_id
              WHERE (:admin OR p.owner_id=:uid) AND (:pid IS NULL OR p.id=:pid) AND p.archived=0
                AND (p.is_example OR json_extract(r.coverage,'$.sample_kind') IS NOT NULL)=:sample
                AND r.kind IN ('har','scan','retest') AND r.state IN ('completed','partial')
              ORDER BY r.created_at DESC,r.id DESC LIMIT 8""", args)]
            return dict(counts=counts, risks=risks, trend=trend[::-1], total=len(matches), items=matches[offset:offset+20])

    @router.get("/findings/{finding_id}/triage")
    def followup(request: Request, finding_id: str):
        with connect() as db:
            row = group_for(db, request.state.principal, finding_id)
            events = history(db, row)
            return dict(item=card(row, events[0] if events else None), events=events)

    @router.patch("/findings/{finding_id}/triage")
    def change(request: Request, finding_id: str, payload: Change):
        user = request.state.principal
        if payload.status in ("resolved", "dismissed", "accepted") and not payload.note:
            raise ApiError(422, "REASON_REQUIRED", "완료, 오탐, 위험 수용에는 판단 근거를 남겨 주세요.")
        with connect(write=True) as db:
            row = group_for(db, user, finding_id)
            events = history(db, row)
            if row["finding_id"] != finding_id or payload.version != (events[0]["id"] if events else 0):
                raise ApiError(409, "STALE_REVIEW", "더 최근의 관찰이나 변경이 있습니다. 최신 상태를 다시 불러오세요.")
            db.execute("""INSERT INTO issue_events(project_id,finding_id,issue_key,status,assignee,due,note,actor_id,created_at)
                          VALUES(?,?,?,?,?,?,?,?,?)""", (row["project_id"], finding_id, row["issue_key"], payload.status,
                          payload.assignee, payload.due.isoformat() if payload.due else None, payload.note, user["id"], now()))
            audit(db, "review_changed", user_id=user["id"], project_id=row["project_id"], run_id=row["run_id"],
                  details={"status": payload.status, "finding_id": finding_id})
            return {"saved": True}
