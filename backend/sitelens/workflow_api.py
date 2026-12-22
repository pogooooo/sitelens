"""Recorded observations, reports, and the HAR sample project."""
import json
from uuid import uuid4

from fastapi import Request
from fastapi.responses import Response
from pydantic import BaseModel, ConfigDict
from typing import Literal

from . import example
from .catalog import LABELS
from .db import connect, now
from .errors import ApiError
from .workflow import CUSTOM


class ReportInput(BaseModel):
    model_config = ConfigDict(extra="forbid")
    format: Literal['json', 'markdown']
    before: str | None = None


def install(router):
    @router.post('/examples/project')
    def prepare_example(request: Request):
        with connect(write=True) as db:
            return {'id': example.ensure_project(db, request.state.principal)}

    @router.get('/runs/{run_id}/cases')
    def cases(run_id: str):
        with connect() as db:
            return [json.loads(row['data']) for row in db.execute('SELECT data FROM cases WHERE run_id=? ORDER BY id', (run_id,))]

    @router.get('/runs/{run_id}/events')
    def events(run_id: str):
        with connect() as db:
            return [dict(row) for row in db.execute('SELECT id,sequence,kind,message,created_at FROM run_events WHERE run_id=? ORDER BY sequence', (run_id,))]

    @router.get('/runs/{run_id}/comparison')
    def comparison(run_id: str):
        with connect() as db:
            row = db.execute('SELECT data FROM comparisons WHERE run_id=?', (run_id,)).fetchone()
            if not row:
                return {'baseline_run_id': None, 'run_id': run_id, 'items': [], 'summary': {}}
            result = json.loads(row['data'])
            states = {(r['run_id'], r['id']): r['verification'] for r in db.execute(
                """SELECT c.run_id,c.id,c.verification FROM cases c JOIN runs r ON r.id=c.run_id
                   JOIN runs current ON current.id=? AND current.project_id=r.project_id
                   WHERE r.id=current.id OR r.id=current.baseline_run_id""", (run_id,))}
            for item in result['items']:
                rule = item['rule_id']
                item['rule_title'] = CUSTOM[rule][1] if rule in CUSTOM else LABELS.get(rule, '응답 규칙 ' + rule)
                for side, related_run in (('before', result.get('baseline_run_id')), ('after', run_id)):
                    item[side + '_verification'] = states.get((related_run, item.get(side + '_case_id')))
            return result

    @router.post('/runs/{run_id}/reports', status_code=201)
    def create_report(run_id: str, payload: ReportInput):
        from .reports import build_report
        with connect(write=True) as db:
            content = build_report(db, run_id, payload.format, before=payload.before)
            identifier = uuid4().hex
            db.execute('INSERT INTO reports VALUES(?,?,?,?,?)', (identifier, run_id, payload.format, content, now()))
        return {'id': identifier, 'format': payload.format, 'download_url': '/api/v1/reports/' + identifier}

    @router.get('/reports/{report_id}')
    def report_download(report_id: str):
        with connect() as db:
            row = db.execute('SELECT * FROM reports WHERE id=?', (report_id,)).fetchone()
        if row is None:
            raise ApiError(404, 'NOT_FOUND', '보고서를 찾을 수 없습니다.')
        extension = 'json' if row['format'] == 'json' else 'md'
        media = 'application/json' if extension == 'json' else 'text/markdown'
        return Response(row['content'], media_type=media,
                        headers={'Content-Disposition': f'attachment; filename="sitelens-{report_id}.{extension}"'})
