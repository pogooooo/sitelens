"""Metadata for historical records and HAR worker status."""
import time

from .settings import WORKER_STALE_SECONDS


TEMPLATE_VERSION = 'sitelens-read-v1'
CUSTOM = {
    'SL-XSS-READ-01': ('입력 검증', '제한된 반사형 XSS'),
    'SL-AUTHZ-READ-01': ('권한 비교', 'A/B 읽기 권한'),
    'SL-CODE-OBS-01': ('공개 코드', '공개 코드 정보 노출 후보'),
}


def worker_status(db):
    row = db.execute('SELECT heartbeat,engine_ready FROM worker_status WHERE id=1').fetchone()
    live = row is not None and 0 <= time.time() - row['heartbeat'] <= WORKER_STALE_SECONDS
    return live, bool(live and row['engine_ready'])
