"""Create the local sample project for a pre-recorded HAR."""
from uuid import uuid4

from . import auth
from .db import now
from .settings import ROOT

ORIGIN = 'https://sitelens-demo.example'
HAR_NAME = 'sitelens-example.har'
HAR_PATH = ROOT / 'config' / 'example-har.json'


def ensure_project(db, user):
    auth.require_scan(user)
    owner = user['id']
    existing = db.execute('SELECT id FROM projects WHERE owner_id=? AND is_example=1', (owner,)).fetchone()
    if existing:
        return existing['id']
    identifier = uuid4().hex
    stamp = now()
    db.execute("""INSERT INTO projects(id,url,origin,environment,authorized_at,created_at,owner_id,scope_paths,is_example,start_mode)
                  VALUES(?,?,?,'test',?,?,?,'["/"]',1,'har')""",
               (identifier, ORIGIN + '/', ORIGIN, stamp, stamp, owner))
    return identifier
