import argparse
import logging
import json
import re
import sqlite3
import getpass
from pathlib import Path
from secrets import token_urlsafe
from uuid import uuid4

import uvicorn

from .db import encode, initialize, connect, now, audit
from .settings import knowledge_directory, local_secret, rotate_operator_key
from .worker import verify_engine, worker, worker_lock
from .zap import EngineError, resolve_image


def main():
    parser = argparse.ArgumentParser(prog="sitelens")
    parser.add_argument("command", choices=(
        "init-db", "operator-key", "rotate-operator-key", "serve", "worker", "doctor",
        "knowledge-build", "knowledge-status", "knowledge-sync",
        "scan-key", "create-admin", "reset-password", "backup", "restore", "retention", "summary",
    ))
    parser.add_argument("--port", type=int, default=8000)
    parser.add_argument("--lexical-only", action="store_true", help="Build the FTS index without the E5 model")
    parser.add_argument('--output', type=Path)
    parser.add_argument('--destination', type=Path)
    parser.add_argument('--password-file', type=Path)
    parser.add_argument('--credentials-out', type=Path)
    parser.add_argument('--username')
    parser.add_argument('--days', type=int, default=30)
    parser.add_argument('--apply', action='store_true')
    args = parser.parse_args()
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(message)s")
    if args.command == "init-db":
        initialize()
    elif args.command == "operator-key":
        print(local_secret("operator.key"))
    elif args.command == "rotate-operator-key":
        rotate_operator_key()
        print("Operator key replaced. Run sitelens operator-key to retrieve it.")
    elif args.command == 'scan-key':
        from .auth import initialize_auth
        initialize()
        initialize_auth()
        print(local_secret('scan.key'))
    elif args.command in {'create-admin', 'reset-password'}:
        from .auth import PASSWORDS
        if not args.username or not re.fullmatch(r'[A-Za-z0-9_.-]{3,40}', args.username):
            parser.error('--username must use 3-40 letters, digits, dots, underscores or hyphens')
        initialize()
        username = args.username.casefold()
        if args.credentials_out:
            if args.credentials_out.exists():
                parser.error('Credentials output already exists')
            password = token_urlsafe(24)
        else:
            password = args.password_file.read_text(encoding='utf-8').strip() if args.password_file else getpass.getpass('New password: ')
        if not 12 <= len(password) <= 128:
            parser.error('Password must contain 12-128 characters')
        with connect(write=True) as db:
            existing = db.execute('SELECT id FROM users WHERE username=?', (username,)).fetchone()
            if args.command == 'create-admin':
                if existing:
                    parser.error('Account already exists; use reset-password explicitly')
                user_id = uuid4().hex
                db.execute("INSERT INTO users(id,username,password_hash,role,created_at) VALUES(?,?,?,'admin',?)",
                           (user_id, username, PASSWORDS.hash(password), now()))
            else:
                if not existing:
                    parser.error('Account does not exist')
                user_id = existing['id']
                db.execute('UPDATE users SET password_hash=? WHERE id=?', (PASSWORDS.hash(password), user_id))
                db.execute('DELETE FROM member_sessions WHERE user_id=?', (user_id,))
                db.execute('DELETE FROM scan_grants WHERE user_id=?', (user_id,))
            audit(db, args.command, user_id='local-admin', details={'account_id': user_id})
            if args.credentials_out:
                import os
                args.credentials_out.parent.mkdir(parents=True, exist_ok=True)
                with os.fdopen(os.open(args.credentials_out, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), 'w', encoding='utf-8') as file:
                    json.dump({'username': username, 'password': password}, file)
                from .maintenance import _private
                _private(args.credentials_out)
        print('Account updated. Credentials are stored only in the requested local file.' if args.credentials_out else 'Account updated.')
    elif args.command in {'backup', 'restore', 'retention', 'summary'}:
        from .maintenance import backup_data, restore_data, retention_cleanup, summarize, MaintenanceError
        try:
            if args.command in {'backup', 'restore'}:
                if not args.output:
                    parser.error('--output is required (backup destination or existing archive for restore)')
                password = args.password_file.read_text(encoding='utf-8').strip() if args.password_file else getpass.getpass('Backup password: ')
                if args.command == 'backup':
                    result = backup_data(args.output, password)
                else:
                    if not args.destination:
                        parser.error('--destination must name an empty restore directory')
                    result = restore_data(args.output, password, destination=args.destination)
            else:
                result = retention_cleanup(days=args.days, dry_run=not args.apply) if args.command == 'retention' else summarize(days=args.days)
            print(encode(result))
        except (MaintenanceError, sqlite3.Error, OSError, ValueError):
            parser.exit(1, 'Maintenance failed. Check the archive, destination, password, and database references.\n')
    elif args.command == "serve":
        uvicorn.run("sitelens.api:app", host="127.0.0.1", port=args.port, access_log=False, proxy_headers=False)
    elif args.command == "worker":
        try:
            worker()
        except KeyboardInterrupt:
            pass
    elif args.command in {"knowledge-build", "knowledge-status", "knowledge-sync"}:
        from .knowledge import KnowledgeIndexError, KnowledgeStore, build_index
        from .embeddings import EmbeddingUnavailable, download_model

        directory = knowledge_directory()
        model_dir = directory / "models" / "e5"
        index_path = directory / "index.sqlite3"
        try:
            if args.command == "knowledge-build":
                from .sources import collect_corpus

                if not args.lexical_only:
                    download_model(model_dir)
                status = build_index(index_path, model_dir, collect_corpus(), lexical_only=args.lexical_only)
            elif args.command == "knowledge-sync":
                from .reference_library import sync
                status = sync(directory)
            else:
                from .reference_library import store
                status = KnowledgeStore(index_path, model_dir).status()
                status["reference_library"] = store(directory).status()
        except (EmbeddingUnavailable, KnowledgeIndexError, OSError, ValueError, RuntimeError) as exc:
            parser.exit(1, f"Knowledge index error: {exc}\n")
        print(encode(status))
    else:
        initialize()
        try:
            with worker_lock():
                verify_engine(resolve_image())
        except (EngineError, RuntimeError) as exc:
            parser.exit(1, f"ZAP HAR probe failed: {exc}\n")
        print("SQLite and isolated ZAP HAR probe ready.")


if __name__ == "__main__":
    main()
