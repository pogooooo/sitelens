"""Local maintenance. No command in this module prints secret material.

Backups contain authenticated, password-encrypted ZIP streams. SQLite files are
copied with the online backup API; WAL files and process state are never copied.
Restoration only writes into an explicitly supplied, existing empty directory.
"""

import hashlib
import io
import json
import os
import shutil
import sqlite3
import stat
import subprocess
import tempfile
import time
import zipfile
from contextlib import closing, contextmanager
from datetime import UTC, datetime, timedelta
from pathlib import Path, PurePosixPath

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt

from . import settings

_MAGIC = b"SITELENS-BACKUP\x01"
_CHUNK = 1024 * 1024
_TERMINAL = ("completed", "partial", "failed", "cancelled")


class MaintenanceError(ValueError):
    """An actionable maintenance failure, without secret values."""


def _private(path: Path, *, directory=False):
    if os.name == "nt":
        # chmod does not restrict Windows ACLs. Use the current user's SID so
        # names with spaces and localized account names require no shell quoting.
        identity = subprocess.run(["whoami", "/user", "/fo", "csv", "/nh"],
                                  check=True, capture_output=True, text=True)
        import csv
        sid = next(csv.reader(io.StringIO(identity.stdout)))[1]
        permission = f"*{sid}:" + ("(OI)(CI)F" if directory else "F")
        subprocess.run(["icacls", str(path), "/inheritance:r", "/grant:r", permission],
                       check=True, capture_output=True)
    else:
        path.chmod(0o700 if directory else 0o600)


def _regular(path: Path):
    attributes = path.lstat()
    if path.is_symlink() or getattr(attributes, "st_file_attributes", 0) & 0x400:
        raise MaintenanceError("Linked files and directories are not supported in a backup.")
    return stat.S_ISREG(attributes.st_mode)


def _safe_root(path, *, must_exist=True):
    path = Path(path).absolute()
    for ancestor in (path, *path.parents):
        if ancestor.exists() and (ancestor.is_symlink() or
                getattr(ancestor.lstat(), "st_file_attributes", 0) & 0x400):
            raise MaintenanceError("Maintenance paths must not contain filesystem links.")
    if must_exist and not path.is_dir():
        raise MaintenanceError("The data directory must already exist.")
    return path.resolve()


@contextmanager
def _workspace(parent):
    with tempfile.TemporaryDirectory(prefix=".sitelens-maintenance-", dir=parent) as name:
        path = Path(name)
        _private(path, directory=True)
        yield path


def _key(password, salt):
    if not isinstance(password, str) or len(password) < 12:
        raise MaintenanceError("Use a backup password of at least 12 characters.")
    return Scrypt(salt=salt, length=32, n=2**15, r=8, p=1).derive(password.encode("utf-8"))


def _inventory(root, extra_key_dirs, include_models):
    files = []
    skipped = 0
    for current, directories, filenames in os.walk(root, followlinks=False):
        directory = Path(current)
        kept = []
        for name in directories:
            child = directory / name
            _regular(child)  # Also reject junctions, including otherwise skipped folders.
            if name.startswith(".sitelens-maintenance-"):
                continue
            if not include_models and "knowledge" in child.relative_to(root).parts and name == "models":
                skipped += 1
                continue
            kept.append(name)
        directories[:] = sorted(kept)
        for name in sorted(filenames):
            path = directory / name
            if not _regular(path):
                raise MaintenanceError("The data directory contains a non-regular file.")
            if name.endswith(("-wal", "-shm", "-journal", ".pid", ".lock")):
                continue
            relative = path.relative_to(root).as_posix()
            if relative == "backup-manifest.json":
                raise MaintenanceError("The data directory contains a reserved backup path.")
            files.append((path, relative))
    for index, supplied in enumerate(extra_key_dirs):
        extra = _safe_root(supplied)
        if extra == root or extra.is_relative_to(root):
            continue
        for current, directories, filenames in os.walk(extra, followlinks=False):
            directory = Path(current)
            # External directories are key stores, never whole runtime backups.
            directories[:] = [name for name in sorted(directories)
                              if not (directory / name).resolve().is_relative_to(root)]
            for name in directories:
                _regular(directory / name)
            for name in sorted(filenames):
                if not name.lower().endswith((".key", ".token")):
                    continue
                path = directory / name
                if not _regular(path):
                    raise MaintenanceError("A key store contains a non-regular file.")
                files.append((path, f"external-keys/{index}/" + path.relative_to(extra).as_posix()))
    names = [name.casefold() for _, name in files]
    if len(names) != len(set(names)):
        raise MaintenanceError("A data file and an external key store use the same backup path.")
    return files, skipped


def _secret_inventory(files):
    return {name: path.read_bytes() for path, name in files
            if name.lower().endswith((".key", ".token"))}


def _sqlite_file(path):
    with path.open("rb") as file:
        return file.read(16) == b"SQLite format 3\x00"


def _snapshot(source, target):
    started = time.monotonic()

    def progress(_status, _remaining, _total):
        if time.monotonic() - started > 60:
            raise MaintenanceError("SQLite backup timed out; retry when database writes are quieter.")

    with closing(sqlite3.connect(source.as_uri() + "?mode=ro", uri=True, timeout=10)) as origin, \
            closing(sqlite3.connect(target)) as snapshot:
        origin.backup(snapshot, pages=256, progress=progress, sleep=0.05)
        if snapshot.execute("PRAGMA quick_check").fetchone()[0] != "ok":
            raise MaintenanceError("The SQLite snapshot failed its integrity check.")


class _EncryptedWriter:
    def __init__(self, file, encryptor):
        self.file, self.encryptor, self.position = file, encryptor, 0

    def write(self, value):
        self.file.write(self.encryptor.update(value))
        self.position += len(value)
        return len(value)

    def tell(self):
        return self.position

    def flush(self):
        self.file.flush()


def backup_data(output, password, *, data_dir=None, extra_key_dirs=(), include_models=False):
    """Create a new encrypted backup; output must be outside DATA and not exist.

    Extra key stores include only *.key and *.token and restore under
    external-keys/<index>/, never into their original external locations.
    Downloadable knowledge/models are omitted unless include_models=True.
    """
    root = _safe_root(data_dir or settings.DATA)
    destination = Path(output).absolute()
    parent = _safe_root(destination.parent)
    destination = parent / destination.name
    if destination.is_relative_to(root) or destination.exists():
        raise MaintenanceError("Use a new backup filename outside the data directory.")
    salt, nonce = os.urandom(16), os.urandom(12)
    encryption_key = _key(password, salt)
    if not (root / "sitelens.sqlite3").is_file():
        raise MaintenanceError("The data directory does not contain a SiteLens database.")
    if not _sqlite_file(root / "sitelens.sqlite3"):
        raise MaintenanceError("The SiteLens database is not a valid SQLite file.")
    extra_key_dirs = tuple(extra_key_dirs)
    with _workspace(root) as work:
        files, skipped = _inventory(root, extra_key_dirs, include_models)
        secrets = _secret_inventory(files)
        snapshots = {}
        for index, (path, name) in enumerate(files):
            if _sqlite_file(path):
                target = work / f"snapshot-{index}.sqlite3"
                _snapshot(path, target)
                snapshots[name] = target
        after, _ = _inventory(root, extra_key_dirs, include_models)
        if secrets != _secret_inventory(after):
            raise MaintenanceError("A local key changed during backup. Retry the backup.")
        manifest = {"format": 1, "created_at": datetime.now(UTC).isoformat(), "files": [],
                    "models_included": bool(include_models), "model_directories_omitted": skipped,
                    "external_key_directory_count": len(extra_key_dirs)}
        # The final output is created exclusively; never overwrite an existing backup.
        try:
            with destination.open("xb") as output_file:
                _private(destination)
                header = _MAGIC + salt + nonce
                output_file.write(header)
                encryptor = Cipher(algorithms.AES(encryption_key), modes.GCM(nonce)).encryptor()
                encryptor.authenticate_additional_data(header)
                with zipfile.ZipFile(_EncryptedWriter(output_file, encryptor), "w", zipfile.ZIP_DEFLATED,
                                     allowZip64=True) as archive:
                    for source, name in files:
                        digest = hashlib.sha256()
                        size = 0
                        source_file = io.BytesIO(secrets[name]) if name in secrets else snapshots.get(name, source).open("rb")
                        with source_file, archive.open(name, "w", force_zip64=True) as entry:
                            while chunk := source_file.read(_CHUNK):
                                digest.update(chunk)
                                size += len(chunk)
                                entry.write(chunk)
                        manifest["files"].append({"path": name, "size": size, "sha256": digest.hexdigest(),
                                                  "sqlite_snapshot": name in snapshots})
                    archive.writestr("backup-manifest.json", json.dumps(manifest, separators=(",", ":")))
                output_file.write(encryptor.finalize())
                output_file.write(encryptor.tag)
                output_file.flush()
                os.fsync(output_file.fileno())
        except FileExistsError:
            raise MaintenanceError("The backup file already exists.") from None
        except BaseException:
            destination.unlink(missing_ok=True)
            raise
    return {"backup": str(destination), "files": len(files), "sqlite_snapshots": len(snapshots),
            "encrypted": True, "models_included": bool(include_models), "model_directories_omitted": skipped}


def _safe_member(name):
    path = PurePosixPath(name)
    reserved = {"CON", "PRN", "AUX", "NUL", *(f"COM{i}" for i in range(1, 10)), *(f"LPT{i}" for i in range(1, 10))}
    if (not name or path.is_absolute() or "\\" in name or any(part in {".", ".."} or ":" in part
            or part.endswith((".", " ")) or part.split(".", 1)[0].upper() in reserved
            for part in name.split("/")) or path.as_posix() != name):
        raise MaintenanceError("The backup contains an unsafe file path.")
    return path


def restore_data(archive, password, *, destination):
    """Authenticate, validate, then restore to an explicitly named empty directory."""
    target = _safe_root(destination)
    if target == target.parent or any(target.iterdir()):
        raise MaintenanceError("Restore requires an existing, empty destination directory.")
    source = Path(archive).resolve(strict=True)
    if not _regular(source):
        raise MaintenanceError("The backup must be a regular file.")
    _private(target, directory=True)
    created = []
    with _workspace(target.parent) as work:
        decrypted = work / "authenticated.zip"
        with source.open("rb") as incoming:
            header = incoming.read(len(_MAGIC) + 28)
            if len(header) != len(_MAGIC) + 28 or not header.startswith(_MAGIC):
                raise MaintenanceError("Unsupported or damaged backup format.")
            salt, nonce = header[len(_MAGIC):len(_MAGIC) + 16], header[-12:]
            incoming.seek(0, os.SEEK_END)
            remaining = incoming.tell() - len(header) - 16
            if remaining < 1:
                raise MaintenanceError("The encrypted backup is truncated.")
            incoming.seek(-16, os.SEEK_END)
            tag = incoming.read(16)
            incoming.seek(len(header))
            decryptor = Cipher(algorithms.AES(_key(password, salt)), modes.GCM(nonce, tag)).decryptor()
            decryptor.authenticate_additional_data(header)
            try:
                with decrypted.open("xb") as plain:
                    while remaining:
                        chunk = incoming.read(min(_CHUNK, remaining))
                        if not chunk:
                            raise MaintenanceError("The encrypted backup is truncated.")
                        remaining -= len(chunk)
                        plain.write(decryptor.update(chunk))
                    plain.write(decryptor.finalize())
            except InvalidTag:
                raise MaintenanceError("The backup password is incorrect or the archive was modified.") from None
        staging = work / "restored"
        staging.mkdir(mode=0o700)
        try:
            with zipfile.ZipFile(decrypted) as contents:
                entries = contents.infolist()
                names = [entry.filename for entry in entries]
                if len(names) != len(set(name.casefold() for name in names)):
                    raise MaintenanceError("The backup contains duplicate file paths.")
                for name in names:
                    _safe_member(name)
                manifest = json.loads(contents.read("backup-manifest.json"))
                expected = {item["path"]: item for item in manifest["files"]}
                if (manifest["format"] != 1 or len(expected) != len(manifest["files"])
                        or set(expected) | {"backup-manifest.json"} != set(names)
                        or "sitelens.sqlite3" not in expected
                        or not expected["sitelens.sqlite3"]["sqlite_snapshot"]):
                    raise MaintenanceError("The backup manifest does not match the archive.")
                for entry in entries:
                    if entry.filename == "backup-manifest.json":
                        continue
                    mode = entry.external_attr >> 16
                    if entry.is_dir() or stat.S_ISLNK(mode):
                        raise MaintenanceError("The backup contains an unsupported file type.")
                    metadata = expected[entry.filename]
                    if entry.file_size != metadata["size"]:
                        raise MaintenanceError("A backup file failed its size check.")
                    path = staging.joinpath(*_safe_member(entry.filename).parts)
                    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
                    digest = hashlib.sha256()
                    with contents.open(entry) as reader, path.open("xb") as writer:
                        while chunk := reader.read(_CHUNK):
                            digest.update(chunk)
                            writer.write(chunk)
                    if digest.hexdigest() != metadata["sha256"]:
                        raise MaintenanceError("A backup file failed its integrity check.")
                    if metadata["sqlite_snapshot"]:
                        with closing(sqlite3.connect(path)) as database:
                            if (database.execute("PRAGMA quick_check").fetchone()[0] != "ok"
                                    or database.execute("PRAGMA foreign_key_check").fetchone()):
                                raise MaintenanceError("A restored database failed its integrity check.")
            # Recheck after validation; authentication errors leave target completely empty.
            if any(target.iterdir()):
                raise MaintenanceError("The restore destination is no longer empty.")
            for child in staging.iterdir():
                final = target / child.name
                if final.exists():
                    raise MaintenanceError("A restore destination path already exists.")
                child.rename(final)
                created.append(final)
        except (zipfile.BadZipFile, KeyError, TypeError, json.JSONDecodeError) as exc:
            raise MaintenanceError("The backup archive or manifest is invalid.") from exc
        except BaseException:
            # Only remove paths created by this restore, and only inside target.
            for child in created:
                if child.resolve().is_relative_to(target):
                    shutil.rmtree(child) if child.is_dir() else child.unlink(missing_ok=True)
            raise
    return {"destination": str(target), "files": len(expected), "restored": True,
            "external_keys": sum(name.startswith("external-keys/") for name in expected),
            "models_included": bool(manifest.get("models_included"))}


@contextmanager
def _database(data_dir, *, write=False):
    root = _safe_root(data_dir or settings.DATA)
    path = root / "sitelens.sqlite3"
    if not path.is_file() or not _regular(path):
        raise MaintenanceError("The data directory does not contain a SiteLens database.")
    with closing(sqlite3.connect(path.as_uri() + ("?mode=rw" if write else "?mode=ro"), uri=True,
                                timeout=10)) as db:
        db.row_factory = sqlite3.Row
        db.execute("PRAGMA foreign_keys=ON")
        db.execute("BEGIN IMMEDIATE" if write else "BEGIN")
        try:
            yield db
            if write:
                db.commit()
        except BaseException:
            db.rollback()
            raise


def _window(days, now):
    if isinstance(days, bool) or not isinstance(days, int) or not 1 <= days <= 36500:
        raise MaintenanceError("Retention days must be an integer from 1 to 36500.")
    stamp = now or datetime.now(UTC)
    if stamp.tzinfo is None:
        raise MaintenanceError("The maintenance clock must include a timezone.")
    stamp = stamp.astimezone(UTC)
    return stamp, stamp - timedelta(days=days)


def summarize(*, days=30, data_dir=None, now=None):
    """Return aggregate operational counts; never return users, URLs, or secrets."""
    stamp, cutoff = _window(days, now)
    with _database(data_dir) as db:
        runs = [dict(row) for row in db.execute(
            "SELECT state,kind,count(*) AS count FROM runs WHERE julianday(created_at)>=julianday(?) "
            "GROUP BY state,kind ORDER BY state,kind", (cutoff.isoformat(),))]
        severities = dict(db.execute(
            "SELECT severity,count(*) FROM findings f JOIN runs r ON r.id=f.run_id "
            "WHERE julianday(r.created_at)>=julianday(?) GROUP BY severity", (cutoff.isoformat(),)))
        audit = dict(db.execute("SELECT kind,count(*) FROM audit_events WHERE julianday(created_at)>=julianday(?) "
                                "GROUP BY kind", (cutoff.isoformat(),)))
        active = db.execute("SELECT count(*) FROM runs WHERE state IN ('queued','running')").fetchone()[0]
        projects = db.execute("SELECT count(*) FROM projects").fetchone()[0]
    return {"days": days, "since": cutoff.isoformat(), "as_of": stamp.isoformat(), "projects": projects,
            "runs": runs, "run_count": sum(row["count"] for row in runs), "active_runs": active,
            "findings_by_severity": severities, "audit_events": audit}


def retention_cleanup(*, days=30, dry_run=True, data_dir=None, now=None):
    """Remove expired sessions and terminal history, preserving active references.

    Plans and baseline chains, including non-FK runs.baseline_run_id, are traced
    before deletion. Projects, accounts, actors, resources, discoveries, keys,
    grants that remain valid, and all queued/running work are retained.
    Unknown future schema references fail the transaction instead of orphaning data.
    """
    stamp, cutoff = _window(days, now)
    counts = {}
    with _database(data_dir, write=not dry_run) as db:
        cutoff_text = cutoff.isoformat()
        eligible = {row[0] for row in db.execute(
            "SELECT id FROM runs WHERE state IN ('completed','partial','failed','cancelled') "
            "AND julianday(COALESCE(finished_at,created_at)) < julianday(?)", (cutoff_text,))}
        original_count = len(eligible)
        run_refs = {row["id"]: (row["baseline_run_id"], row["plan_id"]) for row in db.execute("SELECT * FROM runs")}
        plans = {row["id"]: dict(row) for row in db.execute("SELECT * FROM plans")}
        comparisons = dict(db.execute("SELECT run_id,baseline_run_id FROM comparisons"))
        protected_ai = {row[0] for row in db.execute(
            "SELECT a.run_id FROM explanation_attempts a JOIN explanations e ON e.id=a.explanation_id "
            "WHERE a.status IN ('queued','running') OR e.status IN ('queued','running') UNION "
            "SELECT f.run_id FROM finding_explanations l JOIN findings f ON f.id=l.finding_id "
            "JOIN explanations e ON e.id=l.explanation_id WHERE e.status IN ('queued','running')")}
        eligible -= protected_ai
        # Do not expire the source of a recent decision, or of unfinished work.
        reviews = db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='issue_events'").fetchone()
        if reviews:
            eligible.difference_update(row[0] for row in db.execute(
                "SELECT f.run_id FROM issue_events h JOIN findings f ON f.id=h.finding_id "
                "WHERE julianday(h.created_at)>=julianday(?) OR (h.status IN ('open','working','recheck') "
                "AND h.id=(SELECT max(id) FROM issue_events WHERE project_id=h.project_id AND issue_key=h.issue_key))",
                (cutoff_text,)))

        # Every retained run/plan/comparison retains its baseline transitively.
        while True:
            retained = set(run_refs) - eligible
            retained_plans = {plan_id for identifier, (_, plan_id) in run_refs.items() if identifier in retained}
            retained_plans |= {identifier for identifier, plan in plans.items() if plan["expires_at"] >= cutoff.timestamp()}
            protected = {run_refs[identifier][0] for identifier in retained}
            protected |= {baseline for identifier, baseline in comparisons.items() if identifier in retained}
            protected |= {plans[identifier]["baseline_run_id"] for identifier in retained_plans if identifier in plans}
            revised = eligible - protected
            if revised == eligible:
                break
            eligible = revised
        expired_plans = set(plans) - retained_plans
        # Temporary selection tables avoid SQLite variable limits for long histories.
        db.execute("CREATE TEMP TABLE maintenance_runs(id TEXT PRIMARY KEY)")
        db.executemany("INSERT INTO maintenance_runs VALUES(?)", ((identifier,) for identifier in eligible))
        db.execute("CREATE TEMP TABLE maintenance_plans(id TEXT PRIMARY KEY)")
        db.executemany("INSERT INTO maintenance_plans VALUES(?)", ((identifier,) for identifier in expired_plans))

        def remove(table, where, params=()):
            counts[table] = db.execute(f"SELECT count(*) FROM {table} WHERE {where}", params).fetchone()[0]
            if not dry_run:
                db.execute(f"DELETE FROM {table} WHERE {where}", params)

        selected = "run_id IN (SELECT id FROM maintenance_runs)"
        remove("operator_sessions", "expires_at<=?", (stamp.timestamp(),))
        remove("member_sessions", "expires_at<=?", (stamp.timestamp(),))
        remove("scan_grants", "expires_at<=?", (stamp.timestamp(),))
        remove("auth_attempts", "occurred_at<?", (cutoff.timestamp(),))
        remove("login_events", "julianday(created_at)<julianday(?)", (cutoff_text,))
        remove("audit_events", "julianday(created_at)<julianday(?) AND NOT EXISTS "
               "(SELECT 1 FROM runs WHERE runs.id=audit_events.run_id AND state IN ('queued','running'))", (cutoff_text,))
        # Compute unreferenced explanations against the future graph for dry-run parity.
        orphaned = """status NOT IN ('queued','running') AND julianday(updated_at)<julianday(?)
            AND NOT EXISTS (SELECT 1 FROM finding_explanations l JOIN findings f ON f.id=l.finding_id
                WHERE l.explanation_id=explanations.id AND f.run_id NOT IN (SELECT id FROM maintenance_runs))
            AND NOT EXISTS (SELECT 1 FROM explanation_attempts a WHERE a.explanation_id=explanations.id
                AND a.run_id NOT IN (SELECT id FROM maintenance_runs))"""
        for table in ("queued_har", "queued_online", "idempotency", "reports", "cases", "run_events", "comparisons",
                      "explanation_attempts"):
            remove(table, selected)
        remove("finding_explanations", "finding_id IN (SELECT id FROM findings WHERE " + selected + ")")
        remove("explanations", orphaned, (cutoff_text,))
        if reviews:
            remove("issue_events", "finding_id IN (SELECT id FROM findings WHERE " + selected + ")")
        remove("findings", selected)
        remove("evidence", selected)
        remove("plans", "id IN (SELECT id FROM maintenance_plans)")
        remove("runs", "id IN (SELECT id FROM maintenance_runs)")
        if not dry_run and db.execute("PRAGMA foreign_key_check").fetchone():
            raise MaintenanceError("Retention was rolled back because a database reference failed validation.")
    return {"dry_run": bool(dry_run), "days": days, "before": cutoff.isoformat(), "as_of": stamp.isoformat(),
            "counts": counts, "protected_old_runs": original_count - len(eligible), "deleted_runs": 0 if dry_run else len(eligible),
            "eligible_runs": len(eligible)}
