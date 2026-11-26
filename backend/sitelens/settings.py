import os
import re
import time
from pathlib import Path
from secrets import token_urlsafe
from tempfile import NamedTemporaryFile

ROOT = Path(__file__).resolve().parents[2]
DATA = Path(os.environ.get("SITELENS_DATA", ROOT / "var")).resolve()
ZAP_IMAGE = os.environ.get("SITELENS_ZAP_IMAGE", "sitelens-zap:2.17.0")
MAX_UPLOAD = 25 * 1024**2
MAX_ENTRIES = 2000
MAX_BODY = 2 * 1024**2
MAX_BODIES = 50 * 1024**2
SCAN_SECONDS = 900
WORKER_STALE_SECONDS = 15


_DNS_LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", re.ASCII)


def knowledge_directory() -> Path:
    return Path(os.environ.get("SITELENS_KNOWLEDGE_DIR", DATA / "knowledge")).resolve()


def public_origin() -> str | None:
    value = os.environ.get("SITELENS_PUBLIC_ORIGIN")
    if not value:
        return None
    hostname = value.removeprefix("https://").lower()
    labels = hostname.split(".")
    if (not value.isascii() or not value.startswith("https://") or len(hostname) > 253 or len(labels) < 2
            or labels[-1] == "localhost" or not re.search(r"[a-z]", labels[-1])
            or any(not _DNS_LABEL.fullmatch(label) for label in labels)):
        raise RuntimeError("SITELENS_PUBLIC_ORIGIN must be https:// followed by one DNS hostname without a port or path")
    return "https://" + hostname


def local_secret(name: str) -> str:
    path = DATA / name
    if not path.exists():
        DATA.mkdir(parents=True, mode=0o700, exist_ok=True)
        try:
            with os.fdopen(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "w") as file:
                file.write(token_urlsafe(32))
        except FileExistsError:
            pass
    for _ in range(20):
        value = path.read_text().strip()
        if re.fullmatch(r"[A-Za-z0-9_-]{43}", value):
            return value
        time.sleep(0.05)
    raise RuntimeError(f"Invalid local secret file: {name}")


def rotate_operator_key():
    return rotate_secret('operator.key')


def rotate_secret(name):
    if name not in {'operator.key', 'scan.key'}:
        raise ValueError('Unsupported key rotation')
    DATA.mkdir(parents=True, mode=0o700, exist_ok=True)
    file = NamedTemporaryFile(mode="w", encoding="ascii", dir=DATA, prefix='.' + name + '.', delete=False)
    replacement = Path(file.name)
    key = token_urlsafe(32)
    try:
        with file:
            file.write(key)
            file.flush()
            os.fsync(file.fileno())
        replacement.replace(DATA / name)
    finally:
        replacement.unlink(missing_ok=True)
    return key
