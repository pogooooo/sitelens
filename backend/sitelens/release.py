import hashlib
import os
from .settings import ROOT


def _digest():
    result = hashlib.sha256()
    paths = [*(ROOT / 'backend' / 'sitelens').glob('*.py'), *(ROOT / 'config').glob('*.json')]
    index = ROOT / 'frontend' / 'dist' / 'index.html'
    if index.exists():
        paths.append(index)
    for path in sorted(paths):
        result.update(path.name.encode())
        result.update(path.read_bytes())
    return result.hexdigest()


VERSION = '0.2.0'
RELEASE = os.environ.get('SITELENS_RELEASE') or _digest()
