"""Synchronize public official documentation independently of AI approvals."""
import hashlib
import json
import re
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime
from urllib.parse import quote

import httpx

from .knowledge import KnowledgeStore, build_index
from .settings import knowledge_directory
from .sources import OFFICIAL_REPOSITORIES, RAW_BASE, SourceError, source_chunk


API = 'https://api.github.com'
LIBRARIES = {
    'cheatsheets': ('cheatsheets/', 'CC-BY-SA-4.0', 'LICENSE.md'),
    'wstg': ('document/4-Web_Application_Security_Testing/', 'CC-BY-SA-4.0', 'LICENSE'),
    'zap': ('site/content/docs/alerts/', 'MIT', 'LICENSE'),
}
_SHA = re.compile(r'[a-f0-9]{40}')
_PATH = re.compile(r'[A-Za-z0-9_.-]+(?:/[A-Za-z0-9_.-]+)*\.md')
_ALERT = re.compile(r'\d{1,6}(?:-\d+)?')
_HEADING = re.compile(r'^\s{0,3}#{1,6}\s+(.+?)\s*#*\s*$', re.M)
_FENCES = re.compile(r'^\s{0,3}(?:```|~~~)[^\n]*\n.*?^\s{0,3}(?:```|~~~)[^\n]*(?:\n|$)', re.M | re.S)
_COMMENTS = re.compile(r'<!--.*?-->', re.S)
_IMAGES = re.compile(r'!\[[^\]]*\]\([^\n)]*\)')
_MAX_DOCUMENT = 256 * 1024
_MAX_REPOSITORY_DOCUMENTS = 1500


def store(directory=None):
    root = directory or knowledge_directory()
    return KnowledgeStore(root / 'references.sqlite3', root / 'models/e5', enforce_snapshot=False)


def _download(client, url, limit, accept):
    for attempt in range(2):
        try:
            with client.stream('GET', url, headers={'Accept': accept}) as response:
                response.raise_for_status()
                data = bytearray()
                for block in response.iter_bytes():
                    data.extend(block)
                    if len(data) > limit:
                        raise SourceError('Official response exceeded its size limit')
                return bytes(data)
        except httpx.HTTPStatusError as exc:
            if attempt or exc.response.status_code not in {502, 503, 504}:
                raise SourceError(f'Official document request failed (HTTP {exc.response.status_code})') from None
        except httpx.RequestError:
            if attempt:
                raise SourceError('Could not connect to the official document service') from None


def _metadata(client, route):
    return json.loads(_download(client, API + route, 4 * 1024**2, 'application/vnd.github+json'))


def _documents(client, family):
    repo, _ = OFFICIAL_REPOSITORIES[family]
    prefix, _, _ = LIBRARIES[family]
    revision = _metadata(client, f'/repos/{repo}/commits/HEAD')['sha']
    if not _SHA.fullmatch(revision):
        raise SourceError('Invalid official source revision')
    tree = _metadata(client, f'/repos/{repo}/git/trees/{revision}?recursive=1')
    if tree.get('truncated') is not False:
        raise SourceError('Incomplete official source listing')
    documents = []
    for entry in tree['tree']:
        path = entry['path']
        filename = path.rsplit('/', 1)[-1][:-3]
        if (entry.get('type') != 'blob' or not path.startswith(prefix) or not _PATH.fullmatch(path)
                or any(part.startswith('.') for part in path.split('/'))
                or filename.lower() in {'readme', 'index', '_index'}):
            continue
        if family == 'zap' and not _ALERT.fullmatch(filename):
            continue
        if entry.get('size', 0) > _MAX_DOCUMENT or not _SHA.fullmatch(entry.get('sha', '')):
            continue
        documents.append((family, revision, path, entry['sha']))
    if not documents or len(documents) > _MAX_REPOSITORY_DOCUMENTS:
        raise SourceError('Official source listing is empty or exceeds the document limit')
    return sorted(documents)


def _clean(text):
    text = _FENCES.sub('', _COMMENTS.sub('', text))
    text = _IMAGES.sub('', text)
    return re.sub(r'[ \t]+', ' ', text).strip()


def _zap_value(header, key):
    match = re.search(r'^' + key + r':\s*(.*)$', header, re.M)
    if match is None:
        return ''
    value = match[1].strip()
    try:
        decoded = json.loads(value)
        return decoded if isinstance(decoded, str) else value
    except ValueError:
        return value.strip('"\'')


def _sections(family, name, text):
    header, body = '', text
    if text.lstrip().startswith('---'):
        _, header, body = text.split('---', 2)
    if family == 'zap':
        title = _zap_value(header, 'title') or f'ZAP {name}'
        return title, [
            ('Summary', _clean(body), 'definition'),
            ('Solution', _clean(_zap_value(header, 'solution')), 'remediation'),
        ]
    body = _clean(body)
    headings = list(_HEADING.finditer(body))
    title = _zap_value(header, 'title') or (headings[0][1] if headings else name.replace('_', ' '))
    sections = [('Overview', body[:headings[0].start()] if headings else body, 'definition')]
    for i, heading in enumerate(headings):
        end = headings[i + 1].start() if i + 1 < len(headings) else len(body)
        section = heading[1].strip('` ')
        lower = section.casefold()
        if lower in {'references', 'related articles', 'tools', 'further reading'}:
            continue
        role = 'remediation' if any(word in lower for word in ('remediat', 'mitigat', 'prevent', 'defen')) else 'definition'
        if 'test' in lower and role == 'definition':
            role = 'verification'
        sections.append((section, body[heading.end():end].strip(), role))
    return title, sections


def _read_document(client, collected_at, item):
    family, revision, path, git_hash = item
    repo, _ = OFFICIAL_REPOSITORIES[family]
    _, license_name, license_path = LIBRARIES[family]
    filename = path.rsplit('/', 1)[-1][:-3]
    raw_url = f'{RAW_BASE}/{repo}/{revision}/{quote(path)}'
    raw = _download(client, raw_url, _MAX_DOCUMENT, 'text/plain')
    blob = f'blob {len(raw)}\0'.encode() + raw
    if hashlib.sha1(blob, usedforsecurity=False).hexdigest() != git_hash:
        raise SourceError('Official document did not match the Git blob identity')
    title, sections = _sections(family, filename, raw.decode('utf-8-sig'))
    # The repository link identifies exactly the revision that produced the excerpt.
    metadata = {
        'url': f'https://github.com/{repo}/blob/{revision}/{quote(path)}',
        'source_url': raw_url,
        'license_url': f'https://github.com/{repo}/blob/{revision}/{license_path}',
        'sha256': hashlib.sha256(raw).hexdigest(), 'license': license_name,
        'revision': revision, 'collected_at': collected_at, 'reviewed_by': None,
    }
    identifier = hashlib.sha256(path.encode()).hexdigest()[:20]
    aliases = [filename.replace('_', ' '), family]
    if family == 'zap':
        aliases.append('ZAP ' + filename)
    result = []
    for section, content, role in sections:
        text = content.strip()
        if len(text) < 35:
            continue
        if len(text) > 1500:
            text = text[:1500].rsplit(' ', 1)[0] + ' …'
        result.append(source_chunk(
            metadata, id=f'library-{family}-{identifier}-{len(result)}',
            title=title[:240], section=section[:180], text=text, role=role,
            anchor=None, aliases=aliases,
        ))
    return result


def sync(directory=None):
    root = directory or knowledge_directory()
    stamp = datetime.now(UTC).isoformat()
    with httpx.Client(timeout=18, follow_redirects=False, trust_env=False,
                      headers={'User-Agent': 'SiteLens-reference-library/1'}) as client:
        sources = []
        revisions = {}
        with ThreadPoolExecutor(max_workers=8) as pool:
            for family in LIBRARIES:
                docs = _documents(client, family)
                revisions[family] = docs[0][1]
                passages = list(pool.map(lambda doc: _read_document(client, stamp, doc), docs))
                group = [source for chunks in passages for source in chunks]
                if not group:
                    raise SourceError('No searchable excerpts from an official source')
                sources.extend(group)
    result = build_index(root / 'references.sqlite3', root / 'models/e5',
                         {'sources': sources, 'bindings': []}, lexical_only=True)
    return {**result, 'revisions': revisions}
