import hashlib
import json
import math
import os
import re
import sqlite3
import struct
import time
import unicodedata
from collections import defaultdict
from contextlib import closing, contextmanager
from functools import lru_cache
from pathlib import Path
from tempfile import NamedTemporaryFile
from threading import Lock
from urllib.parse import urlsplit

from .embeddings import (
    DIMENSIONS,
    MODEL_FINGERPRINT,
    PASSAGE_MAX_TOKENS,
    EmbeddingUnavailable,
    load_embedder,
    model_available,
)


class KnowledgeIndexError(RuntimeError):
    pass


_FORMAT_VERSION = 2
_VALIDATION_LOCK = Lock()
# Evaluate every approved candidate. This corpus is small; cutting it to a fast
# lexical top-k before semantic scoring loses relevant intent-specific passages.
_RRF_K = 60
_CONTEXT_LIMIT = 6
_CONTEXT_CHARACTERS = 18_000
_QUERY_CHARACTERS = 2_048
_WORD = re.compile(r"[^\W_]+")
_LATIN_TERM = re.compile(r"[a-zA-Z][a-zA-Z0-9]*(?:[-_.][a-zA-Z0-9]+)*")
_HANGUL = re.compile(r"[가-힣]")
_HASH = re.compile(r"[a-f0-9]{64}")
_ROLES = {"definition", "remediation", "verification", "caution"}
_STANCES = {"normative", "caution", "counterexample", "unknown"}
_BINDING_FIELDS = ("detector_kind", "engine_lock_hash", "rule_id", "variant", "template_version")
_SOURCE_FIELDS = ("id", "title", "section", "url", "text", "role", "collected_at", "sha256", "license", "revision")
_PROVENANCE_FIELDS = ("source_url", "license_url", "reviewed_by")
_SOURCE_COLUMNS = ", ".join(f"c.{name}" for name in _SOURCE_FIELDS)
_VECTOR = struct.Struct(f"<{DIMENSIONS}f")
_SCHEMA = """
CREATE TABLE kb_chunks (
    rowid INTEGER PRIMARY KEY,
    id TEXT NOT NULL UNIQUE,
    title TEXT NOT NULL,
    section TEXT NOT NULL,
    url TEXT NOT NULL,
    text TEXT NOT NULL,
    role TEXT NOT NULL,
    collected_at TEXT NOT NULL,
    sha256 TEXT NOT NULL,
    license TEXT NOT NULL,
    revision TEXT NOT NULL,
    stance TEXT NOT NULL,
    aliases TEXT NOT NULL,
    source_url TEXT,
    license_url TEXT,
    reviewed_by TEXT,
    chunk_sha256 TEXT NOT NULL,
    token_count INTEGER,
    embedding BLOB
);
CREATE VIRTUAL TABLE kb_fts USING fts5(title, section, text, aliases, content='', tokenize='unicode61');
CREATE VIRTUAL TABLE kb_terms USING fts5vocab(kb_fts, instance);
CREATE TABLE kb_bindings (
    id INTEGER PRIMARY KEY,
    detector_kind TEXT NOT NULL,
    engine_lock_hash TEXT NOT NULL,
    rule_id TEXT NOT NULL,
    variant TEXT NOT NULL,
    template_version TEXT NOT NULL,
    fact_codes TEXT NOT NULL,
    UNIQUE(detector_kind, engine_lock_hash, rule_id, variant, template_version)
);
CREATE TABLE kb_binding_chunks (
    binding_id INTEGER NOT NULL REFERENCES kb_bindings(id),
    chunk_id TEXT NOT NULL REFERENCES kb_chunks(id),
    PRIMARY KEY(binding_id, chunk_id)
);
CREATE TABLE kb_manifest (
    format_version INTEGER NOT NULL,
    model_fingerprint TEXT,
    snapshot TEXT NOT NULL,
    integrity TEXT NOT NULL
);
"""


def _json(value) -> str:
    return json.dumps(value, ensure_ascii=False, separators=(",", ":"))


def _digest_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _validate_source(source: dict):
    if any(not isinstance(source[name], str) or not source[name].strip() for name in _SOURCE_FIELDS):
        raise KnowledgeIndexError("Knowledge source has missing citation metadata")
    if source["role"] not in _ROLES or source["stance"] not in _STANCES:
        raise KnowledgeIndexError("Knowledge source role or stance is invalid")
    if len(source["id"]) > 128 or len(source["text"]) > _CONTEXT_CHARACTERS:
        raise KnowledgeIndexError("Knowledge source exceeds the context limits")
    parsed = urlsplit(source["url"])
    if parsed.scheme != "https" or not parsed.hostname or parsed.username is not None or "\\" in source["url"]:
        raise KnowledgeIndexError("Knowledge source URL must be an HTTPS citation")
    if not _HASH.fullmatch(source["sha256"]):
        raise KnowledgeIndexError("Knowledge document hash is invalid")
    if _digest_text(source["text"]) != source["chunk_sha256"]:
        raise KnowledgeIndexError(f"Knowledge chunk hash mismatch: {source['id']}")
    if any(source[name] is not None and not isinstance(source[name], str) for name in _PROVENANCE_FIELDS):
        raise KnowledgeIndexError("Knowledge document provenance is invalid")
    if not isinstance(source["aliases"], list) or any(
        not isinstance(alias, str) or not alias.strip() for alias in source["aliases"]
    ):
        raise KnowledgeIndexError("Knowledge aliases must be a list of reviewed phrases")


def _prepare_corpus(corpus: dict) -> tuple[list[dict], list[tuple]]:
    sources = {}
    bindings = {}
    try:
        for item in corpus["sources"]:
            source = {name: item[name] for name in (*_SOURCE_FIELDS, "stance")}
            source["aliases"] = item.get("aliases", [])
            source.update((name, item.get(name)) for name in _PROVENANCE_FIELDS)
            source["chunk_sha256"] = item.get("chunk_sha256")
            if "chunk_sha256" not in item and isinstance(source["text"], str):
                source["chunk_sha256"] = _digest_text(source["text"])
            _validate_source(source)
            if source["id"] in sources:
                raise KnowledgeIndexError(f"Duplicate knowledge chunk: {source['id']}")
            sources[source["id"]] = source
        for item in corpus["bindings"]:
            key = tuple(str(item[name]) for name in _BINDING_FIELDS)
            source_ids = item["source_ids"]
            fact_codes = item["fact_codes"]
            if (
                not all(key) or not _HASH.fullmatch(key[1]) or key in bindings
                or not isinstance(source_ids, list) or not source_ids
                or any(not isinstance(source_id, str) or source_id not in sources for source_id in source_ids)
                or not isinstance(fact_codes, list)
                or any(not isinstance(code, str) or not code for code in fact_codes)
            ):
                raise KnowledgeIndexError("Knowledge binding is invalid or duplicated")
            bindings[key] = (sorted(set(source_ids)), sorted(set(fact_codes)))
    except (KeyError, TypeError, ValueError) as exc:
        raise KnowledgeIndexError("Knowledge corpus metadata is invalid") from exc
    if not sources:
        raise KnowledgeIndexError("Knowledge corpus is empty")
    return [sources[key] for key in sorted(sources)], [(key, *bindings[key]) for key in sorted(bindings)]


def _snapshot_digest(
    connection: sqlite3.Connection, model_fingerprint: str | None, *, format_version: int = _FORMAT_VERSION,
    semantic: bool = False,
) -> str:
    chunk_columns = "*"
    if semantic:
        fields = [name for name in _SOURCE_FIELDS if name != "collected_at"]
        chunk_columns = ", ".join(["rowid", *fields, "stance", "aliases", *_PROVENANCE_FIELDS, "chunk_sha256"])
    digest = hashlib.sha256()
    digest.update(_json([format_version, model_fingerprint]).encode("utf-8"))
    for name, query in (
        ("chunks", f"SELECT {chunk_columns} FROM kb_chunks ORDER BY rowid"),
        ("bindings", "SELECT * FROM kb_bindings ORDER BY id"),
        ("binding_chunks", "SELECT binding_id, chunk_id FROM kb_binding_chunks ORDER BY binding_id, chunk_id"),
        ("terms", "SELECT term, doc, col, offset FROM kb_terms ORDER BY term, doc, col, offset"),
    ):
        digest.update(("\n" + name + "\n").encode("ascii"))
        for row in connection.execute(query):
            values = [hashlib.sha256(value).hexdigest() if isinstance(value, bytes) else value for value in row]
            digest.update((_json(values) + "\n").encode("utf-8"))
    return digest.hexdigest()


def _connection(path: Path) -> sqlite3.Connection:
    connection = sqlite3.connect(path.as_uri() + "?mode=ro&immutable=1", uri=True)
    connection.row_factory = sqlite3.Row
    return connection


def _signature(path: Path) -> tuple[int, ...]:
    stat = path.stat()
    return stat.st_dev, stat.st_ino, stat.st_size, stat.st_mtime_ns, stat.st_ctime_ns


def _valid_vector(blob: bytes) -> bool:
    if not isinstance(blob, bytes) or len(blob) != _VECTOR.size:
        return False
    values = _VECTOR.unpack(blob)
    return math.isclose(math.fsum(value * value for value in values), 1.0, rel_tol=1e-4)


@lru_cache(maxsize=16)
def _checked_manifest(path: Path, signature: tuple[int, ...]) -> dict:
    with closing(_connection(path)) as connection:
        if [row[0] for row in connection.execute("PRAGMA quick_check")] != ["ok"]:
            raise KnowledgeIndexError("Knowledge SQLite integrity check failed")
        if connection.execute("PRAGMA foreign_key_check").fetchone() is not None:
            raise KnowledgeIndexError("Knowledge index contains invalid references")
        manifests = connection.execute("SELECT * FROM kb_manifest").fetchall()
        if len(manifests) != 1 or manifests[0]["format_version"] not in {1, _FORMAT_VERSION}:
            raise KnowledgeIndexError("Knowledge index manifest is invalid")
        manifest = manifests[0]
        version = manifest["format_version"]
        model = manifest["model_fingerprint"]
        if model is not None and not _HASH.fullmatch(model):
            raise KnowledgeIndexError("Knowledge model fingerprint is invalid")
        integrity = manifest["snapshot"] if version == 1 else manifest["integrity"]
        if _snapshot_digest(connection, model, format_version=version) != integrity:
            raise KnowledgeIndexError("Knowledge snapshot integrity mismatch")
        if version == _FORMAT_VERSION and _snapshot_digest(connection, model, semantic=True) != manifest["snapshot"]:
            raise KnowledgeIndexError("Knowledge content identity mismatch")
        if connection.execute(
            """SELECT rowid FROM kb_chunks EXCEPT SELECT rowid FROM kb_fts"""
        ).fetchone() is not None or connection.execute(
            """SELECT rowid FROM kb_fts EXCEPT SELECT rowid FROM kb_chunks"""
        ).fetchone() is not None:
            raise KnowledgeIndexError("Knowledge FTS rows do not match the source snapshot")
        for row in connection.execute("SELECT * FROM kb_chunks"):
            source = dict(row)
            source["aliases"] = json.loads(source["aliases"])
            _validate_source(source)
            if model is None:
                if source["embedding"] is not None or source["token_count"] is not None:
                    raise KnowledgeIndexError("Lexical knowledge index contains an unexpected vector")
            elif (
                not isinstance(source["token_count"], int) or not 0 < source["token_count"] <= PASSAGE_MAX_TOKENS
                or not _valid_vector(source["embedding"])
            ):
                raise KnowledgeIndexError("Knowledge index contains an invalid embedding")
        documents, chunks = connection.execute("""
            SELECT count(DISTINCT COALESCE(source_url, substr(url, 1, instr(url || '#', '#') - 1))), count(*)
            FROM kb_chunks
        """).fetchone()
        if chunks == 0 or _signature(path) != signature:
            raise KnowledgeIndexError("Knowledge snapshot is empty or changed during validation")
        return {
            "documents": documents, "chunks": chunks, "snapshot": manifest["snapshot"],
            "model": model, "integrity": integrity,
        }


def _write_chunks(connection: sqlite3.Connection, sources: list[dict], bindings: list[tuple], embedder):
    references = defaultdict(set)
    for (_, _, rule, variant, _), source_ids, _ in bindings:
        for source_id in source_ids:
            references[source_id].update((rule, variant))
    for start in range(0, len(sources), 8):
        batch = sources[start:start + 8]
        embeddings = [(None, None)] * len(batch)
        if embedder is not None:
            vectors, lengths = embedder.embed([source["text"] for source in batch], kind="passage")
            embeddings = [(vector.tobytes(), length) for vector, length in zip(vectors, lengths, strict=True)]
        for source, (vector, token_count) in zip(batch, embeddings, strict=True):
            rowid = connection.execute(
                """INSERT INTO kb_chunks(
                    id,title,section,url,text,role,collected_at,sha256,license,revision,
                    stance,aliases,source_url,license_url,reviewed_by,chunk_sha256,token_count,embedding
                ) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                [source[name] for name in (*_SOURCE_FIELDS, "stance")]
                + [_json(source["aliases"])]
                + [source[name] for name in (*_PROVENANCE_FIELDS, "chunk_sha256")]
                + [token_count, vector],
            ).lastrowid
            aliases = [*source["aliases"], *sorted(references[source["id"]])]
            connection.execute(
                "INSERT INTO kb_fts(rowid,title,section,text,aliases) VALUES (?,?,?,?,?)",
                (rowid, source["title"], source["section"], source["text"], " ".join(aliases)),
            )


def build_index(path: Path, model_dir: Path, corpus: dict, *, lexical_only: bool = False) -> dict:
    path = Path(path).resolve()
    model_dir = Path(model_dir)
    sources, bindings = _prepare_corpus(corpus)
    embedder = None if lexical_only else load_embedder(model_dir)
    model = None if lexical_only else MODEL_FINGERPRINT
    path.parent.mkdir(parents=True, exist_ok=True)
    with NamedTemporaryFile(dir=path.parent, prefix=".knowledge-", suffix=".sqlite3", delete=False) as file:
        temporary = Path(file.name)
    try:
        with closing(sqlite3.connect(temporary)) as connection, connection:
            connection.execute("PRAGMA foreign_keys=ON")
            connection.executescript(_SCHEMA)
            _write_chunks(connection, sources, bindings, embedder)
            for key, source_ids, fact_codes in bindings:
                binding_id = connection.execute(
                    """INSERT INTO kb_bindings(detector_kind,engine_lock_hash,rule_id,variant,template_version,fact_codes)
                    VALUES (?,?,?,?,?,?)""",
                    (*key, _json(fact_codes)),
                ).lastrowid
                connection.executemany(
                    "INSERT INTO kb_binding_chunks(binding_id,chunk_id) VALUES (?,?)",
                    ((binding_id, source_id) for source_id in source_ids),
                )
            connection.execute("INSERT INTO kb_fts(kb_fts) VALUES ('integrity-check')")
            snapshot = _snapshot_digest(connection, model, semantic=True)
            integrity = _snapshot_digest(connection, model)
            connection.execute(
                "INSERT INTO kb_manifest VALUES (?,?,?,?)", (_FORMAT_VERSION, model, snapshot, integrity)
            )
        built = _checked_manifest(temporary, _signature(temporary))
        _publish_index(path, temporary, built)
    except (sqlite3.Error, OSError) as exc:
        raise KnowledgeIndexError("Could not publish the knowledge index") from exc
    finally:
        temporary.unlink(missing_ok=True)
    return {
        "search_ready": True,
        "embedding_ready": model is not None,
        "documents": built["documents"],
        "chunks": built["chunks"],
        "snapshot": built["snapshot"],
    }


def _index_pointer(path: Path) -> Path:
    return path.with_suffix(".current")


def _versioned_index(path: Path, integrity: str) -> Path:
    return path.with_name(f"{path.stem}-{integrity}{path.suffix}")


def _active_index(path: Path) -> tuple[Path, str | None]:
    pointer = _index_pointer(path)
    try:
        with pointer.open("rb") as stream:
            raw = stream.read(66)
    except FileNotFoundError:
        return path, None
    try:
        identity = raw.decode("ascii").rstrip("\n")
    except UnicodeDecodeError as exc:
        raise KnowledgeIndexError("Knowledge publication pointer is invalid") from exc
    if not _HASH.fullmatch(identity) or raw != (identity + "\n").encode("ascii"):
        raise KnowledgeIndexError("Knowledge publication pointer is invalid")
    return _versioned_index(path, identity), identity


def _publish_index(path: Path, temporary: Path, built: dict):
    destination = _versioned_index(path, built["integrity"])
    if destination.exists():
        if _checked_manifest(destination, _signature(destination)) != built:
            raise KnowledgeIndexError("Existing knowledge version failed validation")
    else:
        temporary.replace(destination)
    with NamedTemporaryFile(dir=path.parent, prefix=".knowledge-pointer-", delete=False) as stream:
        replacement = Path(stream.name)
        stream.write((built["integrity"] + "\n").encode("ascii"))
        stream.flush()
        os.fsync(stream.fileno())
    try:
        for attempt in range(3):
            try:
                replacement.replace(_index_pointer(path))
                return
            except PermissionError:
                if attempt == 2:
                    raise
                time.sleep(0.05 * (attempt + 1))
    finally:
        replacement.unlink(missing_ok=True)


def _match_query(query: str) -> str:
    normalized = unicodedata.normalize("NFKC", query)
    words = dict.fromkeys(word.lower() for word in _WORD.findall(normalized))
    return " OR ".join(f'"{word}"' for word in list(words)[:32])


# Unbound search needs positive topic evidence. Dense similarity alone gives
# plausible-looking security passages even for unrelated everyday questions.
_TOPICS = (
    (('cookie', '쿠키'), 'cookie'),
    (('secure', '보안 플래그', '보안플래그'), 'secure'),
    (('httponly', 'http only', '자바스크립트 접근'), 'httponly'),
    (('samesite', 'same site', '동일 사이트'), 'samesite'),
    (('cors', '교차 출처', '교차출처', '교차 도메인'), 'cors'),
    (('csp', 'content security policy', 'content-security-policy', '콘텐츠 보안 정책', '콘텐츠보안정책'), 'content security policy'),
    (('xss', 'cross site scripting', '스크립트 삽입', '스크립트 실행', '스크립트가 실행', '입력값이 코드로'), 'cross site scripting'),
    (('hsts', 'strict transport security', 'strict-transport-security', '강제 https', 'https 강제', 'https만 쓰도록'), 'strict transport security'),
    (('clickjacking', '클릭재킹', '클릭 재킹', 'x-frame-options', 'frame-ancestors', 'iframe으로'), 'clickjacking'),
    (('mixed content', '혼합 콘텐츠', '혼합콘텐츠'), 'mixed content'),
    (('directory listing', '디렉터리 목록', '디렉토리 목록'), 'directory listing'),
    (('cache', '캐시', '캐싱'), 'cache'),
    (('server', '서버 정보', '서버정보'), 'server'),
    (('content-type', 'mime', 'nosniff', '콘텐츠 유형'), 'content type'),
    (('idor', '권한', '인가 정책', '접근 인가', 'access control', 'authorization', '다른 사람 자료', '다른 사람 문서',
      '다른 사용자 자료', '남의 문서', '다른 계정의 자료', '문서 번호를 바꾸'), 'authorization'),
    (('csrf', '요청 위조'), 'csrf'),
    (('정보 노출', '정보노출', 'information disclosure'), 'information disclosure'),
)


_RULE_TERMS = (
    (('unsafe-inline', 'unsafe-hashes', 'unsafe-eval', '와일드카드'), '10055'),
    (('nosniff', 'x-content-type-options', 'mime 스니핑', '응답 유형을 추측'), '10021'),
    (('access-control-allow-origin',), '10098'),
    (('오류 페이지', '오류 메시지', '서버 예외', '스택 추적', '스택 트레이스',
      'error message', 'error messages', 'stack trace', 'stack traces', 'exception disclosure'), '10023'),
    (('x-powered-by', '프레임워크 버전', '프레임워크 정보', '웹 기술 이름'), '10037'),
    (('서버 제품 버전', 'server banner', '서버 배너'), '10036'),
    (('http 이미지', 'http 리소스', 'http 스크립트'), '10040'),
)


def _alias_matches(query, pairs):
    return [
        term for aliases, term in pairs
        if any((alias in query if _HANGUL.search(alias) else
                re.search(r'(?<![a-z0-9])' + re.escape(alias).replace(r'\ ', r'[\s-]+') + r'(?![a-z0-9])', query))
               for alias in aliases)
    ]


def _phrase_query(terms):
    phrases = [' '.join(_WORD.findall(term)) for term in terms]
    return ' OR '.join(f'"{term}"' for term in dict.fromkeys(phrases) if term)


def _topic_query(query, *, include_literal=False):
    normalized = ' '.join(unicodedata.normalize('NFKC', query).casefold().split())
    ids = _EXPLICIT_RULE.findall(normalized)
    found = ids or _alias_matches(normalized, _RULE_TERMS) or _query_topics(normalized)
    if not found:
        return ''
    # Keep exact technical wording as well as expanded concepts. Replacing
    # unsafe-eval with only 10055 erased the distinction between CSP variants.
    literal = [term for term in _LATIN_TERM.findall(normalized)
               if len(term) >= 3 and term not in _COMMON_TERMS]
    return _phrase_query([*found, *literal[:12]] if include_literal else found)


_LIBRARY_TOPICS = (
    (('소스맵', '소스 맵', 'sourcemappingurl', 'source map', '프론트엔드 코드 노출'), 'source map'),
    (('idor', 'bola', '다른 사람 자료', '다른 사람 문서', '다른 사용자 자료', '남의 문서',
      '다른 계정의 자료', '문서 번호를 바꾸'), 'insecure direct object references'),
    (('sql injection', 'sqli', 'sql 인젝션', '쿼리 주입', '쿼리 삽입'), 'sql injection'),
    (('ssrf', '서버 측 요청 위조', '서버사이드 요청 위조'), 'server side request forgery'),
    (('csrf', '요청 위조'), 'cross site request forgery'),
    (('xxe', 'xml 외부 엔티티'), 'xml external entity'),
    (('파일 업로드', 'file upload'), 'file upload'),
    (('경로 조작', '경로 탐색', 'directory traversal', 'path traversal'), 'path traversal'),
    (('비밀번호 재설정', '비밀번호 초기화', 'password reset'), 'password reset'),
    (('다중 인증', '다중인증', '2단계 인증', 'mfa'), 'multifactor authentication'),
    (('로그인', 'authentication', '인증 우회'), 'authentication'),
    (('속도 제한', '요청 한도', 'rate limiting'), 'rate limiting'),
    (('비밀 키', '개인 키 노출', '비밀키', 'api 키 노출'), 'secrets management'),
    (('리다이렉트', '리디렉션', 'redirect'), 'redirect'),
    (('오류 페이지', '오류 메시지', '스택 추적', '스택 트레이스'), 'error handling'),
    (('공개 디렉토리', '폴더 목록'), 'directory listing'),
    (('쿠키 보안', '쿠키에 보안'), 'session management'),
    (('unsafe-inline',), 'unsafe-inline'),
    (('unsafe-hashes',), 'unsafe-hashes'),
)
_COMMON_TERMS = frozenset('what does should how can the this that are and for with about from when test security help fix website site please'.split())


# These are retrieval links to the existing reviewed bindings, not new detector
# capabilities or permission to send unreviewed documents to the AI provider.
_TOPIC_RULES = {
    'cookie': ('10010', '10011', '10054'),
    'secure': ('10011',), 'httponly': ('10010',), 'samesite': ('10054',),
    'cors': ('10098',), 'content security policy': ('10038', '10055'),
    'cross site scripting': ('SL-XSS-READ-01',),
    'strict transport security': ('10035',), 'clickjacking': ('10020',),
    'mixed content': ('10040',), 'server': ('10036',),
    'content type': ('10019',), 'authorization': ('SL-AUTHZ-READ-01',),
}
_EXPLICIT_RULE = re.compile(r'(?<![a-z0-9_.-])(?:sl-[a-z]+-read-\d+|\d{5})[a-z0-9_.-]*(?![a-z0-9_.-])')
_INTENT_TERMS = (
    (('재검사', '재확인', '검증', '확인 방법', '확인하려', 'retest', 'verify', 'verification', 'how to test'), 'verification'),
    (('주의', '한계', '오탐', '예외', 'caution', 'limitations', 'false positive', 'caveat'), 'caution'),
    (('수정', '해결', '대응', '설정 방법', 'fix', 'remediate', 'remediation', 'mitigate', 'prevention'), 'remediation'),
    (('정의', '무엇', '의미', '뜻', '차이', 'definition', 'what is', 'what does', 'difference'), 'definition'),
)


def _query_topics(normalized):
    topics = _alias_matches(normalized, _TOPICS)
    cookie = re.search(r'cookie|쿠키', normalized)
    if cookie:
        if (re.search(r'레시피|굽|반죽|초콜릿|초코칩|recipe|bake|baking|dough|chocolate', normalized)
                and not re.search(r'httponly|samesite|https|javascript|자바스크립트|세션|브라우저|browser', normalized)):
            return []
        # Compositional, bilingual symptom expansion. These are reviewed cookie
        # properties, not an LLM rewrite or a change to the detector catalogue.
        if re.search(r'javascript|자바스크립트|스크립트|document\.cookie', normalized):
            topics.append('httponly')
        if re.search(r'다른 사이트|교차 사이트|cross[ -]site|third[ -]party', normalized):
            topics.append('samesite')
        if re.search(r'https|암호화|encrypted|unencrypted|cleartext', normalized):
            topics.append('secure')
    elif not re.search(r'\bsecure (?:flag|attribute)\b|보안 ?플래그', normalized):
        # "secure headers" is not necessarily a Secure-cookie question.
        topics = [topic for topic in topics if topic != 'secure']
    if not re.search(r'server (?:header|banner)|server 헤더|서버 ?정보|서버 제품|서버 배너', normalized):
        topics = [topic for topic in topics if topic != 'server']
    return list(dict.fromkeys(topics))


def _query_bindings(query):
    """Resolve explicit IDs first, otherwise map a recognized topic to reviewed rules."""
    normalized = ' '.join(unicodedata.normalize('NFKC', query).casefold().split())
    explicit = list(dict.fromkeys(match.rstrip('.').upper() for match in _EXPLICIT_RULE.findall(normalized)))
    if explicit:
        return explicit, True
    rules = _alias_matches(normalized, _RULE_TERMS)
    if rules:
        return list(dict.fromkeys(rules)), False
    topics = _query_topics(normalized)
    # A broad word must not swamp an explicitly named cookie property.
    if any(topic in topics for topic in ('secure', 'httponly', 'samesite')):
        topics = [topic for topic in topics if topic != 'cookie']
    return list(dict.fromkeys(rule for topic in topics for rule in _TOPIC_RULES.get(topic, ()))), False


def _intent_order(rows, ordered, query, roles):
    """Prefer the requested kind of evidence without dropping other approved context."""
    if roles:
        return ordered
    normalized = ' '.join(unicodedata.normalize('NFKC', query).casefold().split())
    preferred = set(_alias_matches(normalized, _INTENT_TERMS))
    if ('verification' in preferred and 'remediation' in preferred
            and re.search(r'수정\s*후|after\s+(?:fix|remediat|patch)', normalized)):
        preferred = {'verification'}
    if not preferred:
        return ordered
    by_id = {row['id']: row for row in rows}
    return sorted(ordered, key=lambda identifier: by_id[identifier]['role'] not in preferred)


def reference_terms(query):
    normalized = ' '.join(unicodedata.normalize('NFKC', query).casefold().split())
    ids = re.findall(r'\b\d{5}(?:-\d+)?\b|\bwstg-[a-z]+-\d+\b', normalized)
    for topics in (_LIBRARY_TOPICS, _TOPICS):
        matches = _alias_matches(normalized, topics)
        if ids or matches:
            return list(dict.fromkeys([*ids, *matches]))
    return list(dict.fromkeys(
        term for term in _LATIN_TERM.findall(normalized) if len(term) >= 3 and term not in _COMMON_TERMS
    ))[:6]


def _heading_query(query: str, expression: str) -> str:
    normalized = unicodedata.normalize("NFKC", query)
    terms = {term.lower() for term in _LATIN_TERM.findall(normalized)}
    if len(terms) == 1 and _HANGUL.search(normalized):
        term = terms.pop()
        if len(term) >= 3:
            return f'({expression}) AND {{title section}} : "{term}"'
    return ""


def _rank_dense(rows: list[sqlite3.Row], query: str, model_dir: Path) -> list[str]:
    embedder = load_embedder(model_dir)
    vectors, _ = embedder.embed([query], kind="query")
    matrix = embedder.np.frombuffer(b"".join(row["embedding"] for row in rows), dtype="<f4").reshape(-1, DIMENSIONS)
    scores = matrix @ vectors[0]
    ranked = sorted(zip(scores.tolist(), (row["id"] for row in rows), strict=True), key=lambda pair: (-pair[0], pair[1]))
    return [chunk_id for _, chunk_id in ranked]


def _combined_order(lexical: list[str], dense: list[str]) -> list[str]:
    scores = defaultdict(float)
    for ranking in (lexical, dense):
        for rank, chunk_id in enumerate(ranking, start=1):
            scores[chunk_id] += 1 / (_RRF_K + rank)
    return sorted(scores, key=lambda chunk_id: (-scores[chunk_id], chunk_id))


def _context(rows: list[sqlite3.Row], ordered: list[str], limit: int) -> list[dict]:
    sources = {row["id"]: row for row in rows}
    items = []
    characters = 0
    for chunk_id in ordered:
        row = sources[chunk_id]
        if characters + len(row["text"]) > _CONTEXT_CHARACTERS:
            continue
        items.append({name: row[name] for name in _SOURCE_FIELDS})
        characters += len(row["text"])
        if len(items) >= limit:
            break
    return items


class KnowledgeStore:
    def __init__(self, path: Path, model_dir: Path, *, enforce_snapshot=True):
        self.path = Path(path).resolve()
        self.model_dir = Path(model_dir).resolve()
        self.enforce_snapshot = enforce_snapshot

    def _manifest(self, path: Path, signature: tuple[int, ...], integrity: str | None) -> dict:
        with _VALIDATION_LOCK:
            manifest = _checked_manifest(path, signature)
        if integrity and integrity != manifest["integrity"]:
            raise KnowledgeIndexError("Knowledge publication pointer does not match the index")
        expected = os.environ.get("KNOWLEDGE_SNAPSHOT_ID", "").strip() if self.enforce_snapshot else ""
        if expected and expected != manifest["snapshot"]:
            raise KnowledgeIndexError("Knowledge snapshot does not match the configured snapshot")
        return manifest

    @contextmanager
    def _open(self):
        path, integrity = _active_index(self.path)
        signature = _signature(path)
        manifest = self._manifest(path, signature, integrity)
        with closing(_connection(path)) as connection:
            if _signature(path) != signature:
                raise KnowledgeIndexError("Knowledge snapshot changed during open")
            yield connection, manifest

    def status(self) -> dict:
        try:
            path, integrity = _active_index(self.path)
            manifest = self._manifest(path, _signature(path), integrity)
            indexed_at = int(path.stat().st_mtime)
        except (KnowledgeIndexError, sqlite3.Error, OSError, TypeError, ValueError):
            return {"search_ready": False, "embedding_ready": False, "documents": 0, "chunks": 0, "snapshot": None}
        return {
            "search_ready": True, "indexed_at": indexed_at,
            "embedding_ready": manifest["model"] == MODEL_FINGERPRINT and model_available(self.model_dir),
            "documents": manifest["documents"],
            "chunks": manifest["chunks"],
            "snapshot": manifest["snapshot"],
        }

    def search(self, query: str, *, roles=(), binding=None, limit: int = _CONTEXT_LIMIT) -> dict:
        empty = {"items": [], "mode": "lexical", "snapshot": "", "fact_codes": [], "binding_found": False}
        query = query.strip()
        roles = tuple(roles)
        limit = min(limit, _CONTEXT_LIMIT)
        if not query or len(query) > _QUERY_CHARACTERS or limit <= 0 or any(role not in _ROLES for role in roles):
            return empty
        try:
            with self._open() as (connection, manifest):
                result, rows, lexical = self._retrieve(connection, manifest, query, roles, binding, empty)
            if rows and manifest["model"] == MODEL_FINGERPRINT:
                try:
                    dense = _rank_dense(rows, query, self.model_dir)
                    result["mode"] = "hybrid"
                    lexical = _combined_order(lexical, dense)
                except EmbeddingUnavailable:
                    pass
            # Linked passages with generic headings remain available to intent
            # reranking in lexical fallback, but do not get a fabricated BM25
            # vote in RRF when they did not actually match the query.
            lexical.extend(sorted({row['id'] for row in rows} - set(lexical)))
            result["items"] = _context(rows, _intent_order(rows, lexical, query, roles), limit)
            return result
        except (KnowledgeIndexError, sqlite3.Error, OSError, TypeError, ValueError):
            return empty

    def search_reference_documents(self, terms, *, limit=8):
        """Rank library excerpts and show only one hit per document."""
        expression = _phrase_query(terms[:12])
        try:
            with self._open() as (connection, manifest):
                if not expression:
                    return {'items': [], 'snapshot': manifest['snapshot']}
                rows = connection.execute(f"""
                    SELECT {_SOURCE_COLUMNS}, c.source_url
                    FROM kb_fts JOIN kb_chunks c ON c.rowid=kb_fts.rowid
                    WHERE kb_fts MATCH ?
                    ORDER BY bm25(kb_fts, 12.0, 5.0, 1.0, 6.0), c.id LIMIT 120
                """, (expression,)).fetchall()
            hits = {}
            for row in rows:
                hits.setdefault(row['source_url'] or row['url'], {name: row[name] for name in _SOURCE_FIELDS})
                if len(hits) >= limit:
                    break
            return {'items': list(hits.values()), 'snapshot': manifest['snapshot']}
        except (KnowledgeIndexError, sqlite3.Error, OSError, TypeError, ValueError):
            return {'items': [], 'snapshot': None}

    def approved_context(self, binding, source_ids, *, snapshot):
        """Load required passages from one exact approved binding without ranking or inference."""
        if not source_ids or len(source_ids) > _CONTEXT_LIMIT or len(binding) != len(_BINDING_FIELDS):
            return None
        if len(set(source_ids)) != len(source_ids):
            return None
        try:
            with self._open() as (connection, manifest):
                if not snapshot or snapshot != manifest["snapshot"]:
                    return None
                record = self._binding(connection, binding)
                if record is None:
                    return None
                markers = ",".join("?" for _ in source_ids)
                rows = connection.execute(
                    f"""SELECT {_SOURCE_COLUMNS} FROM kb_chunks c
                    JOIN kb_binding_chunks b ON b.chunk_id=c.id
                    WHERE b.binding_id=? AND c.id IN ({markers})
                      AND (c.stance='normative' OR (c.stance='caution' AND c.role='caution'))""",
                    (record["id"], *source_ids),
                ).fetchall()
                if len(rows) != len(source_ids):
                    return None
                result = _context(rows, source_ids, _CONTEXT_LIMIT)
                return (result, json.loads(record["fact_codes"])) if len(result) == len(source_ids) else None
        except (KnowledgeIndexError, sqlite3.Error, OSError, TypeError, ValueError):
            return None

    @staticmethod
    def _binding(connection, binding):
        return connection.execute(
            """SELECT id,fact_codes FROM kb_bindings
            WHERE detector_kind=? AND engine_lock_hash=? AND rule_id=? AND variant=? AND template_version=?""",
            tuple(str(part) for part in binding),
        ).fetchone()

    def _retrieve(self, connection, manifest, query, roles, binding, empty):
        result = {**empty, "snapshot": manifest["snapshot"]}
        filters = ["(c.stance='normative' OR (c.stance='caution' AND c.role='caution'))"]
        parameters = []
        topic_bound = False
        if roles:
            filters.append(f"c.role IN ({','.join('?' for _ in roles)})")
            parameters.extend(roles)
        if binding is not None:
            if not isinstance(binding, (tuple, list)) or len(binding) != len(_BINDING_FIELDS):
                return result, [], []
            record = self._binding(connection, binding)
            if record is None:
                return result, [], []
            result["binding_found"] = True
            result["fact_codes"] = json.loads(record["fact_codes"])
            filters.append("EXISTS (SELECT 1 FROM kb_binding_chunks b WHERE b.binding_id=? AND b.chunk_id=c.id)")
            parameters.append(record["id"])
        else:
            rules, explicit = _query_bindings(query)
            if rules:
                markers = ','.join('?' for _ in rules)
                linked = connection.execute(
                    f"SELECT id FROM kb_bindings WHERE rule_id IN ({markers}) OR variant IN ({markers})",
                    (*rules, *rules),
                ).fetchall()
                if linked:
                    identifiers = [row['id'] for row in linked]
                    filters.append(
                        f"EXISTS (SELECT 1 FROM kb_binding_chunks b WHERE b.chunk_id=c.id "
                        f"AND b.binding_id IN ({','.join('?' for _ in identifiers)}))"
                    )
                    parameters.extend(identifiers)
                    topic_bound = True
                elif explicit:
                    # A mistyped/unsupported rule ID must not retrieve a nearby rule.
                    return result, [], []
        eligible = " AND ".join(filters)
        rows = connection.execute(
            f"SELECT {_SOURCE_COLUMNS}, c.embedding FROM kb_chunks c WHERE {eligible}", parameters
        ).fetchall()
        if not rows:
            return result, [], []
        expression = _match_query(query) if binding is not None else _topic_query(query, include_literal=topic_bound)
        if binding is None and not expression and not topic_bound:
            return result, [], []
        lexical = []
        if expression:
            heading = f'{{title section aliases}} : ({expression})' if binding is None else ''
            for match in (heading, expression) if heading else (expression,):
                lexical = [
                    row[0] for row in connection.execute(
                        f"""SELECT c.id FROM kb_fts JOIN kb_chunks c ON c.rowid=kb_fts.rowid
                        WHERE kb_fts MATCH ? AND {eligible} ORDER BY bm25(kb_fts, 8, 3, 1, 5), c.id""",
                        (match, *parameters),
                    )
                ]
                if lexical:
                    break
        if binding is None and not topic_bound:
            # The semantic ranker may reorder supported candidates, not introduce
            # documents that had no positive lexical/topic support.
            supported = set(lexical)
            rows = [row for row in rows if row['id'] in supported]
        return result, rows, lexical
