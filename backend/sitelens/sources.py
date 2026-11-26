"""Build a local corpus from pinned, reviewed OWASP and ZAP excerpts."""

import hashlib
import json
import re
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime
from urllib.error import HTTPError, URLError
from urllib.parse import urlsplit
from urllib.request import HTTPRedirectHandler, Request, build_opener

from .catalog import ENGINE_HASH, RULES
from .settings import ROOT

MANIFEST = ROOT / "config" / "knowledge-sources.json"
EXCERPT_LOCK = ROOT / "config" / "knowledge-excerpts.json"
RAW_BASE = "https://raw.githubusercontent.com"
OFFICIAL_REPOSITORIES = {
    "zap": ("zaproxy/zaproxy-website", "site/content/docs/"),
    "cheatsheets": ("OWASP/CheatSheetSeries", "cheatsheets/"),
    "wstg": ("OWASP/wstg", "document/"),
}
CITATION_HOSTS = {"www.zaproxy.org", "cheatsheetseries.owasp.org", "wstg.owasp.org"}
MAX_DOCUMENT_BYTES = 256 * 1024
ROLES = {"definition", "remediation", "verification", "caution"}
ALERT_FIELDS = {"title", "alertid", "alerttype", "solution", "other"}
# The other fields of some alerts contain examples of dynamic details, not
# properties shared by every finding with that reference.
STATIC_ALERT_DETAILS = {
    "10055-1", "10055-2", "10055-5", "10055-6", "10055-7", "10055-8", "10055-10",
}
MARKDOWN_LINK = re.compile(r"(?<!!)\[([^\]\n]+)\]\([^)\n]+\)")


class SourceError(RuntimeError):
    """An official source or its curated manifest did not pass validation."""


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise HTTPError(req.full_url, code, "Official source redirect refused", headers, fp)


def fetch_document(url, expected_hash):
    opener = build_opener(NoRedirect)
    try:
        request = Request(url, headers={"User-Agent": "SiteLens-knowledge-build/1", "Accept": "text/plain"})
        with opener.open(request, timeout=15) as response:
            data = response.read(MAX_DOCUMENT_BYTES + 1)
    except (OSError, URLError) as exc:
        raise SourceError(f"Unable to collect official source: {url}") from exc
    if len(data) > MAX_DOCUMENT_BYTES or hashlib.sha256(data).hexdigest() != expected_hash:
        raise SourceError(f"Official source size or SHA-256 mismatch: {url}")
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise SourceError(f"Official source is not UTF-8: {url}") from exc


def source_metadata(doc, repos, collected_at, reviewer):
    repo, prefix = OFFICIAL_REPOSITORIES[doc["repo"]]
    config = repos[doc["repo"]]
    revision, path = config["revision"], doc["path"]
    safe_path = re.fullmatch(r"[A-Za-z0-9_.-]+(?:/[A-Za-z0-9_.-]+)*\.md", path)
    if (config["repository"] != repo or not re.fullmatch(r"[a-f0-9]{40}", revision)
            or not safe_path or not path.startswith(prefix) or ".." in path.split("/")
            or not re.fullmatch(r"[a-f0-9]{64}", doc["sha256"])):
        raise SourceError(f"Invalid official source identity: {path}")
    citation = urlsplit(doc["url"])
    if citation.scheme != "https" or citation.netloc not in CITATION_HOSTS or citation.query or citation.fragment:
        raise SourceError(f"Invalid official citation URL: {doc['url']}")
    return {
        "url": doc["url"],
        "source_url": f"{RAW_BASE}/{repo}/{revision}/{path}",
        "collected_at": collected_at,
        "sha256": doc["sha256"],
        "license": config["license"],
        "license_url": f"https://github.com/{repo}/blob/{revision}/{config['license_file']}",
        "revision": revision,
        "reviewed_by": reviewer,
    }


def source_chunk(metadata, *, id, title, section, text, role, anchor, aliases):
    text = MARKDOWN_LINK.sub(r"\1", text).strip()
    if not text or len(text) > 2800 or role not in ROLES:
        raise SourceError(f"Invalid excerpt: {id}")
    return {
        **metadata,
        "id": id,
        "title": title,
        "section": section,
        "url": f"{metadata['url']}#{anchor}" if anchor else metadata["url"],
        "text": text,
        "role": role,
        "stance": "caution" if role == "caution" else "normative",
        "aliases": aliases,
    }


def markdown_chunks(doc, metadata, text):
    lines = text.splitlines()
    result = []
    for chunk in doc["chunks"]:
        start, end = chunk["lines"]
        if not 1 <= start <= end <= len(lines):
            raise SourceError(f"Invalid reviewed line range: {chunk['id']}")
        excerpt = "\n".join(lines[start - 1:end])
        if before := chunk.get("before"):
            excerpt, separator, _ = excerpt.partition(before)
            if not separator:
                raise SourceError(f"Reviewed excerpt boundary changed: {chunk['id']}")
        result.append(source_chunk(
            metadata, id=chunk["id"], title=doc["title"], section=chunk["section"],
            text=excerpt, role=chunk["role"], anchor=chunk["anchor"], aliases=chunk.get("aliases", []),
        ))
    return result


def zap_alert_chunks(variant, metadata, text):
    try:
        _, header, summary = text.split("---", 2)
        fields = {}
        for line in header.splitlines():
            key, _, value = line.partition(": ")
            if key in ALERT_FIELDS:
                fields[key] = value
        if fields["alertid"] != variant or json.loads(fields["alerttype"]) != "Passive":
            raise ValueError("Unexpected rule or alert type")
        title, solution = json.loads(fields["title"]), json.loads(fields["solution"])
        if variant in STATIC_ALERT_DETAILS:
            summary = f"{summary.strip()}\n\n{json.loads(fields['other'])}"
    except (ValueError, KeyError) as exc:
        raise SourceError(f"ZAP alert reference did not match: {variant}") from exc
    result = [source_chunk(
        metadata, id=f"zap-{variant}-summary", title=title,
        section="Summary and Other Info" if variant in STATIC_ALERT_DETAILS else "Summary",
        text=summary, role="definition", anchor=None, aliases=[f"ZAP {variant}"],
    )]
    if solution:
        result.append(source_chunk(
            metadata, id=f"zap-{variant}-solution", title=title, section="Solution",
            text=solution, role="remediation", anchor=None, aliases=[f"ZAP {variant}"],
        ))
    return result


def collect_corpus():
    """Collect verified excerpts and exact bindings during an explicit index build."""
    manifest = json.loads(MANIFEST.read_bytes())
    if manifest["version"] != 1:
        raise SourceError("Unsupported official source manifest version")
    repos, reviewed = manifest["repositories"], manifest["reviewed_by"]
    variants = {variant: rule for rule, (_, refs) in RULES.items() for variant in refs}
    approvals = manifest["bindings"]
    if set(approvals) != set(manifest["zap_alerts"]):
        raise SourceError("The official ZAP sources and reviewed alert references differ")
    if ENGINE_HASH == manifest["engine_lock_hash"] and set(approvals) != set(variants):
        raise SourceError("The reviewed alert references differ from the locked rule registry")

    timestamp = datetime.now(UTC).isoformat()
    targets = list(manifest["documents"].items())
    for variant, sha in manifest["zap_alerts"].items():
        if not re.fullmatch(r"\d{5}(?:-\d+)?", variant):
            raise SourceError(f"Invalid ZAP alert reference: {variant}")
        targets.append((variant, {
            "repo": "zap", "path": f"site/content/docs/alerts/{variant}.md",
            "url": f"https://www.zaproxy.org/docs/alerts/{variant}/", "sha256": sha,
        }))

    def collect(item):
        name, doc = item
        metadata = source_metadata(doc, repos, timestamp, reviewed)
        content = fetch_document(metadata["source_url"], metadata["sha256"])
        if name in manifest["zap_alerts"]:
            return zap_alert_chunks(name, metadata, content)
        return markdown_chunks(doc, metadata, content)

    with ThreadPoolExecutor(max_workers=8) as pool:
        sources = [chunk for chunks in pool.map(collect, targets) for chunk in chunks]
    ids = {source["id"] for source in sources}
    if len(ids) != len(sources):
        raise SourceError("The official corpus has duplicate excerpt IDs")

    bindings = []
    for variant, approval in approvals.items():
        if not set(approval["source_ids"]) <= ids:
            raise SourceError(f"Reviewed binding points to a missing source: {variant}")
        if ENGINE_HASH == manifest["engine_lock_hash"]:
            bindings.append({
                "detector_kind": "zap_passive", "engine_lock_hash": ENGINE_HASH,
                "rule_id": variants[variant], "variant": variant, "template_version": "v2",
                "source_ids": approval["source_ids"], "fact_codes": approval["fact_codes"],
            })
    for variant, approval in manifest.get('active_bindings', {}).items():
        if variant not in {'SL-XSS-READ-01', 'SL-AUTHZ-READ-01'} or not set(approval['source_ids']) <= ids:
            raise SourceError('Invalid browser rule source binding')
        bindings.append({'detector_kind': 'browser_read', 'engine_lock_hash': ENGINE_HASH,
                         'rule_id': variant, 'variant': variant, 'template_version': 'v2',
                         'source_ids': approval['source_ids'], 'fact_codes': approval['fact_codes']})
    return {"sources": sources, "bindings": bindings}


def excerpt_digest(source):
    fields = ("id", "title", "section", "url", "text", "role", "sha256", "license", "revision")
    payload = json.dumps([source[name] for name in fields], ensure_ascii=False, separators=(",", ":"))
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def approved_for_explanation(variant, passages, fact_codes):
    """Cross-check outbound excerpts against approvals stored alongside application code."""
    try:
        manifest = json.loads(MANIFEST.read_bytes())
        lock = json.loads(EXCERPT_LOCK.read_bytes())
        approval = (manifest.get('active_bindings', {}) if variant.startswith('SL-') else manifest['bindings'])[variant]
        expected = set(approval["source_ids"])
        return (
            lock["version"] == 1 and manifest["engine_lock_hash"] == ENGINE_HASH
            and sorted(fact_codes) == sorted(approval["fact_codes"])
            and bool(passages)
            and all(
                passage["id"] in expected and lock["excerpts"][passage["id"]] == excerpt_digest(passage)
                for passage in passages
            )
        )
    except (OSError, ValueError, TypeError, KeyError):
        return False
