import base64
import binascii
import hashlib
import ipaddress
import json
import re
from datetime import datetime
from urllib.parse import urlsplit, urlunsplit

from .db import encode
from .settings import MAX_BODIES, MAX_BODY, MAX_ENTRIES

ENTRY_HEADER = "X-SiteLens-Har-Entry"
TOKEN = re.compile(r"[!#$%&'*+\-.^_`|~0-9A-Za-z]+")
VISIBLE_HEADERS = (
    "strict-transport-security", "content-security-policy", "content-security-policy-report-only",
    "x-frame-options", "content-type", "x-content-type-options", "access-control-allow-origin",
    "access-control-allow-credentials", "server", "x-powered-by",
)
HTTP_VERSIONS = {
    "http/1.0": "HTTP/1.0", "http/1.1": "HTTP/1.1",
    "http/2": "HTTP/2.0", "http/2.0": "HTTP/2.0", "h2": "HTTP/2.0",
    "http/3": "HTTP/3.0", "http/3.0": "HTTP/3.0", "h3": "HTTP/3.0",
}


class HarError(ValueError):
    pass


def digest(value: bytes) -> str:
    return hashlib.sha256(value).hexdigest()


def normalized_url(value: str, *, registration=False, offline=False) -> tuple[str, str]:
    if not isinstance(value, str) or not 1 <= len(value) <= 2048:
        raise ValueError
    if any(char.isspace() or ord(char) < 32 or ord(char) == 127 for char in value) or "\\" in value:
        raise ValueError
    parts = urlsplit(value)
    if parts.scheme not in ("https", "http") or not parts.hostname or parts.username is not None:
        raise ValueError
    default_port = 443 if parts.scheme == "https" else 80
    port = parts.port
    if port == 0 or (registration and ("?" in value or "#" in value)):
        raise ValueError
    host = parts.hostname.rstrip(".").encode("idna").decode("ascii").lower()
    if "%" in host or (parts.netloc.startswith("[") and ":" not in host):
        raise ValueError
    try:
        ipaddress.ip_address(host)
    except ValueError:
        if len(host) > 253 or not all(
            re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", label) for label in host.split(".")
        ):
            raise ValueError from None
    else:
        if registration and not (offline and ipaddress.ip_address(host).is_loopback):
            raise ValueError
    authority = f"[{host}]" if ":" in host else host
    if port is not None and port != default_port:
        authority += f":{port}"
    origin = f"{parts.scheme}://{authority}"
    if parts.path.count('/') > 64:
        raise ValueError
    return urlunsplit((parts.scheme, authority, parts.path or "/", parts.query, "")), origin


def require_dict(value):
    if not isinstance(value, dict):
        raise ValueError
    return value


def headers(message):
    items = message["headers"]
    if not isinstance(items, list) or len(items) > 256:
        raise ValueError
    result = []
    for header in items:
        name, value = header["name"], header["value"]
        if (not isinstance(name, str) or len(name) > 128
                or not isinstance(value, str) or len(value) > 16384
                or any((ord(char) < 32 and char != "\t") or ord(char) == 127 for char in value)):
            raise ValueError
        # HAR already records the request line and response status separately.
        if name in {":authority", ":method", ":path", ":scheme", ":status"}:
            continue
        if not TOKEN.fullmatch(name):
            raise ValueError
        if name.lower() != ENTRY_HEADER.lower():
            result.append({"name": name, "value": value})
    return result


def capture_date(value):
    if not isinstance(value, str) or len(value) > 40 or "T" not in value:
        raise ValueError
    captured = datetime.fromisoformat(value)
    if captured.tzinfo is None:
        raise ValueError
    return captured.isoformat(timespec="milliseconds")


def response_summary(response_headers):
    values = {}
    for header in response_headers:
        values.setdefault(header["name"].lower(), []).append(header["value"])
    response = {key: {"count": len(values[key])} for key in VISIBLE_HEADERS if key in values}
    for key, permitted in {
        "x-frame-options": {"deny", "sameorigin"},
        "x-content-type-options": {"nosniff"},
        "access-control-allow-origin": {"*", "null"},
        "access-control-allow-credentials": {"true"},
        "content-type": {"text/html", "text/plain", "text/css", "application/json", "application/javascript"},
    }.items():
        if key in response:
            response[key]["values"] = [
                value if value in permitted else "[마스킹]"
                for raw in values[key]
                for value in [(raw.split(";", 1)[0] if key == "content-type" else raw).strip().lower()]
            ]
    cookies = []
    for value in values.get("set-cookie", []):
        attrs = {}
        for item in value.split(";")[1:]:
            key, _, field = item.strip().partition("=")
            attrs[key.lower()] = field.lower()
        same_site = attrs.get("samesite")
        cookies.append({
            "secure": "secure" in attrs, "http_only": "httponly" in attrs,
            "same_site": same_site if same_site in ("strict", "lax", "none") else (
                "invalid" if "samesite" in attrs else None
            ),
        })
    return response, cookies


def normalize_entry(entry, index, url, budget):
    request, response = require_dict(entry["request"]), require_dict(entry["response"])
    method, status = request["method"], response["status"]
    if not isinstance(method, str) or not TOKEN.fullmatch(method) or len(method) > 16:
        raise ValueError
    if type(status) is not int or not 100 <= status <= 599:
        raise ValueError
    request_version = HTTP_VERSIONS[request["httpVersion"].lower()]
    response_version = HTTP_VERSIONS[response["httpVersion"].lower()]
    request_headers, response_headers = headers(request), headers(response)
    captured = capture_date(entry["startedDateTime"])
    content = require_dict(response.get("content", {}))
    raw_text = content.get("text")
    if raw_text is not None and not isinstance(raw_text, str):
        raise ValueError
    if content.get("encoding") not in (None, "", "base64"):
        raise ValueError
    encoded = content.get("encoding") == "base64"
    body = (base64.b64decode(raw_text, validate=True) if encoded else raw_text.encode("utf-8")) if raw_text is not None else b""
    post = request.get("postData")
    request_body = b""
    if post is not None:
        post = require_dict(post)
        request_body = post.get("text", "").encode("utf-8")
    if max(len(body), len(request_body)) > MAX_BODY or len(body) + len(request_body) > budget:
        raise OverflowError
    expected_size = content.get("size")
    bodyless = method == "HEAD" or status in (204, 205, 304) or status < 200
    body_complete = bodyless or (
        (raw_text is not None and (type(expected_size) is not int or expected_size <= len(body)))
        or (type(expected_size) is int and expected_size == 0)
    )
    summary, cookies = response_summary(response_headers)
    removed = {"content-length", "content-encoding", "transfer-encoding"}
    if raw_text is not None:
        transformed = sorted({item["name"].lower() for item in response_headers} & removed)
        response_headers = [item for item in response_headers if item["name"].lower() not in removed]
        response_headers.append({"name": "Content-Length", "value": str(len(body))})
    else:
        transformed = []
    request_headers.append({"name": ENTRY_HEADER, "value": str(index)})
    clean_request = {
        "url": url, "method": method, "httpVersion": request_version,
        "headers": request_headers, "cookies": [], "queryString": [],
        "headersSize": -1, "bodySize": len(request_body),
    }
    if post is not None and "text" in post:
        mime = post.get("mimeType", "")
        clean_request["postData"] = {"mimeType": mime if isinstance(mime, str) else "", "text": post["text"]}
    clean_content = {"size": len(body), "mimeType": ""}
    mime = content.get("mimeType", "")
    if isinstance(mime, str):
        clean_content["mimeType"] = mime
    if raw_text is not None:
        clean_content["text"] = raw_text
    if encoded:
        clean_content["encoding"] = "base64"
    normalized = {
        "startedDateTime": captured, "time": 0,
        "request": clean_request,
        "response": {
            "status": status, "statusText": "", "httpVersion": response_version,
            "headers": response_headers, "cookies": [], "content": clean_content,
            "redirectURL": "", "headersSize": -1, "bodySize": len(body),
        },
        "cache": {}, "timings": {"send": 0, "wait": 0, "receive": 0},
    }
    path = urlsplit(url).path
    metadata = {
        "entry_index": index, "phase": "har_import", "source": "user_supplied",
        "actor": "unknown", "method": method if method in {"GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"} else "[마스킹]",
        "status": status, "origin": urlunsplit((*urlsplit(url)[:2], "", "", "")),
        "path": "/" + "/".join("…" for item in path.split("/") if item),
        "path_tag": digest(path.encode("utf-8"))[:12],
        "query_present": bool(urlsplit(url).query), "captured_at": captured,
        "request_header_count": len(request_headers) - 1, "response_headers": summary,
        "set_cookie_attributes": cookies, "body_bytes": len(body),
        "body_sha256": digest(body) if raw_text is not None else None,
        "entry_sha256": digest(encode(entry).encode("utf-8")),
        "analysis_sha256": digest(encode(normalized).encode("utf-8")),
        "response_headers_rewritten": transformed,
        "body_complete": body_complete,
    }
    return normalized, metadata, len(body) + len(request_body)


def prepare(data: bytes, origin: str, *, project_url=None):
    """Browser selections apply to offline imports only. Never update online scopes."""
    def reject_constant(_):
        raise ValueError

    try:
        log = require_dict(json.loads(data, parse_constant=reject_constant)["log"])
        entries = log["entries"]
        if log.get("version") != "1.2" or not isinstance(entries, list) or not entries:
            raise ValueError
    except (ValueError, KeyError, TypeError, RecursionError):
        raise HarError("유효한 HAR 1.2 JSON 파일을 선택해 주세요.") from None
    if len(entries) > MAX_ENTRIES:
        raise HarError(f"HAR에는 최대 {MAX_ENTRIES:,}개의 항목을 넣을 수 있습니다.")
    coverage = dict(total=len(entries), out_of_scope=0, invalid=0, oversized=0,
                    missing_body=0, included=0, imported=0, unlinked_alerts=0, unknown_variants=0)
    selection = log.get("_sitelens") if project_url else None
    indices = list(range(1, len(entries) + 1))
    permitted = {origin}
    exact = False
    if selection is not None:
        try:
            choice = require_dict(selection)
            indices, total = choice["indices"], choice["total"]
            selected = choice["origins"]
            fingerprint = choice["original_sha256"]
            invalid = choice["invalid"]
            exact = choice["exact"]
            if (type(total) is not int or not len(entries) <= total <= MAX_ENTRIES
                    or type(invalid) is not int or not 0 <= invalid <= total-len(entries)
                    or not isinstance(indices, list) or len(indices) != len(entries)
                    or any(type(i) is not int or not 1 <= i <= total for i in indices)
                    or indices != sorted(set(indices)) or not isinstance(fingerprint, str)
                    or not re.fullmatch(r"[a-f0-9]{64}", fingerprint) or type(exact) is not bool
                    or not isinstance(selected, list) or not 1 <= len(selected) <= 12
                    or any(normalized_url(u)[1] != u for u in selected)):
                raise ValueError
            permitted = set(selected)
            if permitted != {origin} and choice.get("confirmed") is not True:
                raise ValueError
            coverage.update(total=total, invalid=invalid, out_of_scope=total-len(entries)-invalid,
                            original_sha256=fingerprint, exact_path=exact)
        except (ValueError, TypeError, KeyError, UnicodeError):
            raise HarError("선택한 출처와 원본 순번을 확인해 주세요.") from None
    prepared, evidence = [], []
    budget = MAX_BODIES
    for index, entry in zip(indices, entries):
        try:
            url, entry_origin = normalized_url(entry["request"]["url"])
            if entry_origin not in permitted or (exact and urlsplit(url).path != urlsplit(project_url).path):
                if selection is not None:
                    raise HarError("선택한 범위와 전송된 요청의 주소가 다릅니다. 기록을 다시 선택하세요.")
                coverage["out_of_scope"] += 1
                continue
            normalized, metadata, size = normalize_entry(entry, index, url, budget)
        except HarError:
            raise
        except OverflowError:
            coverage["oversized"] += 1
            continue
        except (ValueError, KeyError, TypeError, AttributeError, UnicodeError, binascii.Error, RecursionError):
            coverage["invalid"] += 1
            continue
        prepared.append(normalized)
        evidence.append(metadata)
        budget -= size
        coverage["missing_body"] += not metadata["body_complete"]
    if not prepared:
        raise HarError("선택한 사이트와 출처가 같고 분석 가능한 HTTP 응답이 HAR에 없습니다.")
    counts = {}
    for item in evidence:
        counts[item["origin"]] = counts.get(item["origin"], 0) + 1
    coverage.update(included=len(prepared), source_sha256=digest(data), origin_counts=counts,
                    cookie_header_coverage="recorded_only",
                    set_cookie_header_count=sum(bool(item["set_cookie_attributes"]) for item in evidence))
    analysis = encode({"log": {"version": "1.2", "creator": {"name": "SiteLens", "version": "0.1"},
                               "entries": prepared}}).encode("utf-8")
    coverage["analysis_sha256"] = digest(analysis)
    return analysis, evidence, coverage
