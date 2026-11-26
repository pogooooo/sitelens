"""Read the public NIST NVD catalog without using any scan target data."""
import json
import re
import time
from collections import OrderedDict, deque
from datetime import UTC, datetime
from threading import Lock
from urllib.parse import urlsplit

import httpx

from .errors import ApiError


ENDPOINT = 'https://services.nvd.nist.gov/rest/json/cves/2.0'
DETAIL_URL = 'https://nvd.nist.gov/vuln/detail/'
PAGE_SIZE = 10
_MAX_BYTES = 6 * 1024**2
_CVE_ID = re.compile(r'CVE-[0-9]{4}-[0-9]{4,20}', re.ASCII)
_KEYWORDS = re.compile(r'[A-Za-z0-9][A-Za-z0-9 ._+()-]{1,79}')


def _search_terms(value):
    query = ' '.join(value.split())
    if _CVE_ID.fullmatch(query.upper()):
        return query.upper(), True
    if re.match(r'(?i)^cve(?:[- ]|$)', query) or not _KEYWORDS.fullmatch(query):
        raise ApiError(422, 'NVD_QUERY_INVALID', 'CVE-2021-44228과 같은 ID 또는 공개 제품 영문명을 입력해 주세요.')
    return query, False


def _date(value):
    if isinstance(value, str) and re.match(r'^[0-9]{4}-[0-9]{2}-[0-9]{2}', value):
        try:
            return datetime.fromisoformat(value).date().isoformat()
        except ValueError:
            return None
    return None


def _score(metrics):
    if not isinstance(metrics, dict):
        return None
    for version in ('V40', 'V31', 'V30', 'V2'):
        entries = metrics.get('cvssMetric' + version)
        if not isinstance(entries, list):
            continue
        preferred = sorted((entry for entry in entries if isinstance(entry, dict)),
                           key=lambda entry: (entry.get('type') != 'Primary', entry.get('source') != 'nvd@nist.gov'))
        for metric in preferred:
            data = metric.get('cvssData')
            if not isinstance(data, dict):
                continue
            score = data.get('baseScore')
            if type(score) not in {float, int} or not 0 <= score <= 10:
                continue
            severity = data.get('baseSeverity', metric.get('baseSeverity'))
            return {
                'score': score, 'version': {'V40': '4.0', 'V31': '3.1', 'V30': '3.0', 'V2': '2.0'}[version],
                'severity': severity if severity in ('NONE', 'LOW', 'MEDIUM', 'HIGH', 'CRITICAL') else None,
            }
    return None


def _advisories(references):
    results = {}
    for item in references if isinstance(references, list) else ():
        if not isinstance(item, dict) or not isinstance(item.get('tags'), list):
            continue
        kind = 'patch' if 'Patch' in item['tags'] else 'vendor' if 'Vendor Advisory' in item['tags'] else None
        url = item.get('url')
        if not kind or not isinstance(url, str) or len(url) > 1500 or re.search(r'[\s\\\x00-\x1f]', url):
            continue
        try:
            parsed = urlsplit(url)
        except ValueError:
            continue
        if parsed.scheme == 'https' and parsed.hostname and parsed.username is None and parsed.password is None:
            results.setdefault(url, {'url': url, 'kind': kind, 'host': parsed.hostname})
            if len(results) == 3:
                break
    return list(results.values())


def _record(cve):
    cve_id = cve['id']
    if not isinstance(cve_id, str) or not _CVE_ID.fullmatch(cve_id):
        raise ValueError('Invalid record identifier')
    descriptions = {
        item['lang']: item['value'] for item in cve.get('descriptions', [])
        if isinstance(item, dict) and isinstance(item.get('lang'), str) and isinstance(item.get('value'), str)
    }
    description = descriptions.get('ko') or descriptions.get('en') or next(iter(descriptions.values()), '')
    status = cve.get('vulnStatus')
    return {
        'id': cve_id, 'description': description[:3000],
        'status': status[:60] if isinstance(status, str) else None,
        'published': _date(cve.get('published')), 'modified': _date(cve.get('lastModified')),
        'cvss': _score(cve.get('metrics')), 'kev_added': _date(cve.get('cisaExploitAdd')),
        'url': DETAIL_URL + cve_id, 'advisories': _advisories(cve.get('references')),
    }


class NvdCatalog:
    def __init__(self, api_key='', *, transport=None):
        self._api_key = api_key.strip()
        self._transport = transport
        self._lock = Lock()
        self._cache = OrderedDict()
        self._calls = deque()
        self._busy = False
        self._pause_until = 0.0

    def search(self, value, page):
        query, exact = _search_terms(value)
        if exact and page != 0:
            raise ApiError(422, 'NVD_QUERY_INVALID', 'CVE ID 조회는 첫 페이지에서만 가능합니다.')
        key = (query.casefold(), page)
        with self._lock:
            now = time.monotonic()
            cached = self._cache.get(key)
            if cached is not None and cached[0] > now:
                self._cache.move_to_end(key)
                return {**cached[1], 'cached': True}
            while self._calls and now - self._calls[0] >= 30:
                self._calls.popleft()
            if now < self._pause_until or len(self._calls) >= (20 if self._api_key else 4):
                raise ApiError(429, 'NVD_LIMIT', 'NVD 조회 한도에 도달했습니다. 잠시 후 다시 시도해 주세요.', retryable=True)
            if self._busy:
                raise ApiError(429, 'NVD_BUSY', '다른 NVD 조회가 진행 중입니다. 잠시 후 다시 시도해 주세요.', retryable=True)
            self._calls.append(now)
            self._busy = True
        try:
            result = self._fetch(query, exact, page)
            with self._lock:
                self._cache[key] = (time.monotonic() + (3600 if result['items'] else 300), result)
                self._cache.move_to_end(key)
                if len(self._cache) > 128:
                    self._cache.popitem(last=False)
            return {**result, 'cached': False}
        finally:
            with self._lock:
                self._busy = False

    def _fetch(self, query, exact, page):
        count = 1 if exact else PAGE_SIZE
        offset = page * PAGE_SIZE
        params = {'resultsPerPage': count, 'startIndex': offset}
        if exact:
            params['cveIds'] = query
        else:
            params.update(keywordSearch=query, noRejected='')
        headers = {'Accept': 'application/json', 'User-Agent': 'SiteLens-NVD/1'}
        if self._api_key:
            headers['apiKey'] = self._api_key
        try:
            deadline = time.monotonic() + 15
            with httpx.Client(timeout=httpx.Timeout(8, connect=4), follow_redirects=False, trust_env=False,
                              transport=self._transport) as client:
                with client.stream('GET', ENDPOINT, params=params, headers=headers) as response:
                    if response.status_code in (403, 429):
                        retry = response.headers.get('Retry-After', '')
                        delay = min(300, max(30, int(retry))) if retry.isdecimal() and len(retry) <= 5 else 30
                        with self._lock:
                            self._pause_until = time.monotonic() + delay
                        raise ApiError(429, 'NVD_LIMIT', 'NVD가 조회를 제한하고 있습니다. 잠시 후 다시 시도해 주세요.', retryable=True)
                    response.raise_for_status()
                    raw = bytearray()
                    for block in response.iter_bytes():
                        raw.extend(block)
                        if time.monotonic() > deadline:
                            raise httpx.TimeoutException('NVD response deadline exceeded')
                        if len(raw) > _MAX_BYTES:
                            raise ValueError('NVD response limit exceeded')
        except httpx.HTTPError:
            raise ApiError(503, 'NVD_UNAVAILABLE', 'NVD에 연결하지 못했습니다. 잠시 후 다시 시도해 주세요.', retryable=True) from None
        except ValueError:
            raise ApiError(502, 'NVD_RESPONSE_LIMIT', 'NVD 응답이 너무 큽니다. 제품명을 더 구체적으로 입력해 주세요.') from None
        try:
            data = json.loads(raw)
            total, rows = data['totalResults'], data['vulnerabilities']
            if (data.get('format') != 'NVD_CVE' or data.get('startIndex') != offset
                    or type(total) is not int or total < 0
                    or not isinstance(rows, list) or len(rows) != min(count, max(total - offset, 0))):
                raise ValueError('Unexpected NVD page')
            items = [_record(item['cve']) for item in rows]
            if exact and (total != len(items) or any(item['id'] != query for item in items)):
                raise ValueError('Unexpected NVD identifier')
        except (ValueError, KeyError, TypeError, AttributeError, RecursionError):
            raise ApiError(502, 'NVD_INVALID_RESPONSE', 'NVD 응답 형식을 확인할 수 없습니다. 잠시 후 다시 시도해 주세요.', retryable=True) from None
        return {
            'query': query, 'page': page, 'total': total, 'items': items,
            'has_next': not exact and bool(items) and page < 9999 and offset + len(items) < total,
            'fetched_at': datetime.now(UTC).isoformat(timespec='seconds'),
        }
