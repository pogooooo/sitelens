import hashlib
import json

from .settings import ROOT

REGISTRY = json.loads((ROOT / "config" / "rule-registry.json").read_bytes())
LOCK_FILE = ROOT / "config" / "engine-lock.json"
ENGINE = json.loads(LOCK_FILE.read_bytes())
ENGINE_HASH = hashlib.sha256(LOCK_FILE.read_bytes()).hexdigest()
RULES = {
    rule["plugin_id"]: (group, frozenset(rule["alert_refs"]))
    for group in REGISTRY["groups"]
    for rule in group["rules"]
}
LABELS = {
    "10035": "HSTS 정책 관찰",
    "10038": "CSP 헤더 설정 관찰",
    "10055": "CSP 지시문 관찰",
    "10020": "클릭재킹 방지 헤더 관찰",
    "10019": "콘텐츠 유형 헤더 관찰",
    "10021": "MIME 스니핑 방지 헤더 관찰",
    "10011": "쿠키의 Secure 속성 누락",
    "10010": "쿠키의 HttpOnly 속성 누락",
    "10054": "쿠키의 SameSite 속성 관찰",
    "10040": "HTTPS 응답의 혼합 콘텐츠 관찰",
    "10098": "교차 출처 응답 헤더 관찰",
    "10023": "오류 정보 노출 후보",
    "10036": "서버 응답 헤더의 버전 정보 관찰",
    "10037": "프레임워크 응답 헤더 관찰",
}
