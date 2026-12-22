# SiteLens 검사 보고서

응답에서 관찰한 결과와 마스킹한 증거를 담았습니다.

## 완료 · 저장된 경고 1건

- 전체 2건 중 분석기에 가져온 응답 2건
- 범위 밖 0건 · 무효 0건 · 크기 초과 0건 · 본문 불완전 0건
- 쿠키 헤더가 생략된 기록으로는 쿠키 설정을 확정할 수 없습니다.
- 선택한 출처의 전체 경로
- https://probe.example · 2건

### 수정 전후 HAR 비교

기준 962b4dc4823e4d50a483c880e0c6fa66 → 이번 702341b7a99344f09213cff0abd5942d
- 공통 경로 2개 · 이전에만 0개 · 이번에만 0개
- 다시 관찰 1건 · 새로 관찰 0건 · 이번에 미관찰 1건 · 비교 보류 0건
- 미관찰은 수정 완료를 보장하지 않습니다. 비교 보류 항목은 기록 조건을 확인하세요.
- 다시 관찰 · 클릭재킹 방지 헤더 관찰 · GET https://probe.example · 경로 1e1d1696ffea · 1 → 1
- 이번에 미관찰 · 클릭재킹 방지 헤더 관찰 · GET https://probe.example · 경로 3ef5f6bfe9cb · 1 → 0

### 먼저 확인할 항목

- 클릭재킹 방지 헤더 관찰 · 1건

증거를 검토한 뒤 같은 조건에서 재확인하세요. 경고 수만으로 안전을 판단할 수 없습니다.

---

## 부록 · 마스킹한 상세 데이터

## 검사 정보

~~~json
{
  "id": "702341b7a99344f09213cff0abd5942d",
  "origin": "https://probe.example",
  "kind": "har",
  "state": "completed",
  "reason_code": null,
  "created_at": "2026-12-22T04:42:12.917031+00:00",
  "started_at": "2026-12-22T04:42:12.947831+00:00",
  "finished_at": "2026-12-22T04:42:13.050419+00:00"
}
~~~

## 검사 범위

~~~json
{
  "imported": 2,
  "included": 2,
  "invalid": 0,
  "missing_body": 0,
  "out_of_scope": 0,
  "oversized": 0,
  "total": 2,
  "unknown_variants": 0,
  "unlinked_alerts": 0,
  "source": "user_supplied",
  "source_sha256": "18425f12d8c4493ebd2f7a94edb38222aca5fda470dfb0701d1f50f2e9f09d22",
  "original_sha256": null,
  "exact_path": false,
  "analysis_sha256": "cfe3ca898e8d546d12b663b1a7f40eda48737df9ae09dc36ba9385b21cfee3b0",
  "online": {},
  "sample_kind": null,
  "set_cookie_header_count": 2,
  "origin_counts": {
    "https://probe.example": 2
  },
  "engine": {
    "core": "2.17.0",
    "pscanrules": "70",
    "threshold": "MEDIUM",
    "lock_sha256": "4e99a3d520c7997a718a7ac7052dcf660944897f49a76d0fe7e7b0ccd7fa91a4"
  }
}
~~~

## 검사 결과

~~~json
[
  {
    "id": "cd0f55723aec4adba0d38a9cbd062056",
    "rule_id": "10020",
    "rule_label": "클릭재킹 방지 헤더 관찰",
    "alert_ref": "10020-1",
    "severity": "medium",
    "confidence": "medium",
    "verification": "observation",
    "case_id": null,
    "evidence_entry_index": 1,
    "matched_text_sha256": null
  }
]
~~~

## 마스킹 증거

~~~json
[
  {
    "entry_index": 1,
    "method": "GET",
    "status": 200,
    "origin": "https://probe.example",
    "path": "/…",
    "path_tag": "1e1d1696ffea",
    "query_present": false,
    "captured_at": "2026-11-01T00:00:00+00:00",
    "request_header_count": 1,
    "response_headers": {
      "strict-transport-security": {
        "count": 1
      },
      "content-security-policy": {
        "count": 1
      },
      "x-frame-options": {
        "count": 1,
        "values": [
          "deny"
        ]
      },
      "content-type": {
        "count": 1,
        "values": [
          "text/html"
        ]
      },
      "x-content-type-options": {
        "count": 1,
        "values": [
          "nosniff"
        ]
      }
    },
    "set_cookie_attributes": [
      {
        "secure": true,
        "http_only": true,
        "same_site": "strict"
      }
    ],
    "body_bytes": 33,
    "body_complete": true,
    "body_sha256": "1219d9f9a5f3c95c6d4c4a8b412cfdbcb2f7dd9730c06eff2a6c805949fc0cdb",
    "entry_sha256": "d471d231ec6bc3a0547453011399f1ee6c6e5a79a91ea130086cd4cf77b4047f",
    "analysis_sha256": "7c64509c7ee4c914d7eacf665f7c791eb96ba0cc2cac9feb6ca270f905a7ad66"
  },
  {
    "entry_index": 2,
    "method": "GET",
    "status": 200,
    "origin": "https://probe.example",
    "path": "/…",
    "path_tag": "3ef5f6bfe9cb",
    "query_present": false,
    "captured_at": "2026-11-01T00:00:00+00:00",
    "request_header_count": 1,
    "response_headers": {
      "strict-transport-security": {
        "count": 1
      },
      "content-security-policy": {
        "count": 1
      },
      "x-frame-options": {
        "count": 1,
        "values": [
          "deny"
        ]
      },
      "content-type": {
        "count": 1,
        "values": [
          "text/html"
        ]
      },
      "x-content-type-options": {
        "count": 1,
        "values": [
          "nosniff"
        ]
      }
    },
    "set_cookie_attributes": [
      {
        "secure": true,
        "http_only": true,
        "same_site": "strict"
      }
    ],
    "body_bytes": 33,
    "body_complete": true,
    "body_sha256": "1219d9f9a5f3c95c6d4c4a8b412cfdbcb2f7dd9730c06eff2a6c805949fc0cdb",
    "entry_sha256": "aba0a81ce4d84aa3f5927da20e7813619ba151462a10fd3b75244fe72be36584",
    "analysis_sha256": "9ef81a786b29a2eb65136b1a698523ddd3d3c42d1819f1e77f23bd508a36ae3f"
  }
]
~~~

## 검사 케이스

~~~json
[]
~~~

## 활동 기록

~~~json
[
  {
    "sequence": 1,
    "kind": "queued",
    "message": "검사가 대기열에 등록되었습니다.",
    "created_at": "2026-12-22T04:42:12.917031+00:00"
  },
  {
    "sequence": 2,
    "kind": "started",
    "message": "검사가 시작되었습니다.",
    "created_at": "2026-12-22T04:42:12.948833+00:00"
  },
  {
    "sequence": 3,
    "kind": "importing",
    "message": "수집한 응답을 분석기로 가져옵니다.",
    "created_at": "2026-12-22T04:42:12.982611+00:00"
  },
  {
    "sequence": 4,
    "kind": "scanning",
    "message": "보안 규칙을 분석합니다.",
    "created_at": "2026-12-22T04:42:13.012273+00:00"
  },
  {
    "sequence": 5,
    "kind": "collecting",
    "message": "승인된 검사 범위의 응답을 수집했습니다.",
    "created_at": "2026-12-22T04:42:13.034889+00:00"
  },
  {
    "sequence": 6,
    "kind": "completed",
    "message": "검사가 종료되었습니다.",
    "created_at": "2026-12-22T04:42:13.050419+00:00"
  }
]
~~~

## 공식 출처

~~~json
[]
~~~

## 재검사 비교

~~~json
{
  "kind": "har",
  "baseline_run_id": "962b4dc4823e4d50a483c880e0c6fa66",
  "run_id": "702341b7a99344f09213cff0abd5942d",
  "summary": {
    "retained": 1,
    "absent": 1
  },
  "shared": 2,
  "missing": 0,
  "added": 0,
  "complete": true,
  "same_engine": true,
  "items": [
    {
      "status": "retained",
      "reason": null,
      "origin": "https://probe.example",
      "method": "GET",
      "path_tag": "1e1d1696ffea",
      "rule_id": "10020",
      "alert_ref": "10020-1",
      "title": "클릭재킹 방지 헤더 관찰",
      "before_finding_id": "96fd3134c219475da6ef5aa15ebe747f",
      "after_finding_id": "cd0f55723aec4adba0d38a9cbd062056",
      "old_count": 1,
      "new_count": 1
    },
    {
      "status": "absent",
      "reason": null,
      "origin": "https://probe.example",
      "method": "GET",
      "path_tag": "3ef5f6bfe9cb",
      "rule_id": "10020",
      "alert_ref": "10020-1",
      "title": "클릭재킹 방지 헤더 관찰",
      "before_finding_id": "6554aedebbac4ab3bb5b02d1bfcd26ea",
      "after_finding_id": null,
      "old_count": 1,
      "new_count": 0
    }
  ]
}
~~~
