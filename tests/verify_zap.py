from fixtures import ORIGIN, contract_har

from sitelens.catalog import RULES
from sitelens.har import prepare
from sitelens.worker import worker_lock
from sitelens.zap import container, deadline_guard, resolve_image


def verify(zap, upload):
    analysis, evidence, initial = prepare(contract_har(), ORIGIN)
    assert initial["out_of_scope"] == 1
    findings, coverage = zap.scan(lambda: upload(analysis), {item["entry_index"] for item in evidence}, lambda _: None)
    assert coverage == {
        "imported": 64, "unlinked_alerts": 0, "unknown_variants": 0,
        "out_of_profile_alerts": 0, "import_error": False, "pagination_incomplete": False,
    }, coverage
    assert len(findings) > 500, len(findings)
    by_rule = {row[1] for row in findings}
    assert by_rule == set(RULES), (by_rule, set(RULES) - by_rule)
    assert {row[0] for row in findings if row[2] == "10035-1"} == set(range(1, 61))
    assert not any(row[0] == 64 for row in findings), [row for row in findings if row[0] == 64]
    print(f"ZAP verified: {len(findings)} findings, {len(by_rule)} rules, 64 bound entries")
    return len(findings)


if __name__ == "__main__":
    with worker_lock(), container(resolve_image(), deadline_guard(lambda: False)) as (zap, upload):
        verify(zap, upload)
