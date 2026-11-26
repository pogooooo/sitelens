"""Compare retests only against the approved scope and positive observations."""

import hashlib
import json
import re
from collections import defaultdict

from .db import encode
from .errors import ApiError

OBSERVED = {"observation", "candidate", "reproduced"}
TERMINAL_EVIDENCE = {"completed", "partial"}
ACTIVE_RULES = {"SL-XSS-READ-01", "SL-AUTHZ-READ-01"}
OUTCOMES = ("persistent", "fix_observed", "unverifiable", "incomparable")


def _object(raw):
    value = json.loads(raw)
    return value if isinstance(value, dict) else {}


def _signature(values):
    return hashlib.sha256(encode(values).encode("utf-8")).hexdigest()


def _plan(db, run):
    if not run["plan_id"]:
        return None
    row = db.execute("SELECT * FROM plans WHERE id=? AND project_id=?", (run["plan_id"], run["project_id"])).fetchone()
    if not row or row["status"] not in {"approved", "expired"} or row["baseline_run_id"] != run["baseline_run_id"]:
        return None
    config, revisions = _object(row["config"]), _object(row["revisions"])
    signed = {
        "config": config, "revisions": revisions, "expires_at": int(row["expires_at"]),
        "baseline_run_id": row["baseline_run_id"],
    }
    if _signature(signed) != row["plan_hash"] or config.get("project_id") != run["project_id"]:
        return None
    # Warnings are display text and don't alter the executed configuration.
    scope = {key: value for key, value in config.items() if key != "warnings"}
    return scope, revisions


def _plan_mismatch(db, old, new):
    original, retest = _plan(db, old), _plan(db, new)
    if original is None or retest is None:
        return "COMPARISON_PLAN_UNVERIFIED"
    old_config, old_refs = original
    new_config, new_refs = retest
    if (old_config.get('engine_hash'), old_config.get('template_version')) != (
        new_config.get('engine_hash'), new_config.get('template_version'),
    ):
        return 'COMPARISON_VERSION_CHANGED'
    runtimes = []
    for run, config in ((old, old_config), (new, new_config)):
        coverage = _object(run["coverage"])
        engine = coverage.get("engine", {})
        if (
            not config.get("engine_hash") or not config.get("template_version")
            or not isinstance(engine, dict) or engine.get("lock_sha256") != config["engine_hash"]
            or coverage.get("template_version") != config["template_version"]
        ):
            return "COMPARISON_VERSION_UNVERIFIED"
        actual, browser = coverage.get('actual_engine', {}), coverage.get('browser', {})
        if not isinstance(actual, dict) or not isinstance(browser, dict):
            return 'COMPARISON_RUNTIME_UNVERIFIED'
        identity = (actual.get('image'), browser.get('image'), browser.get('runner_sha256'), browser.get('seccomp_sha256'))
        if (actual.get('lock_sha256') != config['engine_hash']
                or any(not isinstance(v, str) or not re.fullmatch(r'sha256:[a-f0-9]{64}', v) for v in identity[:2])
                or any(not isinstance(v, str) or not re.fullmatch(r'[a-f0-9]{64}', v) for v in identity[2:])):
            return 'COMPARISON_RUNTIME_UNVERIFIED'
        runtimes.append(identity)
    if runtimes[0] != runtimes[1]:
        return 'COMPARISON_RUNTIME_CHANGED'
    if old_config != new_config:
        return "COMPARISON_SCOPE_CHANGED"
    if old_refs != new_refs:
        return "COMPARISON_INPUTS_CHANGED"
    return None


def _cases(db, run_id):
    result = defaultdict(list)
    for row in db.execute(
        """SELECT c.*, (SELECT min(f.id) FROM findings f WHERE f.case_id=c.id AND f.run_id=c.run_id) AS finding_id
           FROM cases c WHERE c.run_id=? ORDER BY c.id""",
        (run_id,),
    ):
        case = dict(row)
        case["data"] = _object(case["data"])
        data = case["data"]
        key = (
            case["rule_id"], case["kind"], case["comparison_key"],
            *(value if isinstance(value, str) else None for value in (
                data.get("input_id"), data.get("resource_id"), data.get("actor_id"), data.get("pattern"),
            )),
        )
        result[key].append(case)
    return result


def _passive(db, run_id):
    result = defaultdict(list)
    for row in db.execute(
        """SELECT f.id AS finding_id,f.plugin_id AS rule_id,f.alert_ref,f.parameter_tag,e.metadata
           FROM findings f JOIN evidence e USING(run_id,entry_index)
           WHERE f.run_id=? AND f.case_id IS NULL ORDER BY f.id""",
        (run_id,),
    ):
        finding = dict(row)
        if not finding["rule_id"].isdecimal():
            continue
        evidence = _object(finding.pop("metadata"))
        method, path_tag = evidence.get("method"), evidence.get("path_tag")
        # An incomplete identity cannot match another finding by accident.
        has_context = (
            isinstance(method, str) and bool(re.fullmatch(r"[A-Z]{3,8}", method))
            and isinstance(path_tag, str) and bool(re.fullmatch(r"[0-9a-f]{12}", path_tag))
        )
        context = (method, path_tag) if has_context else (None, finding["finding_id"])
        key = (finding["rule_id"], finding["alert_ref"], finding["parameter_tag"], *context)
        result[key].append(finding)
    return result


def _active_proof(case, *, reproduced):
    data = case["data"]
    if data.get("positive_control") is not True:
        return False
    baseline, probe, recheck = (data.get(name) for name in ("baseline", "probe", "recheck"))
    phases = (baseline, probe, recheck)
    if any(
        not isinstance(phase, dict) or phase.get("complete") is not True
        or any(phase.get(flag) is not None and phase[flag] is not False for flag in ("is_blocked", "is_login"))
        for phase in phases
    ):
        return False
    if case["rule_id"] == "SL-XSS-READ-01":
        return (
            all(phase.get("status") == 200 for phase in phases)
            and probe.get("executed") is reproduced and recheck.get("executed") is reproduced
            and (reproduced or (probe.get("escaped") is True and recheck.get("escaped") is True))
        )
    if case["rule_id"] == "SL-AUTHZ-READ-01":
        reads = (probe, recheck)
        verified = (
            baseline.get("status") == 200 and baseline.get("marker_present") is True
            and all(phase.get("identity_confirmed") is True for phase in phases)
            and all(phase.get("marker_present") is reproduced for phase in reads)
        )
        if reproduced:
            return verified and all(phase.get("status") == 200 for phase in reads)
        return verified and all(phase.get("status") in (200, 403) and phase.get("positive_denial") is True
                                for phase in reads)
    return False


def _case_outcome(before, after):
    if after is None:
        return "unverifiable", "RETEST_CASE_NOT_RECORDED"
    active = before["rule_id"] in ACTIVE_RULES
    old_state, new_state = before["verification"], after["verification"]
    if new_state == "reproduced":
        if active and not _active_proof(after, reproduced=True):
            return "unverifiable", "RETEST_REPRODUCTION_UNVERIFIED"
        return "persistent", None
    if new_state in {"candidate", "observation"}:
        if old_state == "reproduced":
            return "unverifiable", "RETEST_REPRODUCTION_UNVERIFIED"
        return "persistent", None
    if new_state == "no_violation_observed":
        if (
            active and old_state == "reproduced" and _active_proof(before, reproduced=True)
            and _active_proof(after, reproduced=False)
        ):
            return "fix_observed", None
        return "unverifiable", "POSITIVE_FIX_EVIDENCE_MISSING"
    return "unverifiable", "RETEST_CASE_INCOMPLETE"


def _item(key, before, after, outcome, *, case):
    return {
        "key": _signature(["case" if case else "passive", *key]),
        "rule_id": before["rule_id"],
        "status": outcome[0],
        "reason_code": outcome[1],
        "before_finding_id": before.get("finding_id"),
        "after_finding_id": after.get("finding_id") if after else None,
        "before_case_id": before["id"] if case else None,
        "after_case_id": after["id"] if case and after else None,
    }


def build_comparison(db, run_id):
    """Read one run and its baseline without changing either run's findings."""
    run = db.execute("SELECT * FROM runs WHERE id=?", (run_id,)).fetchone()
    if run is None:
        raise ApiError(404, "NOT_FOUND", "검사 결과를 찾을 수 없습니다.")
    baseline_id = run["baseline_run_id"]
    result = {
        "schema_version": "sitelens.comparison.v1", "run_id": run_id, "baseline_run_id": None,
        "items": [], "summary": dict.fromkeys(OUTCOMES, 0), "reason_code": None,
    }
    if not baseline_id:
        return result
    old = db.execute("SELECT * FROM runs WHERE id=? AND project_id=?", (baseline_id, run["project_id"])).fetchone()
    if old is None or old["id"] == run_id:
        return dict(result, reason_code="BASELINE_UNAVAILABLE")
    result["baseline_run_id"] = baseline_id

    mismatch = _plan_mismatch(db, old, run)
    incomplete = (
        old["state"] not in TERMINAL_EVIDENCE or run["state"] not in TERMINAL_EVIDENCE
        or any(row["reason_code"] == "WORKER_INTERRUPTED" for row in (old, run))
    )
    global_outcome = ("incomparable", mismatch) if mismatch else (
        ("unverifiable", "RETEST_RUN_INCOMPLETE") if incomplete else None
    )
    if global_outcome:
        result["reason_code"] = global_outcome[1]

    before_cases, after_cases = _cases(db, baseline_id), _cases(db, run_id)
    for key, group in before_cases.items():
        before = next((case for case in group if case["verification"] in OBSERVED), None)
        if before is None:
            continue
        matched = after_cases.get(key, [])
        after = matched[0] if len(matched) == 1 else None
        if global_outcome:
            outcome = global_outcome
        elif len(group) != 1 or len(matched) > 1:
            outcome = "incomparable", "CASE_COMPARISON_KEY_AMBIGUOUS"
        else:
            outcome = _case_outcome(before, after)
        result["items"].append(_item(key, before, after, outcome, case=True))

    before_findings, after_findings = _passive(db, baseline_id), _passive(db, run_id)
    for key, group in before_findings.items():
        matched = after_findings.get(key, [])
        after = matched[0] if matched else None
        outcome = global_outcome or (("persistent", None) if after else ("unverifiable", "PASSIVE_ABSENCE_ONLY"))
        result["items"].append(_item(key, group[0], after, outcome, case=False))

    result["items"].sort(key=lambda item: (item["rule_id"], item["key"]))
    for item in result["items"]:
        result["summary"][item["status"]] += 1
    return result
