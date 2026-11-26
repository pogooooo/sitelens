import hashlib
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from sitelens import db
from sitelens.catalog import ENGINE_HASH
from sitelens.comparison import build_comparison
from sitelens.reports import build_report
from sitelens.workflow import TEMPLATE_VERSION
from test_knowledge import source_fixture

BEFORE, AFTER = "a" * 32, "b" * 32
BEFORE_PLAN, AFTER_PLAN = "c" * 32, "d" * 32
PROJECT = "e" * 32
XSS = "SL-XSS-READ-01"
AUTHZ = "SL-AUTHZ-READ-01"
CANARY = "PRIVATE_CANARY_NEVER_EXPORT_2026"
MARKUP = "<img src=x onerror=alert(1)>"


class ReportAndComparison(unittest.TestCase):
    def setUp(self):
        directory = self.enterContext(tempfile.TemporaryDirectory())
        self.enterContext(patch.object(db, "DATA", Path(directory)))
        db.initialize()
        self.stamp = db.now()
        self.config = {
            "project_id": PROJECT, "origin": "https://fixture.example", "scope_paths": ["/"],
            "include_xss": True, "include_authz": True, "include_code": True,
            "template_version": TEMPLATE_VERSION, "engine_hash": ENGINE_HASH,
        }
        self.revisions = {"project": 1, "inputs": {"input": 2}, "resources": {"resource": 3}}
        self.coverage = {
            "source": "browser_collected", "included": 3, "imported": 3, "raw_body": CANARY,
            "engine": {"core": "2.17.0", "pscanrules": "70", "threshold": "MEDIUM", "lock_sha256": ENGINE_HASH},
            "template_version": TEMPLATE_VERSION,
            "actual_engine": {"image": "sha256:" + "1" * 64, "lock_sha256": ENGINE_HASH},
            "browser": {"image": "sha256:" + "2" * 64, "runner_sha256": "3" * 64, "seccomp_sha256": "4" * 64},
        }
        with db.connect(write=True) as conn:
            conn.execute(
                """INSERT INTO projects(id,url,origin,environment,authorized_at,created_at)
                   VALUES(?,?,'https://fixture.example','test',?,?)""",
                (PROJECT, f"https://fixture.example/{CANARY}", self.stamp, self.stamp),
            )
            self.add_plan(conn, BEFORE_PLAN, None)
            self.add_run(conn, BEFORE, BEFORE_PLAN, None)
            self.add_plan(conn, AFTER_PLAN, BEFORE)
            self.add_run(conn, AFTER, AFTER_PLAN, BEFORE)

    def add_plan(self, conn, plan_id, baseline, *, config=None, revisions=None):
        config = self.config if config is None else config
        revisions = self.revisions if revisions is None else revisions
        expires = 2_147_483_647
        signed = {"config": config, "revisions": revisions, "expires_at": expires, "baseline_run_id": baseline}
        digest = hashlib.sha256(db.encode(signed).encode()).hexdigest()
        conn.execute(
            """INSERT OR REPLACE INTO plans(id,project_id,plan_hash,status,kind,expires_at,created_at,
                                           config,revisions,baseline_run_id)
               VALUES(?,?,?,'approved',?,?,?,?,?,?)""",
            (plan_id, PROJECT, digest, "retest" if baseline else "scan", expires, self.stamp,
             db.encode(config), db.encode(revisions), baseline),
        )

    def add_run(self, conn, run_id, plan, baseline):
        conn.execute(
            """INSERT INTO runs(id,project_id,state,stage,created_at,coverage,kind,plan_id,baseline_run_id)
               VALUES(?,?,'completed','finished',?,?,?,?,?)""",
            (run_id, PROJECT, self.stamp, db.encode(self.coverage), "retest" if baseline else "scan", plan, baseline),
        )

    def add_case(self, conn, run_id, kind, state, *, flags=None, identifier=None, scope_key="same"):
        flags = {} if flags is None else flags
        identifier = identifier or ("1" if run_id == BEFORE else "2") * 32
        phase = {"status": 200, "complete": True, "identity_confirmed": True, "is_login": False, "is_blocked": False}
        observed = state == "reproduced"
        data = {
            "positive_control": True, "actor_id": CANARY, "resource_id": "resource",
            "baseline": {**phase, "marker_present": True, "raw_body": CANARY},
            "probe": {**phase, "executed": observed, "escaped": not observed, "marker_present": observed, "positive_denial": not observed},
            "recheck": {**phase, "executed": observed, "escaped": not observed, "marker_present": observed, "positive_denial": not observed},
            "secret_marker": CANARY, "request_url": f"https://fixture.example/{CANARY}",
        }
        for field, values in flags.items():
            if field in {"baseline", "probe", "recheck"}:
                data[field].update(values)
            else:
                data[field] = values
        rule = XSS if kind == "xss" else AUTHZ
        conn.execute(
            """INSERT INTO cases(id,run_id,kind,rule_id,verification,reason_code,comparison_key,data)
               VALUES(?,?,?,?,?,?,?,?)""",
            (identifier, run_id, kind, rule, state, "FIXED_TEMPLATE_ONLY", scope_key, db.encode(data)),
        )

    def compare(self):
        with db.connect() as conn:
            return build_comparison(conn, AFTER)

    def add_passive(self, conn, run_id, finding_id, path_tag, *, index=1):
        metadata = {
            "method": "GET", "origin": f"https://fixture.example/?password={CANARY}", "path": f"/{CANARY}/{MARKUP}",
            "path_tag": path_tag, "query_present": True, "status": 200, "captured_at": self.stamp,
            "body_complete": True, "body_bytes": 300, "body_sha256": "1" * 64, "raw_body": CANARY,
            "response_headers": {
                "set-cookie": {"count": 1, "values": [CANARY]},
                "server": {"count": 1, "values": [CANARY]},
                "content-type": {"count": 2, "values": ["text/html", MARKUP]},
                "x-content-type-options": {"count": 1, "values": ["nosniff"]},
            },
            "set_cookie_attributes": [{"secure": False, "http_only": True, "same_site": "lax", "value": CANARY}],
        }
        conn.execute("INSERT INTO evidence(run_id,entry_index,metadata) VALUES(?,?,?)",
                     (run_id, index, db.encode(metadata)))
        conn.execute(
            """INSERT INTO findings(id,run_id,entry_index,plugin_id,alert_ref,severity,confidence,message_id,parameter_tag)
               VALUES(?,?,?,'10011','10011','low','medium',?,?)""",
            (finding_id, run_id, index, CANARY, "parameter"),
        )

    def test_xss_positive_fix_requires_escaping_and_same_complete_controls(self):
        with db.connect(write=True) as conn:
            self.add_case(conn, BEFORE, "xss", "reproduced")
            self.add_case(conn, AFTER, "xss", "no_violation_observed")
        result = self.compare()
        self.assertEqual(BEFORE, result["baseline_run_id"])
        self.assertEqual(1, result["summary"]["fix_observed"])
        with db.connect(write=True) as conn:
            conn.execute("UPDATE cases SET data=json_set(data,'$.recheck.escaped',json('false')) WHERE run_id=?", (AFTER,))
        result = self.compare()
        self.assertEqual(1, result["summary"]["unverifiable"])
        self.assertEqual("POSITIVE_FIX_EVIDENCE_MISSING", result["items"][0]["reason_code"])

    def test_authz_positive_marker_absence_is_distinct_from_403_or_login(self):
        with db.connect(write=True) as conn:
            self.add_case(conn, BEFORE, "authz", "reproduced")
            self.add_case(conn, AFTER, "authz", "no_violation_observed")
        self.assertEqual(1, self.compare()["summary"]["fix_observed"])
        with db.connect(write=True) as conn:
            conn.execute("""UPDATE cases SET data=json_set(data,'$.probe.status',403,'$.probe.positive_denial',json('false'))
                           WHERE run_id=?""", (AFTER,))
        self.assertEqual(1, self.compare()["summary"]["unverifiable"])
        with db.connect(write=True) as conn:
            conn.execute("UPDATE cases SET data=json_set(data,'$.probe.positive_denial',json('true')) WHERE run_id=?", (AFTER,))
        self.assertEqual(1, self.compare()["summary"]["fix_observed"])
        with db.connect(write=True) as conn:
            conn.execute("""UPDATE cases SET data=json_set(data,'$.probe.status',200,'$.probe.is_login',json('true'))
                           WHERE run_id=?""", (AFTER,))
        self.assertEqual(1, self.compare()["summary"]["unverifiable"])

    def test_changed_input_revisions_or_engine_are_incomparable(self):
        with db.connect(write=True) as conn:
            self.add_case(conn, BEFORE, "xss", "reproduced")
            self.add_case(conn, AFTER, "xss", "no_violation_observed")
            self.add_plan(conn, AFTER_PLAN, BEFORE, revisions={**self.revisions, "resources": {"resource": 4}})
        self.assertEqual("COMPARISON_INPUTS_CHANGED", self.compare()["items"][0]["reason_code"])
        with db.connect(write=True) as conn:
            config = {**self.config, "engine_hash": "0" * 64}
            self.add_plan(conn, AFTER_PLAN, BEFORE, config=config)
            conn.execute("UPDATE runs SET coverage=json_set(coverage,'$.engine.lock_sha256',?) WHERE id=?",
                         ("0" * 64, AFTER))
        self.assertEqual("COMPARISON_VERSION_CHANGED", self.compare()["items"][0]["reason_code"])
        self.assertEqual(1, self.compare()["summary"]["incomparable"])

    def test_changed_actual_browser_or_missing_provenance_never_claims_fix(self):
        with db.connect(write=True) as conn:
            self.add_case(conn, BEFORE, 'xss', 'reproduced')
            self.add_case(conn, AFTER, 'xss', 'no_violation_observed')
            conn.execute("UPDATE runs SET coverage=json_set(coverage,'$.browser.image',?) WHERE id=?", ('sha256:' + '9' * 64, AFTER))
        self.assertEqual('COMPARISON_RUNTIME_CHANGED', self.compare()['reason_code'])
        with db.connect(write=True) as conn:
            conn.execute("UPDATE runs SET coverage=json_remove(coverage,'$.actual_engine') WHERE id=?", (AFTER,))
        self.assertEqual('COMPARISON_RUNTIME_UNVERIFIED', self.compare()['reason_code'])

    def test_passive_disappearance_and_context_change_are_never_fix(self):
        with db.connect(write=True) as conn:
            self.add_passive(conn, BEFORE, "1" * 32, "1" * 12)
        self.assertEqual("PASSIVE_ABSENCE_ONLY", self.compare()["items"][0]["reason_code"])
        with db.connect(write=True) as conn:
            self.add_passive(conn, AFTER, "2" * 32, "2" * 12)
        self.assertEqual(0, self.compare()["summary"]["fix_observed"])
        self.assertEqual(1, self.compare()["summary"]["unverifiable"])
        with db.connect(write=True) as conn:
            conn.execute("UPDATE evidence SET metadata=json_set(metadata,'$.path_tag',?) WHERE run_id=?",
                         ("1" * 12, AFTER))
        self.assertEqual(1, self.compare()["summary"]["persistent"])

    def test_duplicate_and_interrupted_cases_do_not_claim_fix(self):
        with db.connect(write=True) as conn:
            self.add_case(conn, BEFORE, "xss", "reproduced")
            self.add_case(conn, AFTER, "xss", "no_violation_observed")
            self.add_case(conn, AFTER, "xss", "no_violation_observed", identifier="3" * 32)
        self.assertEqual("CASE_COMPARISON_KEY_AMBIGUOUS", self.compare()["items"][0]["reason_code"])
        with db.connect(write=True) as conn:
            conn.execute("DELETE FROM cases WHERE id=?", ("3" * 32,))
            conn.execute("UPDATE runs SET state='partial',reason_code='WORKER_INTERRUPTED' WHERE id=?", (AFTER,))
        self.assertEqual("RETEST_RUN_INCOMPLETE", self.compare()["items"][0]["reason_code"])

    def test_reports_reconstruct_masked_fields_and_approved_source_metadata(self):
        finding_id = "1" * 32
        source = source_fixture()
        with db.connect(write=True) as conn:
            self.add_case(conn, AFTER, "xss", "no_violation_observed", identifier="9" * 32)
            self.add_passive(conn, AFTER, finding_id, "1" * 12)
            conn.execute("INSERT INTO run_events(run_id,sequence,kind,message,created_at) VALUES(?,1,?,?,?)",
                         (AFTER, "completed", CANARY + MARKUP, self.stamp))
            conn.execute(
                """INSERT INTO explanations(id,canonical_key,status,intent,snapshot,request_json,sources_json,
                                             paragraphs_json,created_at,updated_at)
                   VALUES(?,?, 'answered','explain',?,?,?,?,?,?)""",
                ("8" * 32, "9" * 64, "7" * 64,
                 db.encode({"fact_codes": ["https_cookie_secure_attribute_missing"], "private_url": CANARY}),
                 db.encode({"sources": [source, {**source, "text": CANARY + MARKUP}], "verified_guidance": []}),
                 db.encode([{"text": CANARY + MARKUP}]), self.stamp, self.stamp),
            )
            conn.execute("INSERT INTO finding_explanations(finding_id,intent,explanation_id) VALUES(?,'explain',?)",
                         (finding_id, "8" * 32))
        with db.connect() as conn:
            raw = build_report(conn, AFTER, "json")
            markdown = build_report(conn, AFTER, "markdown")
        for document in (raw, markdown):
            self.assertNotIn(CANARY, document)
            self.assertNotIn(MARKUP, document)
            self.assertNotIn(source["text"], document)
            self.assertNotIn("set-cookie", document)
        report = json.loads(raw)
        self.assertEqual("https://fixture.example", report["run"]["origin"])
        self.assertEqual({"count": 1}, report["evidence"][0]["response_headers"]["server"])
        self.assertEqual(["text/html", "[마스킹]"], report["evidence"][0]["response_headers"]["content-type"]["values"])
        self.assertEqual([{"secure": False, "http_only": True, "same_site": "lax"}],
                         report["evidence"][0]["set_cookie_attributes"])
        self.assertEqual("zap-10011-summary", report["citations"][0]["id"])
        self.assertEqual(1, len(report["citations"]))
        self.assertEqual("completed", report["events"][0]["kind"])
        self.assertIn("## 재검사 비교", markdown)
