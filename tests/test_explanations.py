import asyncio
import json
import tempfile
import threading
import time
import unittest
from concurrent.futures import ThreadPoolExecutor
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from unittest.mock import AsyncMock, patch

from sitelens import db
from sitelens.ai import SCHEMA_VERSION, AIConfig, AIError, generate, load_ai_config
from sitelens.catalog import ENGINE_HASH
from sitelens.explanations import (
    ExplanationBudgetExceeded, ExplanationRetryUnavailable, ExplanationWorkerUnavailable,
    _heartbeat, _recover_interrupted, ai_worker_ready, claim_explanation, find_explanation,
    find_finding_explanation, finding_knowledge, process_explanation, queue_explanation,
)

FINDING = {
    "plugin_id": "10011", "alert_ref": "10011", "engine_lock_hash": ENGINE_HASH,
    "finding_id": "finding-a", "run_id": "run-a",
    "target_url": "https://private.example/protected?token=never-send",
    "evidence": {"cookie": "private-cookie"},
}
FACTS = ["https_cookie_secure_attribute_missing"]
SOURCE = {
    "id": "owasp-cookie-secure-fix", "title": "Cookie Secure Flag", "section": "Solution",
    "role": "remediation", "url": "https://www.zaproxy.org/docs/alerts/10011/",
    "text": "Set the Secure flag on cookies sent over HTTPS.", "collected_at": "2026-11-11T00:00:00Z",
    "sha256": "a" * 64, "license": "Apache-2.0", "revision": "test",
}
SOURCES = {
    source["id"]: source for source in [
        SOURCE,
        dict(SOURCE, id="zap-10011-summary", role="definition"),
        dict(SOURCE, id="owasp-cookie-secure-caution", role="caution"),
        dict(SOURCE, id="wstg-cookie-retest", role="verification"),
    ]
}


class FixtureIndex:
    def __init__(self):
        self.snapshot = "a" * 64
        self.last_binding = None

    def status(self):
        return {"search_ready": bool(self.snapshot), "snapshot": self.snapshot}

    def search(self, query, *, roles, binding):
        self.last_binding = binding
        return {
            "mode": "hybrid", "snapshot": self.snapshot,
            "items": [source for source in SOURCES.values() if source["role"] in roles],
            "binding_found": True, "fact_codes": FACTS,
        }

    def approved_context(self, binding, source_ids, *, snapshot):
        if snapshot != self.snapshot or any(source_id not in SOURCES for source_id in source_ids):
            return None
        return [dict(SOURCES[source_id]) for source_id in source_ids], FACTS


class MockProvider(BaseHTTPRequestHandler):
    def do_POST(self):
        content = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        public_request = json.loads(content["messages"][1]["content"])
        self.server.calls.append((self.path, self.headers["Authorization"], public_request))
        if self.server.response_code != 200:
            self.send_response(self.server.response_code)
            self.send_header("Location", "/must-not-follow")
            self.end_headers()
            return
        answer = {
            "schema_version": SCHEMA_VERSION,
            "rule_id": public_request["rule_id"],
            "variant": public_request["variant"],
            "intent": public_request["intent"],
            "status": "answered",
            "reason_code": None,
            "paragraphs": [{"text": self.server.answer_text, "citation_ids": [self.server.citation]}],
        }
        response = json.dumps({"choices": [{
            "finish_reason": "stop", "message": {"role": "assistant", "content": json.dumps(answer)},
        }]}).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(response)))
        self.end_headers()
        self.wfile.write(response)

    def log_message(self, *args):
        pass


class ExplanationWorkflow(unittest.TestCase):
    def setUp(self):
        directory = self.enterContext(tempfile.TemporaryDirectory())
        self.enterContext(patch.object(db, "DATA", Path(directory)))
        self.enterContext(patch("sitelens.explanations.approved_for_explanation", return_value=True))
        db.initialize()
        self.add_finding("finding-a", "run-a")
        self.add_finding("finding-b", "run-b")
        self.server = self.enterContext(ThreadingHTTPServer(("127.0.0.1", 0), MockProvider))
        self.server.calls = []
        self.server.citation = SOURCE["id"]
        self.server.response_code = 200
        self.server.answer_text = "쿠키에 Secure 속성을 설정합니다."
        thread = threading.Thread(target=self.server.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True)
        thread.start()
        self.addCleanup(thread.join, 3)
        self.addCleanup(self.server.shutdown)
        self.config = AIConfig(
            f"http://127.0.0.1:{self.server.server_port}/v1/chat/completions", "test-model", "test-key",
        )
        self.index = FixtureIndex()

    def add_finding(self, finding_id, run_id):
        stamp = db.now()
        with db.connect(write=True) as conn:
            conn.execute(
                """INSERT OR IGNORE INTO projects(id,url,origin,environment,authorized_at,created_at)
                   VALUES('project','https://private.example','https://private.example','test',?,?)""", (stamp, stamp),
            )
            conn.execute(
                """INSERT INTO runs(id,project_id,state,stage,created_at,coverage)
                   VALUES(?,'project','completed','finished',?,?)""",
                (run_id, stamp, db.encode({"engine": {"lock_sha256": ENGINE_HASH}})),
            )
            conn.execute("INSERT INTO evidence(run_id,entry_index,metadata) VALUES(?,0,'{}')", (run_id,))
            conn.execute(
                """INSERT INTO findings(id,run_id,entry_index,plugin_id,alert_ref,severity,confidence,message_id,parameter_tag)
                   VALUES(?,?,0,'10011','10011','low','medium','1','test')""", (finding_id, run_id),
            )

    def submit(self, finding=FINDING, intent="remediate", **kwargs):
        evidence, facts = finding_knowledge(self.index, finding, intent)
        return queue_explanation(finding, intent, evidence, facts, self.config, **kwargs)

    def process(self):
        return process_explanation(self.config, self.index)

    def test_concurrent_requests_send_once_across_runs_and_only_public_facts(self):
        with ThreadPoolExecutor(max_workers=4) as pool:
            jobs = list(pool.map(lambda _: self.submit(), range(8)))
        other = self.submit(dict(FINDING, finding_id="finding-b", run_id="run-b"))
        self.assertEqual(1, len({job["id"] for job in [*jobs, other]}))
        self.assertEqual(("zap_passive", ENGINE_HASH, "10011", "10011", "v2"), self.index.last_binding)
        self.assertTrue(self.process())
        self.assertFalse(self.process())
        row = find_explanation(jobs[0]["id"])
        self.assertEqual("answered", row["status"])
        self.assertEqual([], row["paragraphs"])
        self.assertEqual([SOURCE["id"]], row["ai_citation_ids"])
        self.assertIn("Secure", row["verified_guidance"][0]["text"])
        self.assertEqual(row, find_finding_explanation("finding-b", "remediate"))

        self.assertEqual(1, len(self.server.calls))
        path, auth, sent = self.server.calls[0]
        self.assertEqual(("/v1/chat/completions", "Bearer test-key"), (path, auth))
        self.assertEqual({
            "schema_version", "rule_id", "variant", "template_version", "intent", "language", "fact_codes", "sources",
        }, set(sent))
        self.assertEqual({"id", "title", "section", "text"}, set(sent["sources"][0]))
        self.assertEqual(set(SOURCES) - {"wstg-cookie-retest"}, {s["id"] for s in sent["sources"]})
        for secret in ("private.example", "never-send", "private-cookie"):
            self.assertNotIn(secret, json.dumps(sent))
        with db.connect() as conn:
            self.assertEqual(["run-a"], [r[0] for r in conn.execute("SELECT run_id FROM explanation_attempts")])

    def test_bad_provider_remediation_does_not_replace_reviewed_guidance(self):
        self.server.answer_text = "쿠키의 Secure 속성을 해제하세요."
        row = self.submit()
        self.assertTrue(self.process())
        result = find_explanation(row["id"])
        self.assertEqual("answered", result["status"])
        self.assertNotIn(self.server.answer_text, json.dumps(result, ensure_ascii=False))
        self.assertIn("Secure 속성을 설정", result["verified_guidance"][0]["text"])

    def test_wrong_variant_version_and_missing_role_do_not_dispatch(self):
        for finding, intent, reason in (
            (dict(FINDING, alert_ref="10011-999"), "remediate", "BINDING_UNSUPPORTED"),
            (dict(FINDING, engine_lock_hash="different"), "remediate", "BINDING_UNSUPPORTED"),
            (dict(FINDING, plugin_id="10055", alert_ref="10055-8"), "remediate", "INSUFFICIENT_EVIDENCE"),
        ):
            with self.subTest(reason=reason):
                row = self.submit(finding, intent)
                self.assertEqual(("abstained", reason, []), (row["status"], row["reason_code"], row["sources"]))
        self.assertFalse(self.process())
        self.assertEqual([], self.server.calls)

    def test_snapshot_revocation_and_tampered_payload_stop_dispatch(self):
        first = self.submit()
        self.index.snapshot = "b" * 64
        self.assertTrue(self.process())
        self.assertEqual("AI_KNOWLEDGE_CHANGED", find_explanation(first["id"])["reason_code"])
        second = self.submit()
        with db.connect(write=True) as conn:
            conn.execute(
                "UPDATE explanations SET request_json=json_set(request_json,'$.target_url','https://synthetic.example') WHERE id=?",
                (second["id"],),
            )
        self.assertTrue(self.process())
        self.assertEqual("AI_INVALID_REQUEST", find_explanation(second["id"])["reason_code"])
        self.assertEqual([], self.server.calls)

    def test_unknown_citation_fails_without_auto_retry_and_explicit_retry_is_bounded(self):
        self.server.citation = "different-rule-citation"
        queued = self.submit()
        self.assertTrue(self.process())
        self.assertFalse(self.process())
        row = self.submit()
        self.assertEqual(queued["id"], row["id"])
        self.assertEqual(("failed", "AI_INVALID_RESPONSE", []), (row["status"], row["reason_code"], row["paragraphs"]))
        self.assertEqual(1, len(self.server.calls))
        self.assertTrue(row['can_retry'])
        with self.assertRaises(ExplanationRetryUnavailable):
            self.submit(retry=True)
        with db.connect(write=True) as conn:
            conn.execute("UPDATE explanations SET updated_at='2000-01-01T00:00:00+00:00' WHERE id=?", (row['id'],))
        self.server.citation = SOURCE['id']
        self.submit(retry=True)
        self.assertTrue(self.process())
        self.assertEqual('answered', find_explanation(row['id'])['status'])
        self.assertEqual(2, len(self.server.calls))

    def test_redirect_is_rejected(self):
        self.server.response_code = 307
        row = self.submit()
        self.assertTrue(self.process())
        result = find_explanation(row["id"])
        self.assertEqual(("failed", "AI_REDIRECT"), (result["status"], result["reason_code"]))
        self.assertEqual(1, len(self.server.calls))

    def test_explicit_safe_retry_after_cooldown_preserves_attempt_history(self):
        self.server.response_code = 429
        row = self.submit()
        self.assertTrue(self.process())
        failed = self.submit()
        self.assertTrue(failed["can_retry"])
        self.assertEqual("AI_RATE_LIMITED", failed["reason_code"])
        with self.assertRaises(ExplanationRetryUnavailable):
            self.submit(retry=True)
        self.assertFalse(self.process())
        self.assertEqual(1, len(self.server.calls))
        with db.connect(write=True) as conn:
            conn.execute("UPDATE explanations SET updated_at='2000-01-01T00:00:00+00:00' WHERE id=?", (row["id"],))
        self.server.response_code = 200
        self.assertEqual(row["id"], self.submit(retry=True)["id"])
        self.assertTrue(self.process())
        self.assertEqual("answered", find_explanation(row["id"])["status"])
        with db.connect() as conn:
            self.assertEqual(["failed", "answered"], [r[0] for r in conn.execute(
                "SELECT status FROM explanation_attempts ORDER BY id",
            )])
        self.assertEqual(2, len(self.server.calls))

    def test_worker_specific_health_and_per_run_budget(self):
        with self.assertRaises(ExplanationWorkerUnavailable):
            self.submit(require_worker=True)
        _heartbeat(self.config)
        first = self.submit(require_worker=True)
        self.assertTrue(self.process())
        with db.connect(write=True) as conn:
            self.assertTrue(ai_worker_ready(conn, self.config))
            stamp = db.now()
            conn.executemany(
                """INSERT INTO explanation_attempts(explanation_id,run_id,status,created_at,updated_at)
                   VALUES(?,'run-a','answered',?,?)""", [(first["id"], stamp, stamp)] * 19,
            )
            conn.execute("UPDATE ai_worker_status SET heartbeat=?", (time.time() - 30,))
        self.assertEqual(first["id"], self.submit(require_worker=True)["id"])
        _heartbeat(self.config)
        with self.assertRaises(ExplanationBudgetExceeded):
            self.submit(intent="retest", require_worker=True)
        allowed = self.submit(dict(FINDING, finding_id="finding-b", run_id="run-b"), intent="retest")
        self.assertEqual("queued", allowed["status"])

    def test_interrupted_running_job_is_never_replayed(self):
        row = self.submit()
        self.assertEqual(row["id"], claim_explanation(self.config)["id"])
        _recover_interrupted()
        self.assertFalse(self.process())
        result = find_explanation(row["id"])
        self.assertEqual(("unknown_outcome", False), (result["status"], result["can_retry"]))
        with self.assertRaises(ExplanationRetryUnavailable):
            self.submit(retry=True)
        self.assertEqual([], self.server.calls)

    def test_https_and_outbound_dto_reject_before_network(self):
        with patch.dict("os.environ", {
            "AI_BASE_URL": "http://provider.example/v1", "AI_API_KEY": "mock", "AI_MODEL_ALIAS": "mock",
        }):
            self.assertIsNone(load_ai_config())
        row = self.submit()
        with db.connect() as conn:
            body = json.loads(conn.execute(
                "SELECT request_json FROM explanations WHERE id=?", (row["id"],),
            ).fetchone()[0])
        with patch("sitelens.ai.httpx.AsyncClient") as client:
            with self.assertRaisesRegex(AIError, "AI_INSECURE_ENDPOINT"):
                asyncio.run(generate(AIConfig("http://provider.example/v1/chat/completions", "m", "k"), body))
            with self.assertRaisesRegex(AIError, "AI_INVALID_REQUEST"):
                asyncio.run(generate(self.config, {**body, "target_url": "https://synthetic.example"}))
            client.assert_not_called()

    def test_http_exception_is_bound_to_one_explicit_base_url(self):
        with patch.dict('os.environ', {'AI_BASE_URL': 'http://provider.example/v1', 'AI_API_KEY': 'mock',
                                       'AI_MODEL_ALIAS': 'mock', 'AI_ALLOW_HTTP_BASE_URL': 'http://other.example/v1'}):
            self.assertIsNone(load_ai_config())
            with patch.dict('os.environ', {'AI_ALLOW_HTTP_BASE_URL': 'http://provider.example/v1'}):
                allowed = load_ai_config()
                self.assertEqual(allowed.endpoint, allowed.approved_http_endpoint)
                self.assertNotIn('api_key=', repr(allowed))
        row = self.submit()
        with db.connect() as conn:
            body = json.loads(conn.execute('SELECT request_json FROM explanations WHERE id=?', (row['id'],)).fetchone()[0])
        wrong = AIConfig('http://other.example/v1/chat/completions', 'mock', 'mock', allowed.approved_http_endpoint)
        with patch('sitelens.ai.httpx.AsyncClient') as client:
            with self.assertRaisesRegex(AIError, 'AI_INSECURE_ENDPOINT'):
                asyncio.run(generate(wrong, body))
            client.assert_not_called()

    def test_connection_failure_is_retryable_but_uncertain_timeout_is_not(self):
        first = self.submit()
        with patch("sitelens.explanations.generate", AsyncMock(side_effect=AIError("AI_CONNECTION_FAILED"))):
            self.assertTrue(self.process())
        self.assertTrue(find_explanation(first["id"])["can_retry"])
        second = self.submit(intent="retest")
        with patch("sitelens.explanations.generate", AsyncMock(side_effect=AIError("AI_TIMEOUT", uncertain=True))):
            self.assertTrue(self.process())
        self.assertEqual("unknown_outcome", find_explanation(second["id"])["status"])
        self.assertFalse(find_explanation(second["id"])["can_retry"])
