"""SiteLens 로컬 검토용 테스트. 프로젝트 루트를 인자로 주거나 그 폴더에서 실행하세요.
기존 데이터와 분리된 임시 폴더를 사용합니다. 외부 요청이나 실제 분석기 실행은 없습니다.
"""
import json
import os
import sys
import tempfile
import unittest
from contextlib import contextmanager
from pathlib import Path


def main():
    root = Path(sys.argv[1] if len(sys.argv) > 1 else ".").resolve()
    if not (root / "backend/sitelens/worker.py").is_file():
        raise SystemExit("SiteLens 프로젝트 루트 경로를 지정하세요.")
    sys.path.insert(0, str(root / "backend"))
    sys.dont_write_bytecode = True
    with tempfile.TemporaryDirectory(prefix="sitelens-review-") as tmp:
        os.environ.update(SITELENS_DATA=tmp, SITELENS_KNOWLEDGE_DIR=str(Path(tmp)/"knowledge"),
                          AI_API_KEY="", AI_BASE_URL="", AI_MODEL_ALIAS="", NVD_API_KEY="",
                          SITELENS_PUBLIC_ORIGIN="")
        from fastapi.testclient import TestClient
        from sitelens import api, worker, settings
        if settings.DATA != Path(tmp).resolve() or settings.ROOT != root:
            raise SystemExit("검토용 임시 경로를 확인할 수 없어 종료합니다.")

        def entry(url, complete=True):
            return {"startedDateTime": "2026-12-22T00:00:00Z",
                    "request": {"url": url, "method": "GET", "httpVersion": "HTTP/1.1", "headers": []},
                    "response": {"status": 200, "httpVersion": "HTTP/1.1", "headers": [],
                                 "content": {"size": 2, "text": "ok"} if complete else {"size": 2}}}

        class Review(unittest.TestCase):
            def setUp(self):
                self.client = self.enterContext(TestClient(api.app, base_url="http://127.0.0.1"))
                login = self.client.post("/api/v1/session", json={"key": settings.local_secret("operator.key")})
                self.assertEqual(login.status_code, 204)
                self.origin = "http://localhost:5173"
                project = self.client.post("/api/v1/projects", json={
                    "url": self.origin + "/start", "environment": "test", "confirm_authorized": True})
                self.assertIn(project.status_code, (200, 201))
                self.url = "/api/v1/projects/" + project.json()["id"] + "/har-import"
                self.addCleanup(worker.recover_interrupted)
                worker.update_heartbeat(True)

            def submit(self, entries=None):
                items = entries or [entry(self.origin + "/start")]
                self.body = {"log": {"version": "1.2", "entries": items}}
                response = self.upload()
                self.assertEqual(response.status_code, 202)
                self.rid = response.json()["id"]
                self.path = "/api/v1/runs/" + self.rid

            def upload(self):
                return self.client.post(self.url, json=self.body, headers={"Idempotency-Key": self._testMethodName})

            def result(self):
                return self.client.get(self.path).json()

            def report(self):
                link = self.client.post(self.path + "/reports", json={"format": "json"}).json()
                return self.client.get(link["download_url"]).json()

            def execute(self, count=0):
                class Offline:
                    def scan(self, stage_har, expected, stage):
                        for name in ("importing", "scanning", "collecting"):
                            stage(name)
                        rows = [(i, "10020", "10020-1", "medium", "medium", str(i), "", None)
                                for i in sorted(expected)[:count]]
                        return rows, {"imported": len(expected), "import_error": False,
                                      "unlinked_alerts": 0, "pagination_incomplete": False}

                @contextmanager
                def factory(image, guard):
                    yield Offline(), lambda data: None

                rid, ciphertext = worker.claim()
                self.assertEqual(rid, self.rid)
                raw = api.app.state.cipher.decrypt(ciphertext)
                try:
                    worker.execute_run(rid, raw, "offline-fixture", container_factory=factory)
                except Exception:
                    print("Persisted state after exception =", self.result()["state"])
                    raise

            def test_01_zero_findings(self):
                self.submit()
                self.execute()
                self.assertEqual((self.result()["state"], self.result()["finding_count"]), ("completed", 0))

            def test_02_save_one_finding(self):
                self.submit()
                self.execute(1)
                self.assertEqual(self.result()["finding_count"], 1)
                self.assertEqual(self.report()["findings"][0]["evidence_entry_index"], 1)

            def test_03_save_and_read_31_findings(self):
                self.submit([entry(self.origin + "/start/" + str(n)) for n in range(31)])
                self.execute(31)
                groups = self.client.get(self.path + "/finding-groups").json()
                self.assertEqual(groups[0]["count"], 31)
                self.assertEqual(len(self.report()["findings"]), 31)

            def test_04_partial_reason_preserved(self):
                self.submit([entry(self.origin + "/start", False)])
                self.execute()
                self.assertEqual(self.result()["state"], "partial")
                self.assertEqual(self.result()["reason_code"], "INCOMPLETE_COVERAGE")
                self.assertEqual(self.report()["run"]["reason_code"], self.result()["reason_code"])

            def test_05_replay_preserves_original_receipt_and_does_not_restart(self):
                self.submit()
                self.client.post(self.path + "/cancel").raise_for_status()
                repeated = self.upload().json()
                self.assertEqual(repeated["id"], self.rid)
                self.assertEqual(repeated["state"], "queued")
                self.assertEqual(self.result()["state"], "cancelled")

            def test_06_cancelled_timeline(self):
                self.submit()
                self.client.post(self.path + "/cancel").raise_for_status()
                kinds = [e["kind"] for e in self.report()["events"]]
                self.assertIn("queued", kinds)
                self.assertIn("cancelled", kinds)

            def test_07_single_origin_boundary(self):
                self.submit([entry(self.origin + "/start"), entry("http://localhost:8000/api"),
                             entry("http://127.0.0.1:5173/")])
                c = self.result()["coverage"]
                self.assertEqual((c["total"], c["included"], c["out_of_scope"]), (3, 1, 2))
                self.client.post(self.path + "/cancel").raise_for_status()

            def test_08_import_stages_in_report(self):
                self.submit()
                self.execute()
                kinds = [e["kind"] for e in self.report()["events"]]
                self.assertIn("importing", kinds)
                self.assertIn("scanning", kinds)

        result = unittest.TextTestRunner(verbosity=2).run(unittest.defaultTestLoader.loadTestsFromTestCase(Review))
        return 0 if result.wasSuccessful() else 1


if __name__ == "__main__":
    raise SystemExit(main())
