"""Regression tests using isolated SQLite and synthetic engine results only."""
import json
import unittest
from contextlib import contextmanager
from unittest.mock import patch

import test_workflow
from fixtures import CANARY, HARDENED, ORIGIN, encode_har, har_entry


class HarReview(unittest.TestCase):
    setUp = test_workflow.Workflow.setUp
    upload = test_workflow.Workflow.upload

    def submit(self, entries, key, *, metadata=None, warnings=0):
        from sitelens import api, worker
        worker.update_heartbeat(True)
        body = json.loads(encode_har(entries))
        if metadata is not None:
            body["log"]["_sitelens"] = metadata
        response = self.upload(json.dumps(body).encode(), key)
        self.assertEqual(202, response.status_code, response.text)
        rid = response.json()["id"]

        class Offline:
            def scan(self, prepare, expected, stage):
                for step in ("importing", "scanning", "collecting"):
                    stage(step)
                return [(i, "10020", "10020-1", "medium", "medium", str(i), "", None)
                        for i in sorted(expected)[:warnings]], {"imported": len(expected)}

        @contextmanager
        def factory(image, guard):
            yield Offline(), lambda data: None

        run_id, ciphertext = worker.claim()
        self.assertEqual(rid, run_id)
        raw = api.app.state.cipher.decrypt(ciphertext)
        worker.execute_run(rid, raw, "synthetic", container_factory=factory)
        result = self.client.get("/api/v1/runs/" + rid)
        self.assertEqual(200, result.status_code)
        return result.json()

    def test_registration_session_and_labels(self):
        for url in ("http://127.0.0.1:5173/start", "http://[::1]:5173/start"):
            result = self.client.post("/api/v1/projects", json={
                "url": url, "alias": "local", "confirm_authorized": True, "environment": "unknown"})
            self.assertEqual(result.status_code, 201)
            self.assertEqual(result.json()["url"], url)
            path = "/api/v1/projects/" + result.json()["id"]
            updated = self.client.patch(path + "/label", json={"alias": "  new  ", "archived": True}).json()
            self.assertIs(updated["archived"], True)
            self.assertEqual(updated["alias"], "new")
            self.assertEqual(self.client.get(path).json()["environment"], "unknown")
        self.assertGreater(self.client.get("/api/v1/session").json()["session_expires_at"], 0)

    def test_original_indices_and_report(self):
        endpoints = [ORIGIN, "http://localhost:8000"]
        meta = dict(total=5, indices=[2, 5], origins=endpoints, confirmed=True, exact=False, invalid=1,
                    original_sha256="a"*64, note=CANARY)
        result = self.submit([har_entry("/order", HARDENED), har_entry(endpoints[1]+"/api", HARDENED)],
                             "origins-allowed", metadata=meta, warnings=2)
        self.assertEqual(result["state"], "partial")
        c = result["coverage"]
        self.assertEqual(c["origin_counts"], dict.fromkeys(endpoints, 1))
        self.assertEqual((c["out_of_scope"], c["invalid"], c["note"]), (2, 1, CANARY))
        path = "/api/v1/runs/" + result["id"]
        page = self.client.get(path+"/findings?limit=1").json()
        self.assertEqual(page["items"][0]["entry_index"], 2)
        last = self.client.get(path+"/findings?cursor="+page["next_cursor"]).json()
        self.assertEqual(last["items"][0]["entry_index"], 5)
        self.assertIsNone(last["next_cursor"])
        for fmt in ("json", "markdown"):
            response = self.client.post(path + "/reports", json={"format": fmt})
            doc = self.client.get(response.json()["download_url"])
            self.assertNotIn(CANARY, doc.text)
            self.assertIn("INCOMPLETE_COVERAGE", doc.text)
            if fmt == "markdown":
                self.assertIn("먼저 확인할 항목", doc.text)

    def test_reject_invalid_selection(self):
        from sitelens import worker
        worker.update_heartbeat(True)
        body = json.loads(encode_har([har_entry("/a", HARDENED), har_entry("/b", HARDENED)]))
        choice = dict(indices=[1, 3], total=4, origins=[ORIGIN], confirmed=False, exact=False, invalid=0,
                      original_sha256="0"*64)
        for i, edits in enumerate([dict(indices=[2, 1]), dict(indices=[1, 1]), dict(exact=True),
                                   dict(indices=[True, 3]), dict(origins=["http://localhost:8000"], confirmed=True),
                                   dict(origins=[ORIGIN, "http://localhost:8000"]), dict(original_sha256="file"),
                                   dict(invalid=3), dict(total=2001)]):
            body["log"]["_sitelens"] = {**choice, **edits}
            self.assertEqual(422, self.upload(json.dumps(body).encode(), "invalid-key-"+str(i)).status_code)

    def test_recheck_and_ambiguous_evidence(self):
        old = self.submit([har_entry(s, HARDENED) for s in ["/a", "/b", "/c?q=1", "/d", "/d"]],
                          "first-review", warnings=5)
        new = self.submit([har_entry(s, HARDENED) for s in ["/a", "/c?q=2", "/d"]], "next-review")
        response = self.client.get("/api/v1/runs/" + new["id"] + "/har-comparison?before=" + old["id"])
        self.assertEqual(200, response.status_code, response.text)
        self.assertEqual(response.json()["summary"], {"absent": 1, "uncertain": 3})
        listing = self.client.get("/api/v1/projects/" + self.project["id"] + "/runs?before_har=" + new["id"])
        self.assertEqual([old["id"]], [r["id"] for r in listing.json()])
        self.assertEqual(409, self.client.get("/api/v1/runs/"+old["id"]+"/har-comparison?before="+new["id"]).status_code)

    def test_failed_save_rolls_back(self):
        from sitelens import worker
        with patch.object(worker, "uuid4", side_effect=RuntimeError("fixture failure")):
            result = self.submit([har_entry("/start", HARDENED)], "write-error", warnings=1)
        self.assertEqual((result["state"], result["reason_code"], result["stage"]),
                         ("failed", "RESULT_WRITE_FAILED", "finished"))
        self.assertFalse(self.client.get("/api/v1/runs/"+result["id"]+"/findings").json()["items"])

    def test_sample_identity_and_edited_content(self):
        from sitelens import worker
        from hashlib import sha256
        worker.update_heartbeat(True)
        example = self.client.post("/api/v1/examples/project", json={}).json()
        example = self.client.get("/api/v1/projects/" + example["id"]).json()
        self.upload_url = "/api/v1/projects/" + example["id"] + "/har-import"
        raw = self.client.get("/api/v1/examples/sample.har").content
        data = json.loads(raw)
        entries = data["log"]["entries"]
        meta = dict(total=len(entries), origins=[example["origin"]], indices=[1], invalid=0, exact=False,
                    confirmed=False, original_sha256=sha256(raw).hexdigest())
        first = self.submit(entries[:1], "sample-original", metadata=meta)
        self.assertEqual(first["coverage"]["sample_kind"], "built_in")
        entries[0]["comment"] = "edited"
        second = self.submit(entries[:1], "sample-changed", metadata=meta)
        self.assertEqual(second["coverage"]["sample_kind"], "example_upload")
        for run in (first, second):
            path = "/api/v1/runs/" + run["id"]
            doc = self.client.post(path + "/reports", json={"format": "json"}).json()
            saved = self.client.get(doc["download_url"]).json()
            self.assertEqual(run["coverage"]["sample_kind"], saved["coverage"]["sample_kind"])

    def test_retained_new_and_omitted_origin(self):
        other = "http://localhost:8000"
        meta = dict(indices=[1, 2, 3], total=3, origins=[ORIGIN, other], confirmed=True,
                    original_sha256="b"*64, invalid=0, exact=False)
        previous = self.submit([har_entry("/a", HARDENED), har_entry(other+"/a", HARDENED),
                                har_entry("/b", HARDENED)], "first-capture", metadata=meta, warnings=2)
        current = self.submit([har_entry("/a", HARDENED), har_entry("/b", HARDENED)],
                              "next-capture", warnings=2)
        path = "/api/v1/runs/" + current["id"] + "/har-comparison?before=" + previous["id"]
        result = self.client.get(path).json()
        self.assertEqual(result["summary"], {"new": 1, "retained": 1, "uncertain": 1})
        self.assertEqual(result["missing"], 1)
        self.assertEqual(next(i["status"] for i in result["items"] if i["origin"] == other), "uncertain")
        self.assertNotIn(CANARY, json.dumps(result))

    def test_cookie_missing_and_different_types_are_uncertain(self):
        from sitelens.har_review import _reason
        item = dict(method="GET", status=200, body_complete=True,
                    response_headers={"content-type": {"values": ["text/html"]}})
        self.assertIsNotNone(_reason([item], [item], "10011", True, True))
        self.assertIsNotNone(_reason([item], [dict(item, response_headers={})], "10020", True, True))
        self.assertIsNotNone(_reason([item], [item], "10020", False, True))
        self.assertIsNotNone(_reason([item], [item], "10020", True, False))
        self.assertIsNotNone(_reason([item], [dict(item, status=404)], "10020", True, True))
        self.assertIsNone(_reason([item], [item], "10020", True, True))
