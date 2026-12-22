import json
import unittest

import test_har_review
from fixtures import CANARY, HARDENED, har_entry


class Portfolio(unittest.TestCase):
    setUp = test_har_review.HarReview.setUp
    submit = test_har_review.HarReview.submit
    upload = test_har_review.HarReview.upload

    def snapshot(self, key, warnings=2):
        return self.submit([har_entry("/one", HARDENED), har_entry("/two", HARDENED)], key, warnings=warnings)

    def board(self):
        response = self.client.get("/api/v1/review-board")
        self.assertEqual(200, response.status_code, response.text)
        return response.json()

    def test_pair_exports_both_formats_and_protects_notes(self):
        old = self.snapshot("earlier-review")
        new = self.snapshot("later-review", 1)
        run = "/api/v1/runs/"+new["id"]
        for fmt in ["json", "markdown"]:
            response = self.client.post(run+"/reports", json={"format":fmt, "before":old["id"]})
            self.assertEqual(response.status_code, 201, response.text)
            doc = self.client.get(response.json()["download_url"])
            self.assertNotIn(CANARY, doc.text)
            self.assertNotIn("/one", doc.text)
            if fmt == "json":
                pair = doc.json()["comparison"]
                self.assertEqual(old["id"], pair["baseline_run_id"])
                self.assertEqual({"retained":1,"absent":1}, pair["summary"])
                self.assertEqual(2, len(pair["items"]))
                self.assertTrue(pair["items"][0]["path_tag"])
            else:
                self.assertIn("이번에 미관찰 1건", doc.text)
                self.assertIn("다시 관찰 1건", doc.text)
                self.assertIn("GET https://probe.example · 경로 ", doc.text)
                for item in pair["items"]:
                    self.assertIn("경로 " + item["path_tag"], doc.text)
        for invalid in [new["id"], "0"*32, "bad-id"]:
            res = self.client.post(run+"/reports", json={"format":"json","before":invalid})
            self.assertIn(res.status_code, (409, 404, 422))

    def test_history_conflict_and_reappearance(self):
        self.assertFalse(self.board()["trend"])
        snap = self.snapshot("review-board")
        board = self.board()
        self.assertEqual((board["counts"]["open"], board["risks"]["medium"]), (2, 2))
        path = "/api/v1/findings/"+board["items"][0]["finding_id"]+"/triage"
        change = dict(status="resolved", assignee="Reviewer", due="2027-02-01", version=0)
        self.assertEqual(422, self.client.patch(path, json=change).status_code)
        change["note"] = CANARY
        self.assertEqual(200, self.client.patch(path, json=change).status_code)
        self.assertEqual(409, self.client.patch(path, json=change).status_code)
        self.assertEqual(1, self.board()["counts"]["resolved"])
        self.assertEqual(CANARY, self.client.get(path).json()["events"][0]["note"])
        report = self.client.post("/api/v1/runs/"+snap["id"]+"/reports", json={"format":"json"})
        self.assertNotIn(CANARY, self.client.get(report.json()["download_url"]).text)
        self.snapshot("next-observation")
        board = self.board()
        self.assertEqual((1, 1), (board["counts"]["recheck"], board["counts"]["open"]))
        current = self.client.get(path).json()["item"]
        self.assertTrue(current["repeated"])
        change["version"] = current["version"]
        self.assertEqual(409, self.client.patch(path, json=change).status_code)
        self.assertEqual(2, current["occurrences"])

    def test_other_account_cannot_see_or_change_reviews(self):
        from uuid import uuid4
        self.snapshot("visibility-check")
        path = "/api/v1/findings/"+self.board()["items"][0]["finding_id"]+"/triage"
        self.client.delete("/api/v1/session")
        self.assertEqual(401, self.client.get("/api/v1/review-board").status_code)
        payload = {"username":"another.user","password":uuid4().hex}
        self.client.post("/api/v1/signup", json=payload).raise_for_status()
        self.client.post("/api/v1/session", json=payload).raise_for_status()
        self.assertEqual(0, self.board()["total"])
        self.assertEqual(404, self.client.get(path).status_code)
        self.assertEqual(404, self.client.patch(path,json={"version":0,"status":"open"}).status_code)
