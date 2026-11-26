import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from fastapi.testclient import TestClient

from fixtures import CANARY, HARDENED, ORIGIN, encode_har, har_entry


class Workflow(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.env = patch.dict(os.environ, {"SITELENS_DATA": self.temp.name, "SITELENS_PUBLIC_ORIGIN": ""})
        self.env.start()
        self.addCleanup(self.env.stop)
        from sitelens import db, settings, worker
        for module in (db, settings, worker):
            self.enterContext(patch.object(module, "DATA", Path(self.temp.name)))
        from sitelens.api import app

        self.client = self.enterContext(TestClient(app, base_url="http://127.0.0.1"))
        self.assertEqual(401, self.client.get("/api/v1/projects").status_code)
        self.assertEqual(204, self.client.post("/api/v1/session", json={"key": settings.local_secret("operator.key")}).status_code)
        self.project = self.client.post("/api/v1/projects", json={
            "url": ORIGIN, "environment": "test", "confirm_authorized": True,
        }).json()
        self.upload_url = "/api/v1/projects/" + self.project["id"] + "/har-import"
        entry = har_entry("/" + CANARY + "?x=" + CANARY, HARDENED)
        entry["request"]["headers"].append({"name": ":path", "value": "/" + CANARY})
        self.raw = encode_har([entry])

    def upload(self, body=None, key="workflow-key"):
        return self.client.post(self.upload_url, content=self.raw if body is None else body,
                                headers={"Content-Type": "application/json", "Idempotency-Key": key})

    def test_gate_authorization_and_origin(self):
        self.assertEqual(503, self.upload().status_code)
        self.assertEqual(403, self.client.post("/api/v1/projects", headers={"Origin": "https://external.example"},
                                              json={}).status_code)
        for authorization, status in [(False, 403), ("true", 422), (1, 422)]:
            response = self.client.post("/api/v1/projects", json={
                "url": ORIGIN, "environment": "test", "confirm_authorized": authorization,
            })
            self.assertEqual(status, response.status_code)

    def test_tunnel_origin_and_session_cookie(self):
        from sitelens.api import COOKIE, app
        from sitelens.settings import local_secret

        origin = "https://site.deploy.example"
        hostname = "site.deploy.example"
        path = "/api/v1/session"
        credentials = {"key": local_secret("operator.key")}
        with patch.dict(os.environ, {"SITELENS_PUBLIC_ORIGIN": origin}), \
                TestClient(app, base_url=f"http://{hostname}") as tunnel:
            response = tunnel.get("/api/v1/projects")
            self.assertEqual(401, response.status_code)

            for host in ("other.example", hostname + ":443", hostname + ".",
                         hostname + "@localhost", "localhost:99999", "localhost:no", "localhost,other.example"):
                with self.subTest(host=host):
                    response = tunnel.get("/api/v1/projects", headers={"Host": host})
                    self.assertEqual(400, response.status_code)

            for supplied in (None, "http://" + hostname, "https://other.example", "null"):
                with self.subTest(origin=supplied):
                    headers = {"X-Forwarded-Proto": "https", "X-Forwarded-Host": hostname}
                    if supplied is not None:
                        headers["Origin"] = supplied
                    response = tunnel.post(path, json=credentials, headers=headers)
                    self.assertEqual(403, response.status_code)
            response = tunnel.post(path, json=credentials, headers=[("Origin", origin), ("Origin", origin)])
            self.assertEqual(403, response.status_code)
            response = tunnel.post(path, json=credentials, headers=[("Host", hostname), ("Host", hostname),
                                                                     ("Origin", origin)])
            self.assertEqual(400, response.status_code)

            # The tunnel's origin hop is HTTP. Browser TLS still requires a Secure cookie.
            response = tunnel.post(path, json=credentials, headers={"Origin": origin})
            self.assertEqual(403, response.status_code)  # Bootstrap key is local-only.
            member = {'username': 'tunnel-user', 'password': 'A-valid-test-password-123'}
            self.assertEqual(201, tunnel.post('/api/v1/signup', json=member, headers={'Origin': origin}).status_code)
            response = tunnel.post(path, json=member, headers={"Origin": origin})
            self.assertEqual(204, response.status_code)
            self.assertIn("secure", response.headers["set-cookie"].lower())
            token = tunnel.cookies[COOKIE]
            response = tunnel.delete(path, headers={"Origin": origin, "Cookie": f"{COOKIE}={token}"})
            self.assertEqual(204, response.status_code)
            self.assertIn("secure", response.headers["set-cookie"].lower())

            for local_host in ("localhost:5173", "127.0.0.1:8000", "[::1]:8000"):
                with self.subTest(host=local_host):
                    local_origin = f"http://{local_host}"
                    response = tunnel.post(path, json=credentials, headers={"Host": local_host, "Origin": local_origin,
                                                                              "X-Forwarded-Proto": "https",
                                                                              "X-Forwarded-Host": hostname})
                    self.assertEqual(204, response.status_code)
                    self.assertNotIn("secure", response.headers["set-cookie"].lower())

    def test_public_origin_configuration_rejects_invalid_authorities(self):
        from sitelens.api import app

        for origin in ("http://site.example", "https://localhost", "https://127.0.0.1",
                       "https://foo.localhost", "https://[::1]", "https://site.example/",
                       "https://site.example:443", "https://user@site.example", "https://*.example",
                       "https://site.example?next=a", "https://site.example#section",
                       "https://site.example.", "https://site.example\t"):
            with self.subTest(origin=origin), patch.dict(os.environ, {"SITELENS_PUBLIC_ORIGIN": origin}), \
                    self.assertRaisesRegex(RuntimeError, "SITELENS_PUBLIC_ORIGIN"):
                with TestClient(app):
                    pass

    def test_encrypted_queue_idempotency_and_cancel(self):
        from sitelens.db import connect
        from sitelens.worker import update_heartbeat

        update_heartbeat(True)
        first = self.upload()
        self.assertEqual(202, first.status_code)
        run = first.json()
        self.assertEqual(run, self.upload().json())
        self.assertEqual(409, self.upload(self.raw + b" ").status_code)
        with connect() as db:
            queued = db.execute("SELECT ciphertext FROM queued_har").fetchone()[0]
            self.assertNotIn(CANARY.encode(), queued)
            metadata = db.execute("SELECT metadata FROM evidence").fetchone()[0]
            self.assertNotIn(CANARY, metadata)
        cancelled = self.client.post(f"/api/v1/runs/{run['id']}/cancel").json()
        self.assertEqual("cancelled", cancelled["state"])
        history = self.client.get("/api/v1/activity/runs").json()
        self.assertFalse(history["has_more"])
        self.assertEqual((run["id"], ORIGIN, "cancelled", 0),
                         tuple(history["items"][0][field] for field in ("id", "origin", "state", "finding_count")))
        with connect() as db:
            self.assertEqual(0, db.execute("SELECT COUNT(*) FROM queued_har").fetchone()[0])
        update_heartbeat(False)
        self.assertEqual(run, self.upload().json())

    def test_operator_session_audit_and_rotation(self):
        from sitelens.api import COOKIE
        from sitelens.db import connect
        from sitelens.settings import local_secret, rotate_operator_key

        auth_path = "/api/v1/session"
        log_path = "/api/v1/activity/logins"
        original_key = local_secret("operator.key")
        token = self.client.cookies[COOKIE]
        self.assertEqual(401, self.client.post(auth_path, json={"key": CANARY}).status_code)
        with connect() as db:
            dump = "\n".join(db.iterdump())
        for private_value in (token, original_key, CANARY):
            self.assertNotIn(private_value, dump)

        self.assertEqual(204, self.client.delete(auth_path).status_code)
        self.assertEqual(401, self.client.get(log_path, headers={"Cookie": f"{COOKIE}={token}"}).status_code)
        self.assertEqual(401, self.client.get("/api/v1/activity/runs").status_code)
        self.assertEqual(204, self.client.post(auth_path, json={"key": original_key}).status_code)
        history = self.client.get(log_path + "?limit=2").json()
        self.assertTrue(history["has_more"])
        self.assertEqual(["login_success", "logout"], [event["kind"] for event in history["items"]])
        self.assertEqual("login_failure", self.client.get(log_path + "?limit=1&offset=2").json()["items"][0]["kind"])

        with connect(write=True) as db:
            db.execute("UPDATE operator_sessions SET expires_at=0")
        self.assertEqual(401, self.client.get(log_path).status_code)
        self.assertEqual(204, self.client.post(auth_path, json={"key": original_key}).status_code)
        queue_key = local_secret("queue.key")
        rotate_operator_key()
        self.assertEqual(401, self.client.get(log_path).status_code)
        self.assertEqual(401, self.client.post(auth_path, json={"key": original_key}).status_code)
        self.assertEqual(204, self.client.post(auth_path, json={"key": local_secret("operator.key")}).status_code)
        self.assertEqual(queue_key, local_secret("queue.key"))

    def test_har_validation_and_coverage(self):
        from sitelens.worker import update_heartbeat

        update_heartbeat(True)
        self.assertEqual(413, self.upload(b" " * (25 * 1024**2 + 1)).status_code)
        self.assertEqual(422, self.upload(b'{"log":null}').status_code)
        entry = har_entry("/missing-body", HARDENED)
        del entry["response"]["content"]["text"]
        wrong_origin = har_entry("https://external.example/", HARDENED)
        accepted = self.upload(encode_har([entry, wrong_origin, {"request": {}}])).json()
        coverage = self.client.get(f"/api/v1/runs/{accepted['id']}").json()["coverage"]
        self.assertEqual((3, 1, 1, 1, 1), tuple(coverage[key] for key in
                                              ("total", "included", "out_of_scope", "invalid", "missing_body")))
