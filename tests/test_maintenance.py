import json
import io
import os
import shutil
import sqlite3
import subprocess
import tempfile
import unittest
import zipfile
from contextlib import closing
from datetime import UTC, datetime, timedelta
from pathlib import Path
from unittest.mock import patch

from sitelens import db, maintenance


class Maintenance(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.data = self.root / "data"
        self.data.mkdir()
        with patch.object(db, "DATA", self.data):
            db.initialize()
        self.now = datetime(2026, 11, 11, tzinfo=UTC)
        self.old = (self.now - timedelta(days=60)).isoformat()
        self.recent = (self.now - timedelta(days=1)).isoformat()
        self.password = "temporary-test-password-123"
        self.backup = self.root / "backup.slbackup"
        self.destination = self.root / "restored"
        self.destination.mkdir()
        with self.connection() as connection:
            connection.execute("INSERT INTO projects(id,url,origin,environment,authorized_at,created_at) "
                               "VALUES('project','https://example.test','https://example.test','test',?,?)", (self.old, self.old))

    def connection(self):
        connection = sqlite3.connect(self.data / "sitelens.sqlite3")
        connection.execute("PRAGMA foreign_keys=ON")
        self.addCleanup(connection.close)
        return connection

    def run_row(self, connection, identifier, *, state="completed", stamp=None, baseline=None, plan=None):
        stamp = stamp or self.old
        connection.execute("INSERT INTO runs(id,project_id,state,stage,created_at,finished_at,coverage,baseline_run_id,plan_id) "
                           "VALUES(?,'project',?,'done',?,?, '{}',?,?)",
                           (identifier, state, stamp, stamp if state in maintenance._TERMINAL else None, baseline, plan))

    def explanation(self, connection, identifier, run_id, *, status="answered"):
        connection.execute("INSERT INTO explanations(id,canonical_key,status,intent,request_json,sources_json,created_at,updated_at) "
                           "VALUES(?,?,?,'explain','{}','[]',?,?)", (identifier, identifier, status, self.old, self.old))
        connection.execute("INSERT INTO explanation_attempts(explanation_id,run_id,status,created_at,updated_at) VALUES(?,?,?,?,?)",
                           (identifier, run_id, status, self.old, self.old))

    def test_online_backup_round_trip_open_wal_keys_and_models(self):
        keys = {"operator.key": b"operator-fixture-secret", "queue.key": b"queue-fixture-secret",
                "scan.key": b"scan-fixture-secret", "session.key": b"session-fixture-secret"}
        for name, value in keys.items():
            (self.data / name).write_bytes(value)
        models = self.data / "knowledge" / "models" / "e5"
        models.mkdir(parents=True)
        (models / "model.onnx").write_bytes(b"download-again")
        external = self.root / "external"
        external.mkdir()
        (external / "edge.key").write_bytes(b"edge-fixture-secret")
        (external / "tunnel.token").write_bytes(b"tunnel-fixture-secret")
        (external / "large.log").write_bytes(b"ignored")
        open_database = self.connection()
        with open_database:
            self.run_row(open_database, "wal-committed")
        open_database.execute("BEGIN")
        open_database.execute("SELECT * FROM runs").fetchall()  # Remains open during the backup.
        result = maintenance.backup_data(self.backup, self.password, data_dir=self.data, extra_key_dirs=[external])
        self.assertEqual(1, result["sqlite_snapshots"])
        self.assertEqual(1, result["model_directories_omitted"])
        raw = self.backup.read_bytes()
        self.assertNotIn(b"SQLite format", raw)
        for value in [*keys.values(), b"edge-fixture-secret", b"tunnel-fixture-secret"]:
            self.assertNotIn(value, raw)
        restored = maintenance.restore_data(self.backup, self.password, destination=self.destination)
        self.assertTrue(restored["restored"])
        self.assertEqual(2, restored["external_keys"])
        for name, value in keys.items():
            self.assertEqual(value, (self.destination / name).read_bytes())
        self.assertFalse((self.destination / "knowledge" / "models").exists())
        self.assertEqual(b"edge-fixture-secret", (self.destination / "external-keys" / "0" / "edge.key").read_bytes())
        self.assertFalse(any(self.destination.rglob("*-wal")))
        with closing(sqlite3.connect(self.destination / "sitelens.sqlite3")) as restored_db:
            self.assertEqual("wal-committed", restored_db.execute("SELECT id FROM runs").fetchone()[0])
            self.assertEqual([], restored_db.execute("PRAGMA foreign_key_check").fetchall())
        open_database.rollback()

    def test_backup_ignores_uncommitted_data_and_can_include_models(self):
        models = self.data / "knowledge" / "models"
        models.mkdir(parents=True)
        (models / "model.onnx").write_bytes(b"model-fixture")
        connection = self.connection()
        connection.execute("BEGIN IMMEDIATE")
        self.run_row(connection, "not-committed")
        maintenance.backup_data(self.backup, self.password, data_dir=self.data, include_models=True)
        maintenance.restore_data(self.backup, self.password, destination=self.destination)
        with closing(sqlite3.connect(self.destination / "sitelens.sqlite3")) as restored:
            self.assertEqual(0, restored.execute("SELECT count(*) FROM runs").fetchone()[0])
        self.assertEqual(b"model-fixture", (self.destination / "knowledge" / "models" / "model.onnx").read_bytes())
        connection.rollback()

    def test_wrong_password_tampering_and_nonempty_target_write_nothing(self):
        maintenance.backup_data(self.backup, self.password, data_dir=self.data)
        with self.assertRaises(maintenance.MaintenanceError):
            maintenance.restore_data(self.backup, "wrong-test-password-123", destination=self.destination)
        self.assertEqual([], list(self.destination.iterdir()))
        content = bytearray(self.backup.read_bytes())
        content[len(content) // 2] ^= 1
        self.backup.write_bytes(content)
        with self.assertRaises(maintenance.MaintenanceError):
            maintenance.restore_data(self.backup, self.password, destination=self.destination)
        self.assertEqual([], list(self.destination.iterdir()))
        (self.destination / "existing.txt").write_text("keep")
        with self.assertRaises(maintenance.MaintenanceError):
            maintenance.restore_data(self.backup, self.password, destination=self.destination)
        self.assertEqual("keep", (self.destination / "existing.txt").read_text())

    def test_backup_refuses_overwrite_internal_output_and_short_password(self):
        for output, password in [(self.data / "nested.backup", self.password), (self.backup, "short")]:
            with self.subTest(output=output):
                with self.assertRaises(maintenance.MaintenanceError):
                    maintenance.backup_data(output, password, data_dir=self.data)
        self.backup.write_text("existing-backup")
        with self.assertRaises(maintenance.MaintenanceError):
            maintenance.backup_data(self.backup, self.password, data_dir=self.data)
        self.assertEqual("existing-backup", self.backup.read_text())

    def test_key_rotation_during_snapshot_aborts_without_output(self):
        key = self.data / "queue.key"
        key.write_bytes(b"first-key")
        original = maintenance._snapshot

        def rotate(source, target):
            original(source, target)
            key.write_bytes(b"second-key")

        with patch.object(maintenance, "_snapshot", side_effect=rotate):
            with self.assertRaisesRegex(maintenance.MaintenanceError, "key changed"):
                maintenance.backup_data(self.backup, self.password, data_dir=self.data)
        self.assertFalse(self.backup.exists())

    def test_authenticated_archive_path_traversal_is_rejected(self):
        payload = io.BytesIO()
        with zipfile.ZipFile(payload, "w") as archive:
            archive.writestr("../outside.txt", "must-not-write")
        salt, nonce = os.urandom(16), os.urandom(12)
        header = maintenance._MAGIC + salt + nonce
        encryptor = maintenance.Cipher(maintenance.algorithms.AES(maintenance._key(self.password, salt)),
                                       maintenance.modes.GCM(nonce)).encryptor()
        encryptor.authenticate_additional_data(header)
        self.backup.write_bytes(header + encryptor.update(payload.getvalue()) + encryptor.finalize() + encryptor.tag)
        with self.assertRaisesRegex(maintenance.MaintenanceError, "unsafe file path"):
            maintenance.restore_data(self.backup, self.password, destination=self.destination)
        self.assertFalse((self.root / "outside.txt").exists())
        self.assertEqual([], list(self.destination.iterdir()))

    def test_retention_dry_run_matches_execution_and_preserves_baseline_chain_and_ai(self):
        with self.connection() as connection:
            for identifier in ["delete", "baseline-1", "baseline-2", "active-ai", "shared-ai"]:
                self.run_row(connection, identifier)
            self.run_row(connection, "recent", stamp=self.recent, baseline="baseline-2")
            connection.execute("UPDATE runs SET baseline_run_id='baseline-1' WHERE id='baseline-2'")
            self.run_row(connection, "queued", state="queued")
            self.run_row(connection, "running", state="running")
            self.explanation(connection, "active-explanation", "active-ai", status="running")
            self.explanation(connection, "expired-explanation", "delete")
            self.explanation(connection, "shared-explanation", "shared-ai")
            connection.execute("INSERT INTO explanation_attempts(explanation_id,run_id,status,created_at,updated_at) "
                               "VALUES('shared-explanation','recent','answered',?,?)", (self.recent, self.recent))
            for identifier in ["delete", "recent"]:
                connection.execute("INSERT INTO evidence VALUES(?,0,'{}')", (identifier,))
                connection.execute("INSERT INTO findings(id,run_id,entry_index,plugin_id,alert_ref,severity,confidence,message_id,parameter_tag) "
                                   "VALUES(?,?,0,'rule','alert','low','high','msg','tag')", (identifier + "-finding", identifier))
            connection.execute("INSERT INTO finding_explanations VALUES('delete-finding','explain','expired-explanation')")
            connection.execute("INSERT INTO queued_har VALUES('delete',?)", (b"encrypted",))
            connection.execute("INSERT INTO queued_online VALUES('delete',?)", (b"encrypted",))
            connection.execute("INSERT INTO reports VALUES('report','delete','json','{}',?)", (self.old,))
            connection.execute("INSERT INTO run_events(run_id,sequence,kind,message,created_at) VALUES('delete',1,'done','done',?)", (self.old,))
            connection.execute("INSERT INTO idempotency VALUES('project','key','hash','delete')")
            connection.execute("INSERT INTO cases VALUES('case','delete','input','rule','confirmed',NULL,'comparison','{}')")
            connection.execute("INSERT INTO operator_sessions VALUES('expired',?)", (self.now.timestamp() - 1,))
            connection.execute("INSERT INTO operator_sessions VALUES('valid',?)", (self.now.timestamp() + 60,))
            connection.execute("INSERT INTO users VALUES('member','fixture','hash','member',0,?)", (self.old,))
            connection.execute("INSERT INTO member_sessions VALUES('expired','member',0)")
            connection.execute("INSERT INTO member_sessions VALUES('valid','member',?)", (self.now.timestamp() + 60,))
            connection.execute("INSERT INTO scan_grants VALUES('member','version',0)")
            connection.execute("INSERT INTO login_events(kind,created_at) VALUES('login_success',?)", (self.old,))
            connection.execute("INSERT INTO auth_attempts VALUES('bucket','login',?)", ((self.now - timedelta(days=60)).timestamp(),))
            connection.execute("INSERT INTO audit_events(kind,created_at,run_id) VALUES('old',?,'delete')", (self.old,))
            connection.execute("INSERT INTO audit_events(kind,created_at,run_id) VALUES('active',?,'running')", (self.old,))
        preview = maintenance.retention_cleanup(data_dir=self.data, now=self.now)
        self.assertTrue(preview["dry_run"])
        self.assertEqual(2, preview["eligible_runs"])
        self.assertEqual(3, preview["protected_old_runs"])
        with self.connection() as connection:
            self.assertEqual(8, connection.execute("SELECT count(*) FROM runs").fetchone()[0])
        executed = maintenance.retention_cleanup(data_dir=self.data, now=self.now, dry_run=False)
        self.assertEqual(preview["counts"], executed["counts"])
        self.assertEqual(2, executed["deleted_runs"])
        with self.connection() as connection:
            self.assertEqual({"baseline-1", "baseline-2", "recent", "queued", "running", "active-ai"},
                             {row[0] for row in connection.execute("SELECT id FROM runs")})
            self.assertEqual({"active-explanation", "shared-explanation"},
                             {row[0] for row in connection.execute("SELECT id FROM explanations")})
            self.assertEqual([("valid",)], connection.execute("SELECT verifier FROM operator_sessions").fetchall())
            self.assertEqual([("valid",)], connection.execute("SELECT verifier FROM member_sessions").fetchall())
            self.assertEqual(0, connection.execute("SELECT count(*) FROM scan_grants").fetchone()[0])
            self.assertEqual(1, connection.execute("SELECT count(*) FROM users").fetchone()[0])
            self.assertEqual([("active",)], connection.execute("SELECT kind FROM audit_events").fetchall())
            self.assertEqual([], connection.execute("PRAGMA foreign_key_check").fetchall())

    def test_retention_preserves_live_plan_and_comparison_baselines_and_reference_configuration(self):
        with self.connection() as connection:
            for identifier in ["plan-base", "comparison-base", "expired-plan-base"]:
                self.run_row(connection, identifier)
            self.run_row(connection, "recent", stamp=self.recent)
            connection.execute("INSERT INTO comparisons VALUES('recent','comparison-base','{}')")
            for identifier, baseline, expiry in [("plan", "plan-base", self.now.timestamp() + 100),
                                                   ("expired", "expired-plan-base", self.now.timestamp() - 90 * 86400)]:
                connection.execute("INSERT INTO plans VALUES(?,'project','hash','draft','scan',?,?,'{}','{}',?)",
                                   (identifier, expiry, self.old, baseline))
            connection.execute("INSERT INTO target_actors(id,project_id,label) VALUES('actor','project','A')")
            connection.execute("INSERT INTO test_resources VALUES('resource','project','actor','https://example.test/private','private',?,1)", (b"cipher",))
        result = maintenance.retention_cleanup(data_dir=self.data, now=self.now, dry_run=False)
        self.assertEqual(1, result["deleted_runs"])
        self.assertEqual(1, result["counts"]["plans"])
        with self.connection() as connection:
            self.assertEqual(1, connection.execute("SELECT count(*) FROM target_actors").fetchone()[0])
            self.assertEqual(1, connection.execute("SELECT count(*) FROM test_resources").fetchone()[0])
            self.assertEqual([], connection.execute("PRAGMA foreign_key_check").fetchall())

    def test_retention_protects_recent_and_unfinished_reviews(self):
        with self.connection() as db:
            for identifier, status, stamp in [('expired', 'resolved', self.old),
                                               ('fixed', 'resolved', self.recent),
                                               ('active', 'working', self.old)]:
                self.run_row(db, identifier)
                db.execute("INSERT INTO evidence VALUES(?,0,'{}')", (identifier,))
                db.execute("INSERT INTO findings(id,run_id,entry_index,plugin_id,alert_ref,severity,confidence,message_id,parameter_tag) "
                           "VALUES(?,?,0,'rule','alert','low','high','msg','tag')", (identifier, identifier))
                db.execute("INSERT INTO issue_events(project_id,finding_id,issue_key,status,assignee,note,actor_id,created_at) "
                           "VALUES('project',?,?,?,'','checked','tester',?)", (identifier, identifier, status, stamp))
        plan = maintenance.retention_cleanup(data_dir=self.data, now=self.now)
        result = maintenance.retention_cleanup(data_dir=self.data, now=self.now, dry_run=False)
        self.assertEqual(plan["counts"], result["counts"])
        self.assertEqual(1, result["counts"]["issue_events"])
        with self.connection() as db:
            self.assertEqual({"fixed", "active"}, {row[0] for row in db.execute("SELECT finding_id FROM issue_events")})

    def test_retention_unknown_reference_rolls_back_all_deletions(self):
        with self.connection() as connection:
            self.run_row(connection, "old")
            connection.execute("CREATE TABLE future_table(run_id TEXT REFERENCES runs(id))")
            connection.execute("INSERT INTO future_table VALUES('old')")
            connection.execute("INSERT INTO operator_sessions VALUES('expired',0)")
        with self.assertRaises(sqlite3.IntegrityError):
            maintenance.retention_cleanup(data_dir=self.data, now=self.now, dry_run=False)
        with self.connection() as connection:
            self.assertEqual(1, connection.execute("SELECT count(*) FROM runs").fetchone()[0])
            self.assertEqual(1, connection.execute("SELECT count(*) FROM operator_sessions").fetchone()[0])

    def test_summary_uses_window_and_aggregate_counts(self):
        with self.connection() as connection:
            self.run_row(connection, "old")
            self.run_row(connection, "recent", stamp=self.recent)
            self.run_row(connection, "working", state="running")
        result = maintenance.summarize(data_dir=self.data, now=self.now)
        self.assertEqual(1, result["run_count"])
        self.assertEqual(1, result["active_runs"])
        self.assertNotIn("example.test", json.dumps(result))
        self.assertNotIn("password", json.dumps(result))
