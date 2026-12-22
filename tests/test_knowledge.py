import json
import sqlite3
import tempfile
import unittest
from contextlib import closing
from pathlib import Path
from unittest.mock import patch

from sitelens.catalog import ENGINE_HASH
from sitelens.knowledge import KnowledgeStore, _active_index, build_index
from sitelens.sources import MANIFEST, approved_for_explanation

OFFICIAL_SOURCE = {
    "id": "zap-10011-summary",
    "title": "Cookie Without Secure Flag",
    "section": "Summary",
    "url": "https://www.zaproxy.org/docs/alerts/10011/",
    "text": "A cookie has been set without the secure flag, which means that the cookie can be accessed via unencrypted connections.",
    "role": "definition",
    "stance": "normative",
    "license": "MIT",
    "collected_at": "2026-11-11T00:00:00+00:00",
}


def source_fixture():
    manifest = json.loads(MANIFEST.read_bytes())
    return dict(OFFICIAL_SOURCE, revision=manifest["repositories"]["zap"]["revision"], sha256=manifest["zap_alerts"]["10011"])


FACT_CODES = ["https_cookie_secure_attribute_missing"]
BINDING = ("zap_passive", ENGINE_HASH, "10011", "10011", "v2")


def corpus(source):
    return {
        "sources": [source],
        "bindings": [{
            **dict(zip(("detector_kind", "engine_lock_hash", "rule_id", "variant", "template_version"), BINDING)),
            "source_ids": [source["id"]], "fact_codes": FACT_CODES,
        }],
    }


class KnowledgePublication(unittest.TestCase):
    def setUp(self):
        self.directory = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.enterContext(patch.dict("os.environ", {"KNOWLEDGE_SNAPSHOT_ID": ""}))
        self.index = self.directory / "index.sqlite3"
        self.model = self.directory / "no-model-needed"
        self.store = KnowledgeStore(self.index, self.model)
        self.source = source_fixture()

    def build(self, source):
        return build_index(self.index, self.model, corpus(source), lexical_only=True)

    def test_same_semantic_snapshot_despite_collected_time(self):
        first = self.build(self.source)
        first_artifact, _ = _active_index(self.index)
        second = self.build(dict(self.source, collected_at="2026-11-11T00:00:01+00:00"))
        second_artifact, _ = _active_index(self.index)
        self.assertEqual(first["snapshot"], second["snapshot"])
        self.assertNotEqual(first_artifact, second_artifact)
        self.assertEqual(first["snapshot"], self.store.status()["snapshot"])
        self.assertEqual(int(second_artifact.stat().st_mtime), self.store.status()["indexed_at"])

    def test_unbound_search_requires_bilingual_topic_support(self):
        self.build(self.source)
        for query in ('파스타 만드는 방법', 'how do I cook pasta', '오늘 서울 날씨'):
            self.assertEqual([], self.store.search(query)['items'])
        for query in ('쿠키 보안 플래그 누락', 'secure cookie'):
            self.assertEqual([self.source['id']], [s['id'] for s in self.store.search(query)['items']])
        # Exact rule bindings keep their approved context irrespective of phrasing.
        self.assertTrue(self.store.search('secure', binding=BINDING)['binding_found'])

    def test_browser_public_request_ids_are_exactly_allowlisted(self):
        from pydantic import ValidationError
        from sitelens.ai import PublicRequest
        common = dict(schema_version='sitelens.explanation.v1', template_version='v2', intent='explain', language='ko',
                      fact_codes=['limited_read_only_reflected_xss_check'], sources=[
                          dict(id='reviewed', title='Reviewed', section='Summary', text='General public guidance')])
        for rule in ('SL-XSS-READ-01', 'SL-AUTHZ-READ-01'):
            self.assertEqual(rule, PublicRequest(rule_id=rule, variant=rule, **common).rule_id)
        for rule, variant in [('SL-XSS-READ-02','SL-XSS-READ-02'), ('SL-XSS-READ-01','SL-AUTHZ-READ-01'),
                              ('SL-CODE-OBS-01','SL-CODE-OBS-01')]:
            with self.assertRaises(ValidationError):
                PublicRequest(rule_id=rule, variant=variant, **common)

    def test_live_reader_keeps_previous_version_while_new_snapshot_publishes(self):
        old = self.build(self.source)
        with self.store._open() as (old_reader, _):
            new_source = dict(self.source, text="Synthetic replacement note.")
            new = self.build(new_source)
            self.assertNotEqual(old["snapshot"], new["snapshot"])
            self.assertEqual(self.source["text"], old_reader.execute("SELECT text FROM kb_chunks").fetchone()[0])
            self.assertEqual(new["snapshot"], self.store.status()["snapshot"])
            self.assertIsNone(self.store.approved_context(BINDING, [self.source["id"]], snapshot=old["snapshot"]))
            sources, facts = self.store.approved_context(BINDING, [self.source["id"]], snapshot=new["snapshot"])
            self.assertEqual("Synthetic replacement note.", sources[0]["text"])
            self.assertFalse(approved_for_explanation("10011", sources, facts))

    def test_invalid_publication_and_tampered_artifact_fail_closed(self):
        self.build(self.source)
        active, _ = _active_index(self.index)
        with closing(sqlite3.connect(active)) as conn, conn:
            conn.execute("UPDATE kb_chunks SET text='synthetic altered source'")
        self.assertFalse(self.store.status()["search_ready"])
        self.assertEqual([], self.store.search("secure")["items"])
        self.index.with_suffix(".current").write_bytes(b"../external.sqlite3\n")
        self.assertFalse(self.store.status()["search_ready"])

    def test_outbound_approval_uses_code_pinned_source_hash_and_exact_variant(self):
        self.assertTrue(approved_for_explanation("10011", [self.source], FACT_CODES))
        self.assertFalse(approved_for_explanation("10010", [self.source], FACT_CODES))
        self.assertFalse(approved_for_explanation("10011", [dict(self.source, text="Set HttpOnly.")], FACT_CODES))
        self.assertFalse(approved_for_explanation("10011", [self.source], ["different_fact_code"]))
