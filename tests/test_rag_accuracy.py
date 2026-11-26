"""Offline retrieval contracts; no model downloads or external AI calls."""
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from sitelens.embeddings import EmbeddingUnavailable, MODEL_FINGERPRINT
from sitelens.knowledge import KnowledgeStore, build_index


ENGINE = 'a' * 64


def source(identifier, title, role='definition', stance='normative'):
    return dict(id=identifier, title=title, section='Guidance',
                url=f'https://example.org/{identifier}', text=f'Reviewed {identifier} guidance.',
                role=role, stance=stance, collected_at='2026-11-13T00:00:00Z',
                sha256='b' * 64, license='MIT', revision='test-revision')


def binding(rule, identifiers, variant=None):
    return dict(detector_kind='zap_passive', engine_lock_hash=ENGINE,
                rule_id=rule, variant=variant or rule, template_version='v2',
                source_ids=identifiers, fact_codes=['reviewed_fact'])


class AccuracyFirstRetrieval(unittest.TestCase):
    def setUp(self):
        self.directory = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.enterContext(patch.dict('os.environ', {'KNOWLEDGE_SNAPSHOT_ID': ''}))
        self.store = KnowledgeStore(self.directory/'index.sqlite3', self.directory/'no-model')
        self.sources = [
            source('http-definition', 'Cookie HttpOnly'),
            source('http-fix', 'Cookie HttpOnly', 'remediation'),
            source('http-retest', 'Repeat the approved observation', 'verification'),
            source('http-caution', 'Limits of the observation', 'caution', 'caution'),
            source('http-counterexample', 'Cookie HttpOnly', 'remediation', 'counterexample'),
            source('secure-definition', 'Cookie Secure'),
        ]
        self.build(self.sources, [binding('10010', [s['id'] for s in self.sources[:5]]),
                                  binding('10011', ['secure-definition'])])

    def build(self, sources, bindings):
        build_index(self.store.path, self.store.model_dir,
                    {'sources': sources, 'bindings': bindings}, lexical_only=True)

    def test_topic_expands_to_reviewed_intent_passage_not_other_cookie_rule(self):
        result = self.store.search('쿠키 HttpOnly 확인 방법')
        ids = [item['id'] for item in result['items']]
        self.assertEqual('http-retest', ids[0])
        self.assertNotIn('secure-definition', ids)
        self.assertNotIn('http-counterexample', ids)
        self.assertFalse(result['binding_found'])
        self.assertEqual([], result['fact_codes'])

    def test_intent_reranking_and_explicit_role_override(self):
        for query, expected in [('HttpOnly fix', 'http-fix'),
                                ('HttpOnly 주의사항', 'http-caution'),
                                ('HttpOnly what is it', 'http-definition')]:
            self.assertEqual(expected, self.store.search(query)['items'][0]['id'])
        result = self.store.search('HttpOnly 수정 방법', roles=('verification',))
        self.assertEqual(['http-retest'], [item['id'] for item in result['items']])
        self.assertEqual('http-retest', self.store.search('HttpOnly 수정 후 확인 방법')['items'][0]['id'])

    def test_exact_variant_and_unknown_identifiers_do_not_bleed(self):
        sources = [source('variant-one', 'Cookie SameSite'), source('variant-two', 'Cookie SameSite')]
        self.build(sources, [binding('10054', ['variant-one'], '10054-1'),
                             binding('10054', ['variant-two'], '10054-2')])
        self.assertEqual(['variant-two'], [item['id'] for item in self.store.search('10054-2')['items']])
        self.assertEqual(['variant-two'], [item['id'] for item in self.store.search('Explain 10054-2.')['items']])
        self.assertEqual(['variant-two'], [item['id'] for item in self.store.search('10054-2는 무엇인가요')['items']])
        for query in ('10054-99 SameSite', '99999 cookie', 'SL-XSS-READ-99 XSS',
                      'SL-XSS-READ-01-99', 'SL-XSS-READ-01.99', '10054-2-extra'):
            self.assertEqual([], self.store.search(query)['items'])

    def test_symptom_expansion_and_ambiguous_terms(self):
        for query in ('쿠키를 자바스크립트로 읽을 수 있어요', 'JavaScript can read my cookie'):
            self.assertTrue(all(item['id'].startswith('http-') for item in self.store.search(query)['items']))
            self.assertTrue(self.store.search(query)['items'])
        for query in ('secure headers', 'server side request forgery', '초코칩 쿠키 굽는 레시피'):
            self.assertEqual([], self.store.search(query)['items'])

    def test_literal_words_cannot_open_an_unbound_topic_gate(self):
        self.build([source('missing-header', 'Content-Type missing'),
                    source('xss-prevention', 'XSS prevention')], [])
        for query in ('CSRF missing', 'directory listing missing', 'cache prevention'):
            self.assertEqual([], self.store.search(query)['items'])

    def test_hyphenated_terms_and_english_error_terms_resolve_known_bindings(self):
        self.build([source('xss-definition', 'Cross Site Scripting'),
                    source('error-definition', 'Error disclosure')],
                   [binding('SL-XSS-READ-01', ['xss-definition']),
                    binding('10023', ['error-definition'])])
        self.assertEqual('xss-definition', self.store.search('cross-site scripting')['items'][0]['id'])
        self.assertEqual('error-definition', self.store.search('exception stack traces')['items'][0]['id'])

    def test_unrelated_queries_abstain_and_wrong_finding_binding_stays_closed(self):
        for query in ('파스타 만드는 법', '오늘 날씨'):
            self.assertEqual([], self.store.search(query)['items'])
        result = self.store.search('HttpOnly', binding=('zap_passive', '0'*64, '10010', '10010', 'v2'))
        self.assertFalse(result['binding_found'])
        self.assertEqual([], result['items'])

    def test_all_lexically_supported_candidates_reach_semantic_ranker(self):
        sources = [source(f'cookie-{i:02}', 'Cookie') for i in range(30)]
        self.build(sources, [])
        with self.store._open() as (connection, manifest):
            _, rows, lexical = self.store._retrieve(connection, manifest, 'cookie', (), None, {})
        self.assertEqual(30, len(rows))
        self.assertEqual(30, len(lexical))
        from contextlib import contextmanager

        @contextmanager
        def synthetic_semantic_manifest():
            with original_open() as (connection, manifest):
                yield connection, {**manifest, 'model': MODEL_FINGERPRINT}

        original_open = self.store._open
        def rank(rows, query, model_dir):
            self.assertEqual(30, len(rows))
            return [row['id'] for row in reversed(rows)]

        with patch.object(self.store, '_open', synthetic_semantic_manifest), \
                patch('sitelens.knowledge._rank_dense', side_effect=rank):
            self.assertEqual('hybrid', self.store.search('cookie')['mode'])

    def test_unavailable_embedding_keeps_reviewed_intent_context(self):
        from contextlib import contextmanager
        original_open = self.store._open

        @contextmanager
        def synthetic_semantic_manifest():
            with original_open() as (connection, manifest):
                yield connection, {**manifest, 'model': MODEL_FINGERPRINT}

        with patch.object(self.store, '_open', synthetic_semantic_manifest), \
                patch('sitelens.knowledge._rank_dense', side_effect=EmbeddingUnavailable('offline')):
            result = self.store.search('HttpOnly 재검사')
        self.assertEqual('lexical', result['mode'])
        self.assertEqual('http-retest', result['items'][0]['id'])


if __name__ == '__main__':
    unittest.main()
