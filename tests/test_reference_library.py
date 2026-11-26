import hashlib
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import httpx

from sitelens.knowledge import build_index, reference_terms
from sitelens.reference_library import _read_document, store
from sitelens.sources import SourceError


class OfficialReferenceLibrary(unittest.TestCase):
    def test_blob_verification_and_separate_search_index(self):
        revision = 'a' * 40
        path = 'cheatsheets/Source_Map_Test.md'
        blob = b'# Source map review\n\n## How to Test\nReview the browser source map for unintended source disclosure.\n'
        expected = hashlib.sha1(f'blob {len(blob)}\0'.encode() + blob, usedforsecurity=False).hexdigest()

        def respond(request):
            self.assertEqual('raw.githubusercontent.com', request.url.host)
            self.assertTrue(request.url.path.endswith(f'/{revision}/{path}'))
            return httpx.Response(200, content=blob)

        with httpx.Client(transport=httpx.MockTransport(respond)) as client:
            with self.assertRaises(SourceError):
                _read_document(client, '2026-11-13T00:00:00Z', ('cheatsheets', revision, path, '0' * 40))
            sources = _read_document(client, '2026-11-13T00:00:00Z', ('cheatsheets', revision, path, expected))

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            build_index(root/'references.sqlite3', root/'models/e5', {'sources': sources, 'bindings': []}, lexical_only=True)
            with patch.dict('os.environ', {'KNOWLEDGE_SNAPSHOT_ID': 'approved-index-snapshot'}):
                library = store(root)
                result = library.search_reference_documents(reference_terms('소스맵 노출'))
                self.assertEqual(['Source map review'], [hit['title'] for hit in result['items']])
                self.assertEqual([], library.search_reference_documents(reference_terms('파스타 만드는 법'))['items'])
                binding = ('zap_passive', '0'*64, '10011', '10011', 'v2')
                self.assertIsNone(library.approved_context(binding, [sources[0]['id']], snapshot=result['snapshot']))
