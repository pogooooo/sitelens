import unittest

import httpx

from sitelens.errors import ApiError
from sitelens.nvd import NvdCatalog


def page(record, *, total=1, offset=0):
    return httpx.Response(200, json={'format': 'NVD_CVE', 'totalResults': total, 'startIndex': offset,
                                    'vulnerabilities': [{'cve': record}]})


class NvdLookup(unittest.TestCase):
    def test_exact_lookup_cache_and_public_projection(self):
        calls = []
        record = {
            'id': 'CVE-2021-44228', 'descriptions': [{'lang': 'en', 'value': 'Fixture description'}],
            'published': '2021-12-10T10:15:00', 'cisaExploitAdd': '2021-12-10',
            'metrics': {'cvssMetricV31': [{'type': 'Primary', 'cvssData': {'baseScore': 10, 'baseSeverity': 'CRITICAL'}}]},
            'references': [
                {'url': 'https://vendor.example/advisory', 'tags': ['Vendor Advisory']},
                {'url': 'https://user:secret@vendor.example', 'tags': ['Patch']},
                {'url': 'javascript:alert(1)', 'tags': ['Patch']},
            ],
        }

        def respond(request):
            calls.append(request)
            self.assertEqual('services.nvd.nist.gov', request.url.host)
            self.assertEqual('CVE-2021-44228', request.url.params.get('cveIds'))
            self.assertNotIn('keywordSearch', request.url.params)
            return page(record)

        catalog = NvdCatalog(transport=httpx.MockTransport(respond))
        first = catalog.search(' cve-2021-44228 ', 0)
        self.assertFalse(first['cached'])
        self.assertTrue(catalog.search('CVE-2021-44228', 0)['cached'])
        self.assertEqual(1, len(calls))
        item = first['items'][0]
        self.assertEqual({'score': 10, 'version': '3.1', 'severity': 'CRITICAL'}, item['cvss'])
        self.assertEqual('2021-12-10', item['kev_added'])
        self.assertEqual(['https://vendor.example/advisory'], [link['url'] for link in item['advisories']])

    def test_keywords_page_and_upstream_throttle(self):
        calls = []

        def respond(request):
            calls.append(request)
            self.assertEqual(str(10 * len(calls)), request.url.params['startIndex'])
            self.assertEqual('Apache Log4j', request.url.params['keywordSearch'])
            if len(calls) == 1:
                return httpx.Response(200, json={
                    'format': 'NVD_CVE', 'totalResults': 25, 'startIndex': 10,
                    'vulnerabilities': [{'cve': {'id': f'CVE-2021-{number}'}} for number in range(1100, 1110)],
                })
            return httpx.Response(429)

        catalog = NvdCatalog(transport=httpx.MockTransport(respond))
        self.assertTrue(catalog.search('Apache Log4j', 1)['has_next'])
        with self.assertRaises(ApiError) as error:
            catalog.search('https://private.example', 0)
        self.assertEqual(422, error.exception.status)
        with self.assertRaises(ApiError) as error:
            catalog.search('Apache Log4j', 2)
        self.assertEqual(429, error.exception.status)
        with self.assertRaises(ApiError):
            catalog.search('CVE-2021-44228', 0)
        self.assertTrue(catalog.search('Apache Log4j', 1)['cached'])
        self.assertEqual(2, len(calls))

    def test_mismatched_exact_record_fails(self):
        transport = httpx.MockTransport(lambda request: page({'id': 'CVE-2024-12345'}))
        with self.assertRaises(ApiError) as error:
            NvdCatalog(transport=transport).search('CVE-2021-44228', 0)
        self.assertEqual(502, error.exception.status)
