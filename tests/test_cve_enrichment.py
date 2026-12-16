from copy import deepcopy
import io
import json
from unittest import TestCase
from unittest.mock import patch

from alt import cves
from alt.cve_enrichment import assemble, prioritize
from alt.cve_sources import SourceCache, SourceFailure
from alt.server import application

IDENTIFIER = "CVE-2026-1001"
RAW = {
    "cveMetadata": {"cveId": IDENTIFIER, "state": "PUBLISHED", "datePublished": "2026-12-01T00:00:00Z"},
    "dataVersion": "5.1.1",
    "containers": {
        "cna": {
            "providerMetadata": {"shortName": "example", "dateUpdated": "2026-12-02"},
            "metrics": [{"cvssV3_1": {"version": "3.1", "baseScore": 8.1, "vectorString": "CVSS:3.1/example"}}],
            "affected": [{"vendor": "Example", "product": "Server", "versions": [{"version": "1.0", "status": "affected"}]}],
            "references": [{"url": "https://example.org/fix", "tags": ["patch"]}],
            "problemTypes": [{"descriptions": [{"cweId": "CWE-79"}]}],
        },
        "adp": [{"metrics": [{"cvssV4_0": {"version": "4.0", "baseScore": 9.2, "vectorString": "CVSS:4.0/example"}}]}],
    },
}
TIME = "2026-12-03T00:00:00Z"


def row(identifier=IDENTIFIER):
    return {"id": identifier, "original": deepcopy(RAW), "url": "https://github.com/example",
            "published": "2026-12-01T00:00:00Z", "retrieved_at": TIME}


class EnrichmentTests(TestCase):
    def test_normalization_preserves_evidence_and_provenance(self):
        original = deepcopy(RAW)
        item = row()
        nvd = {"lastModified": TIME, "metrics": {"cvssMetricV2": [{"source": "nvd",
               "cvssData": {"version": "2.0", "baseScore": 7, "vectorString": "AV:N/example"}}]},
               "configurations": [{"nodes": [{"cpeMatch": [{"criteria": "cpe:2.3:a:example:server:*"}]}]}]}
        epss = {IDENTIFIER: {"epss": "0.52", "percentile": "0.9", "date": "2026-12-02"}}
        kev = {IDENTIFIER: {"requiredAction": "Apply vendor updates.", "cwes": ["CWE-79"]}}
        result = assemble(item, ((nvd, TIME), None), ((epss, TIME), None), (((TIME, kev), TIME), None))
        evidence = result["enrichment"]
        self.assertEqual(result["original"], original)
        self.assertEqual([metric["version"] for metric in evidence["cvss"]], ["3.1", "4.0", "2.0"])
        self.assertEqual(evidence["selected_cvss"]["severity"], "CRITICAL")
        self.assertEqual(evidence["sources"]["cve_project"]["fetched_at"], TIME)
        self.assertEqual(evidence["sources"]["nvd"]["updated_at"], TIME)
        self.assertEqual(evidence["epss"]["probability"], 0.52)
        self.assertTrue(evidence["kev"]["listed"])
        self.assertEqual(evidence["affected"][0]["details"]["versions"][0]["version"], "1.0")
        self.assertTrue(evidence["remediation_references"])
        self.assertTrue(evidence["solutions"])
        self.assertTrue(evidence["configurations"])
        self.assertEqual(evidence["cpe_matches"][0]["details"]["criteria"], "cpe:2.3:a:example:server:*")
        self.assertEqual(evidence["cwe"][0]["id"], "CWE-79")

    def test_unknown_sorts_last_and_excluded_from_negative_kev_filter(self):
        outage = (None, {"status": "unavailable", "error": "offline"})
        missing = (({}, TIME), None)
        unknown = assemble(row("CVE-2026-1002"), outage, outage, outage)
        listed = assemble(row(), outage, missing, (((TIME, {IDENTIFIER: {"requiredAction": "Update"}}), TIME), None))
        unlisted = assemble(row("CVE-2026-1003"), outage, missing, (((TIME, {}), TIME), None))
        rows = [unknown, unlisted, listed]
        self.assertIsNone(unknown["enrichment"]["kev"]["listed"])
        self.assertEqual(prioritize(rows, cves.Query(kev=False)), [unlisted])
        self.assertEqual(prioritize(rows, cves.Query(sort="kev")), [listed, unlisted, unknown])
        self.assertEqual(prioritize(rows, cves.Query(sort="kev", order="asc")), [unlisted, listed, unknown])
        self.assertEqual(prioritize(rows, cves.Query(min_epss=0)), [])
        self.assertEqual(prioritize(rows, cves.Query(min_cvss=9, severity="CRITICAL", kev=True)), [listed])

    def test_candidate_scope_and_http_share_the_core(self):
        token = "x" * 32
        app = application([token])
        with patch("alt.cves.records", return_value=iter([("cves/2026/1xxx/" + IDENTIFIER + ".json", RAW)])), \
             patch("alt.cve_sources.nvd_lookup", return_value=(None, TIME)), \
             patch("alt.cve_sources.epss_batch", return_value=({}, TIME)), \
             patch("alt.cve_sources.kev_catalog", return_value=((TIME, {}), TIME)):
            payload = json.dumps({"id": IDENTIFIER, "enrich": True, "min_cvss": 9}).encode()
            environ = {"REQUEST_METHOD": "POST", "PATH_INFO": "/v1/cves/search",
                       "HTTP_AUTHORIZATION": "Bearer " + token, "CONTENT_LENGTH": str(len(payload)),
                       "wsgi.input": io.BytesIO(payload)}
            status = []
            response = json.loads(b"".join(app(environ, lambda value, _: status.append(value))))
        self.assertEqual(status, ["200 OK"])
        self.assertEqual(response["candidates_evaluated"], 1)
        self.assertEqual(response["results"][0]["original"], RAW)

    def test_cache_and_rate_limit(self):
        cache = SourceCache()
        key = ("nvd", IDENTIFIER)
        self.assertEqual(cache.request(key, 1, 60, 60, lambda: "data")[0], "data")
        self.assertEqual(cache.request(key, 1, 60, 60, lambda: self.fail("cache miss"))[0], "data")
        with self.assertRaises(SourceFailure):
            cache.request(("nvd", "CVE-2026-1002"), 1, 60, 60, lambda: self.fail("rate limit bypassed"))
