import io
import json
import os
from pathlib import Path
from threading import Thread
from unittest import TestCase
from unittest.mock import patch
from wsgiref.simple_server import WSGIRequestHandler, make_server

from alt.cli import main
from alt.cli.remote import RemoteClient
from alt.core import InputError
from alt.server import application

TOKEN = "test-key-" * 5
CVE = "CVE-2026-1001"


class QuietHandler(WSGIRequestHandler):
    def log_message(self, *_args):
        pass


class RemoteParityTests(TestCase):
    def setUp(self):
        server = make_server("127.0.0.1", 0, application([TOKEN]), handler_class=QuietHandler)
        worker = Thread(target=server.serve_forever, daemon=True)
        worker.start()
        self.addCleanup(worker.join, 2)
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        self.address = f"http://127.0.0.1:{server.server_port}"
        env = patch.dict(os.environ, {
            "ALT_CLI_ENABLED": "true",
            "ALT_CLI_ENV_FILE": str(Path(".env.example").resolve()),
            "ALT_API_KEY": TOKEN,
            "ALT_SERVER_URL": self.address,
            "ALT_MODE": "local",
        })
        env.start()
        self.addCleanup(env.stop)

    def run_cli(self, *args):
        with patch("sys.stdout", new_callable=io.StringIO) as out, \
             patch("sys.stderr", new_callable=io.StringIO) as err:
            code = main(list(args))
        data = json.loads(out.getvalue()) if out.getvalue() else None
        return code, data, err.getvalue()

    def test_sources_and_lookup_parity(self):
        local = self.run_cli("sources", "--local", "-j")
        remote = self.run_cli("--remote", "sources", "-j")
        self.assertEqual(local, remote)
        args = ("lookup", "--ip", "203.0.113.42", "--demo", "-j")
        local_code, local, _ = self.run_cli(*args)
        remote_code, remote, _ = self.run_cli(*args, "--server-url", self.address)
        self.assertEqual((local_code, remote_code), (0, 0))
        del local["queriedAt"], remote["queriedAt"]
        self.assertEqual(local, remote)
        with patch.dict(os.environ, {"ALT_MODE": "remote"}):
            self.assertEqual(self.run_cli("sources", "-j"), self.run_cli("sources", "--remote", "-j"))
            with patch("alt.cli.RemoteClient", side_effect=AssertionError("unexpected remote connection")):
                self.assertEqual(self.run_cli("sources", "--local", "-j")[0], 0)


    def test_cve_search_parity(self):
        record = {
            "cveMetadata": {"cveId": CVE, "state": "PUBLISHED", "datePublished": "2026-12-01T00:00:00Z"},
            "dataVersion": "5.1.1",
        }
        args = ("cve", CVE, "--from", "2026-12-01", "--to", "2026-12-01", "-j")
        with patch("alt.core.cves.records", side_effect=lambda *_: iter([("cves/2026/1xxx/" + CVE + ".json", record)])):
            local = self.run_cli(*args)
            remote = self.run_cli("--server-url", self.address, *args)
        self.assertEqual(local, remote)
        self.assertEqual(remote[1]["results"][0]["id"], CVE)

    def test_unauthorized_and_provider_failure_exit_codes(self):
        with patch.dict(os.environ, {"ALT_API_KEY": "invalid" * 6}):
            code, data, error = self.run_cli("sources", "--remote", "-j")
        self.assertEqual(code, 2)
        self.assertIsNone(data)
        self.assertNotIn("invalid" * 6, error)
        args = ("lookup", "-i", "203.0.113.42", "--demo", "--remote", "-j")
        payload = {"type": "ip", "value": "203.0.113.42", "demo": True,
                   "results": [{"source": "test", "ok": False, "error": "Timeout"}]}
        with patch("alt.server.lookup", return_value=payload):
            self.assertEqual(self.run_cli(*args), (1, payload, ""))

    def test_redirect_does_not_forward_token(self):
        requests = []

        def redirect(environ, start_response):
            requests.append(environ["PATH_INFO"])
            start_response("302 Found", [("Location", "/unexpected")])
            return [b""]

        server = make_server("127.0.0.1", 0, redirect, handler_class=QuietHandler)
        worker = Thread(target=server.serve_forever, daemon=True)
        worker.start()
        self.addCleanup(worker.join, 2)
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        with self.assertRaisesRegex(InputError, "HTTP 302"):
            RemoteClient(f"http://127.0.0.1:{server.server_port}", TOKEN).sources()
        self.assertEqual(requests, ["/v1/sources"])

    def test_rejects_plain_http_outside_loopback_and_embedded_credentials(self):
        for address in ("http://example.org", "https://user:password@example.org", "https://example.org/?key=private"):
            with self.subTest(address=address), self.assertRaises(InputError):
                RemoteClient(address, TOKEN)
