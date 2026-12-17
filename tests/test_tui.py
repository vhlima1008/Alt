from importlib.util import find_spec
from unittest import IsolatedAsyncioTestCase, SkipTest
from unittest.mock import Mock

if find_spec("textual") is None:
    raise SkipTest("Instale o extra tui para executar os testes interativos.")

from textual.widgets import Button, Checkbox, DataTable, Input, Link, RichLog, Static, TabbedContent

from alt.cli.tui import AltApp, QueryService
from alt.core import InputError


class TuiTests(IsolatedAsyncioTestCase):
    async def test_reputation_and_sources_keyboard_workflows(self):
        remote = Mock()
        remote.lookup.return_value = {"results": [{"name": "Fixture", "ok": False, "error": "Indisponível"}]}
        remote.sources.return_value = [{"id": "fixture", "name": "Fixture", "configured": True, "accepts": ["ipv4"]}]
        app = AltApp(QueryService(remote))
        async with app.run_test(size=(80, 25)) as pilot:
            self.assertFalse(list(app.query("#demo")))
            app.query_one("#indicator", Input).value = "8.8.8.8"
            await pilot.press("enter")
            await app.workers.wait_for_complete()
            await pilot.pause()
            remote.lookup.assert_called_once_with({"type": "ip", "value": "8.8.8.8", "sources": "all"})
            self.assertEqual(len(app.query(".source-card")), 1)
            await pilot.press("f3", "enter")
            await app.workers.wait_for_complete()
            await pilot.pause()
            self.assertEqual(app.query_one("#workspace", TabbedContent).active, "sources")
            self.assertEqual(app.query_one("#table-sources", DataTable).row_count, 1)

    async def test_cve_filters_reach_remote_and_index_pages_are_navigable(self):
        remote = Mock()
        item = {"id": "CVE-2024-30051", "published": "2024-05-14", "url": "https://example.org/cve",
                "title": "Fixture", "enrichment": {"kev": {"listed": True}}}
        remote.cves.side_effect = [
            {"results": [item], "filtered_total": 2, "index": {"status": "partial", "offset": 0}},
            {"results": [item], "filtered_total": 2, "index": {"status": "partial", "offset": 1}},
        ]
        app = AltApp(QueryService(remote))
        async with app.run_test(size=(100, 32)) as pilot:
            await pilot.press("f2")
            app.query_one("#cve-search", Input).value = "example"
            app.query_one("#cve-limit", Input).value = "1"
            app.query_one("#cve-kev", Checkbox).value = True
            await pilot.press("enter")
            await app.workers.wait_for_complete()
            await pilot.pause()
            query = remote.cves.call_args.args[0]
            self.assertEqual(query["since"], "7d")
            self.assertEqual(query["search"], "example")
            self.assertTrue(query["kev"])
            self.assertEqual(app.query_one("#table-cves", DataTable).row_count, 1)
            self.assertFalse(app.query_one("#cve-next", Button).disabled)
            app.query_one("#cve-next", Button).press()
            await app.workers.wait_for_complete()
            await pilot.pause()
            self.assertEqual(remote.cves.call_args.args[0]["offset"], 1)
            self.assertTrue(app.query_one("#cve-next", Button).disabled)
            self.assertFalse(app.query_one("#cve-previous", Button).disabled)

    async def test_native_theme_and_responsive_layout(self):
        app = AltApp()
        async with app.run_test(size=(80, 25)) as pilot:
            self.assertTrue(app.native_ansi_color)
            await pilot.resize_terminal(64, 22)
            await pilot.press("f2")
            await pilot.pause()
            results = app.query_one("#table-cves", DataTable)
            detail = app.query_one("#detail-cves", RichLog)
            self.assertGreaterEqual(results.content_region.height, 2)
            self.assertGreaterEqual(detail.content_region.height, 2)
            self.assertLess(detail.region.bottom, app.size.height)
            self.assertGreaterEqual(detail.region.y, results.region.bottom)
            await pilot.resize_terminal(150, 35)
            await pilot.pause()
            self.assertEqual(results.region.y, detail.region.y)
            self.assertGreater(detail.region.x, results.region.right)
            self.assertLess(detail.region.bottom, app.size.height)

    async def test_remote_error_recovers_without_showing_a_trace(self):
        remote = Mock()
        remote.lookup.side_effect = InputError("Chave recusada.")
        app = AltApp(QueryService(remote))
        async with app.run_test() as pilot:
            app.query_one("#indicator", Input).value = "8.8.8.8"
            await pilot.press("enter")
            await app.workers.wait_for_complete()
            await pilot.pause()
            self.assertIn("Chave recusada", str(app.query_one("#status-reputation", Static).content))
            self.assertFalse(app.pending)
            self.assertEqual(len(app.query(".source-card")), 0)

    async def test_web_evidence_is_visible_in_details(self):
        remote = Mock()
        remote.lookup.return_value = {"type": "ip", "value": "8.8.8.8", "results": [{
            "source": "ipinfo", "name": "IPinfo", "ok": True,
            "report": {"alert": {"label": "Página pública"}, "summary": "IPinfo", "fields": {}},
            "web": {"status": "captured", "url": "https://ipinfo.io/8.8.8.8", "observedAt": "2026-12-17",
                    "message": "Conteúdo capturado", "lines": ["AS15169 Google LLC"], "truncated": False},
        }]}
        app = AltApp(QueryService(remote))
        async with app.run_test(size=(110, 36)) as pilot:
            app.query_one("#indicator", Input).value = "8.8.8.8"
            await pilot.press("enter")
            await app.workers.wait_for_complete()
            await pilot.pause()
            self.assertEqual(len(app.query(".source-card")), 1)
            self.assertEqual(app.query_one(".source-card Link", Link).url, "https://ipinfo.io/8.8.8.8")
            self.assertIn("AS15169 Google LLC", str(app.query_one(".source-card Static", Static).content))

    async def test_checkboxes_render_dot_only_while_checked(self):
        app = AltApp()
        async with app.run_test() as pilot:
            await pilot.press("f2")
            for checkbox_id in ("#cve-enrich", "#cve-kev"):
                checkbox = app.query_one(checkbox_id, Checkbox)
                checkbox.focus()
                self.assertTrue(checkbox.render().plain.startswith("[ ]"))
                await pilot.press("space")
                self.assertTrue(checkbox.render().plain.startswith("[•]"))
                await pilot.press("space")
                self.assertTrue(checkbox.render().plain.startswith("[ ]"))
