from importlib.util import find_spec
from unittest import IsolatedAsyncioTestCase, SkipTest
from unittest.mock import Mock

if find_spec("textual") is None:
    raise SkipTest("Instale o extra tui para executar os testes interativos.")

from textual.widgets import Button, Checkbox, DataTable, Input, RichLog, Static, TabbedContent

from alt.cli.tui import AltApp, QueryService
from alt.core import InputError


class TuiTests(IsolatedAsyncioTestCase):
    async def test_demo_lookup_and_sources_keyboard_workflows(self):
        app = AltApp(demo=True)
        async with app.run_test(size=(80, 25)) as pilot:
            await pilot.press("enter")
            await app.workers.wait_for_complete()
            await pilot.pause()
            self.assertEqual(app.query_one("#table-reputation", DataTable).row_count, 6)
            self.assertIn("Dados fictícios", str(app.query_one("#status-reputation", Static).content))
            await pilot.press("f3", "enter")
            await app.workers.wait_for_complete()
            await pilot.pause()
            self.assertEqual(app.query_one("#workspace", TabbedContent).active, "sources")
            self.assertEqual(app.query_one("#table-sources", DataTable).row_count, 6)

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
        app = AltApp(QueryService(remote), demo=True)
        async with app.run_test() as pilot:
            await pilot.press("enter")
            await app.workers.wait_for_complete()
            await pilot.pause()
            self.assertIn("Chave recusada", str(app.query_one("#status-reputation", Static).content))
            self.assertFalse(app.pending)
            self.assertEqual(app.query_one("#table-reputation", DataTable).row_count, 0)
