"""Interactive terminal workflows over the existing local and remote services."""

import os
from urllib.parse import quote, urlsplit

from rich.table import Table
from rich.text import Text
from textual import events, work
from textual.app import App, ComposeResult
from textual.binding import Binding
from textual.containers import Container, Horizontal, Vertical, VerticalScroll, Grid
from textual.content import Content
from textual.widgets import (
    Button, Checkbox, Collapsible, DataTable, Footer, Input, Label, Link, RichLog, Select,
    Static, TabbedContent, TabPane,
)

from ..core import InputError, catalog, cves, lookup, provider_environment, query_type, subtype
from ..core.ip_web import SOURCES
from .ip_summary import highlights
from .render import safe


class QueryService:
    """Route TUI requests to the same public operations used by the CLI."""

    def __init__(self, remote=None):
        self.remote = remote

    def sources(self):
        return self.remote.sources() if self.remote else catalog(provider_environment())

    def reputation(self, query):
        return self.remote.lookup(query) if self.remote else lookup(query, provider_environment())

    def vulnerabilities(self, options):
        query = cves.make_query(options)
        if self.remote:
            return self.remote.cves(options)
        return cves.search(query, nvd_key=provider_environment().get("NVD_API_KEY"),
                           index_path=os.getenv("ALT_CVE_INDEX"))


class DotCheckbox(Checkbox):
    """Use the same outline in both states, with a dot when checked."""

    @property
    def _button(self) -> Content:
        mark = "[•]" if self.value else "[ ]"
        return Content(mark).stylize_before(self.get_visual_style("toggle--button"))


class AltApp(App):
    TITLE = "Alt"
    COLUMNS = {
        "reputation": (("Fonte", 14), ("Resultado", 9), ("Classificação", None)),
        "cves": (("CVE", 16), ("Publicação", 10), ("CVSS", 4), ("EPSS", 7),
                 ("KEV", 11), ("Título", None)),
        "sources": (("ID", 12), ("Fonte", 14), ("Estado", 9), ("Tipos", None)),
    }
    BINDINGS = [
        Binding("f1", "show('reputation')", "Reputação"),
        Binding("f2", "show('cves')", "CVEs"),
        Binding("f3", "show('sources')", "Fontes"),
        Binding("f10", "quit", "Sair"),
        Binding("ctrl+c", "quit", "Sair", show=False, priority=True),
    ]
    CSS = """
    Screen, Footer { background: ansi_default; color: ansi_default; }
    #title { height: 1; padding: 0 1; text-style: bold; }
    TabbedContent { height: 1fr; max-width: 144; padding: 0 1; }
    TabPane { height: 1fr; }
    Tab, Tab.-active { color: ansi_default; background: ansi_default; }
    Tab.-active { text-style: bold; }
    Tab:hover, Tab:focus { text-style: reverse; }
    Underline > .underline--bar { color: ansi_default; }
    .controls { height: 3; max-width: 88; }
    .wide .search { margin-top: 1; }
    .panels { height: 1fr; layout: vertical; }
    .wide .panels { layout: horizontal; max-height: 18; margin-top: 1; }
    .wide #cves .panels { max-height: 24; }
    .wide .panels DataTable { width: 6fr; height: 1fr; }
    .wide .panels RichLog { width: 5fr; height: 1fr; margin-left: 2; }
    .wide .status { margin-top: 1; }
    .wide .pagination { margin-top: 1; }
    #ip-highlights, #ip-comparison { display: none; height: auto; border: solid ansi_default; padding: 0 1; margin-bottom: 1; }
    #cards { height: auto; grid-size: 1; grid-rows: auto; grid-gutter: 0 1; }
    .wide #cards { grid-size: 2; }
    .source-card { height: auto; border: solid ansi_default; padding: 0 1; }
    .source-card Collapsible { background: ansi_default; padding: 0; border: none; }
    .controls Input { width: 1fr; }
    .controls Button { min-width: 12; margin-left: 1; }
    .controls Select { width: 19; }
    .controls Label { width: auto; height: 3; content-align: left middle; margin-right: 1; }
    #limit-label { margin-left: 1; }
    .toggles { height: 1; }
    .status { height: auto; min-height: 1; padding: 0 1; }
    Input, Input:focus, SelectCurrent, Button, Button:focus {
        background: ansi_default;
        color: ansi_default;
        border: solid ansi_default;
    }
    Input:focus, Select:focus > SelectCurrent { text-style: underline; }
    Input > .input--selection { color: ansi_default; background: ansi_default; text-style: reverse; }
    Button:focus, Checkbox:focus { text-style: reverse; }
    Checkbox { background: ansi_default; color: ansi_default; padding: 0 1; border: none; height: 1; }
    Checkbox > .toggle--button { color: ansi_default; background: ansi_default; }
    DataTable, RichLog {
        border: solid ansi_default;
        background: ansi_default;
        color: ansi_default;
        scrollbar-color: ansi_bright_black;
        scrollbar-color-hover: ansi_bright_black;
        scrollbar-color-active: ansi_bright_black;
        scrollbar-background: ansi_default;
        scrollbar-background-hover: ansi_default;
        scrollbar-background-active: ansi_default;
    }
    DataTable { height: 2fr; }
    DataTable > .datatable--header { color: ansi_default; background: ansi_default; text-style: bold; }
    DataTable > .datatable--cursor { color: ansi_default; background: ansi_default; text-style: reverse; }
    DataTable > .datatable--hover { color: ansi_default; background: ansi_default; text-style: underline; }
    RichLog { height: 1fr; min-height: 4; padding: 0 1; overflow-x: hidden; scrollbar-size: 1 1; }
    FooterKey, FooterKey > .footer-key--key, FooterKey > .footer-key--description {
        background: ansi_default; color: ansi_default;
    }
    FooterKey > .footer-key--key { text-style: bold; }
    #cve-since, #cve-limit { width: 11; }
    .pagination { height: 1; }
    .pagination Button { height: 1; min-width: 10; border: none; }
    """

    def __init__(self, service=None):
        super().__init__()
        self.theme = "ansi-dark"
        self.service = service if service is not None else QueryService()
        self.sub_title = "Remoto" if self.service.remote else "Local"
        self.rows = {"reputation": [], "cves": [], "sources": []}
        self.pending = set()
        self.cve_page = None

    def compose(self) -> ComposeResult:
        yield Static(f"Alt · {self.sub_title}", id="title", markup=False)
        with TabbedContent(initial="reputation", id="workspace"):
            with TabPane("Reputação", id="reputation"):
                with Horizontal(classes="controls search"):
                    yield Input(placeholder="IP, domínio ou hash", id="indicator")
                    yield Button("Consultar", flat=True, id="run-reputation")
                yield Static("Enter para consultar.", id="status-reputation", classes="status", markup=False)
                with VerticalScroll():
                    yield Static(id="ip-highlights", markup=False)
                    yield Static(id="ip-comparison", markup=False)
                    yield Grid(id="cards")
            with TabPane("CVEs", id="cves"):
                with Horizontal(classes="controls search"):
                    yield Input(placeholder="ID CVE ou termo de pesquisa", id="cve-search")
                    yield Button("Pesquisar", flat=True, id="run-cves")
                with Horizontal(classes="controls"):
                    yield Label("Janela")
                    yield Input(value="7d", placeholder="Período", id="cve-since")
                    yield Label("Limite", id="limit-label")
                    yield Input(value="20", placeholder="Limite", id="cve-limit", type="integer")
                    yield Select([("Publicação", "date"), ("CVSS", "cvss"), ("EPSS", "epss"),
                                  ("KEV", "kev"), ("Severidade", "severity")],
                                 value="date", allow_blank=False, id="cve-sort")
                with Horizontal(classes="toggles"):
                    yield DotCheckbox("Enriquecer", id="cve-enrich")
                    yield DotCheckbox("Somente KEV", id="cve-kev")
                yield Static("Aguardando pesquisa.", id="status-cves", classes="status", markup=False)
                with Container(classes="panels"):
                    yield DataTable(id="table-cves", cursor_type="row")
                    yield RichLog(id="detail-cves", wrap=True, markup=False, min_width=1)
                with Horizontal(classes="pagination"):
                    yield Button("Anterior", id="cve-previous", flat=True, disabled=True)
                    yield Button("Próxima", id="cve-next", flat=True, disabled=True)
            with TabPane("Fontes", id="sources"):
                yield Button("Atualizar catálogo", id="source-refresh", flat=True)
                yield Static("Aguardando atualização.", id="status-sources", classes="status", markup=False)
                with Container(classes="panels"):
                    yield DataTable(id="table-sources", cursor_type="row")
                    yield RichLog(id="detail-sources", wrap=True, markup=False, min_width=1)
        yield Footer(show_command_palette=False, compact=True)

    def on_resize(self, event: events.Resize) -> None:
        self.screen.set_class(event.size.width >= 112, "wide")
        self.call_after_refresh(self.reflow_active)

    def on_tabbed_content_tab_activated(self, event: TabbedContent.TabActivated):
        if event.tabbed_content.id == "workspace":
            self.call_after_refresh(self.reflow_active)

    def reflow_active(self):
        workspace = self.query_one("#workspace", TabbedContent)
        tab = workspace.active
        if tab != "reputation" and tab in self.rows and self.rows[tab]:
            table = self.query_one(f"#table-{tab}", DataTable)
            row = min(table.cursor_row, len(self.rows[tab]) - 1)
            self.fill_table(tab)
            table.move_cursor(row=row, animate=False)
            self.details(tab, self.rows[tab][row])

    def on_mount(self):
        for tab, columns in self.COLUMNS.items():
            if tab == "reputation":
                continue
            table = self.query_one(f"#table-{tab}", DataTable)
            for label, width in columns:
                table.add_column(label, width=width)
            table.border_title = "Resultados"
            self.query_one(f"#detail-{tab}", RichLog).border_title = "Detalhes"
        self.query_one("#indicator", Input).focus()

    def fill_table(self, tab):
        table = self.query_one(f"#table-{tab}", DataTable)
        table.clear()
        columns = self.COLUMNS[tab]
        available = table.content_region.width - sum(width or 0 for _, width in columns)
        tail_width = max(len(columns[-1][0]), available - 2 * len(columns) - 1)
        for index, item in enumerate(self.rows[tab]):
            cells = []
            for value, (_, width) in zip(self.cells(tab, item), columns, strict=True):
                cell = Text(safe(value), no_wrap=True, overflow="ellipsis")
                cell.truncate(width or tail_width)
                cells.append(cell)
            table.add_row(*cells, key=str(index))

    def action_show(self, tab):
        self.query_one("#workspace", TabbedContent).active = tab
        target = {"reputation": "#indicator", "cves": "#cve-search", "sources": "#source-refresh"}
        self.query_one(target[tab]).focus()

    def on_button_pressed(self, event: Button.Pressed):
        if event.button.id == "run-reputation":
            self.submit_reputation()
        elif event.button.id == "run-cves":
            self.submit_cves()
        elif event.button.id == "source-refresh":
            self.start("sources", self.service.sources)
        elif event.button.id in {"cve-previous", "cve-next"} and self.cve_page:
            direction = -1 if event.button.id == "cve-previous" else 1
            current = self.cve_page
            offset = current.get("offset", 0) + direction * current["limit"]
            self.search_cves({**current, "offset": max(0, offset)})

    def on_input_submitted(self, event: Input.Submitted):
        if event.input.id == "indicator":
            self.submit_reputation()
        elif event.input.id in {"cve-search", "cve-since", "cve-limit"}:
            self.submit_cves()

    def status(self, tab, message):
        self.query_one(f"#status-{tab}", Static).update(message if isinstance(message, Text) else safe(message))

    def submit_reputation(self):
        value = self.query_one("#indicator", Input).value.strip()
        try:
            if len(value) > 253:
                raise InputError("Indicador inválido.")
            kind = query_type(subtype(value))
        except InputError as error:
            self.status("reputation", str(error))
            return
        data = {"type": kind, "value": value, "sources": "all"}
        self.start("reputation", self.service.reputation, data)

    def submit_cves(self):
        term = self.query_one("#cve-search", Input).value.strip()
        since = self.query_one("#cve-since", Input).value.strip()
        try:
            limit = int(self.query_one("#cve-limit", Input).value)
            if not 1 <= limit <= 1000:
                raise ValueError
        except ValueError:
            self.status("cves", "Informe um limite entre 1 e 1000.")
            return
        options = {"limit": limit, "sort": self.query_one("#cve-sort", Select).value,
                   "enrich": self.query_one("#cve-enrich", Checkbox).value}
        if self.query_one("#cve-kev", Checkbox).value:
            options["kev"] = True
        if cves.ID.fullmatch(term.upper()):
            options["id"] = term.upper()
        else:
            if term:
                options["search"] = term
            if since:
                options["since"] = since
        self.search_cves(options)

    def search_cves(self, options):
        if "cves" in self.pending:
            return
        self.cve_page = options
        self.paging(False, False)
        self.start("cves", self.service.vulnerabilities, options)

    def paging(self, previous, next_page):
        self.query_one("#cve-previous", Button).disabled = not previous
        self.query_one("#cve-next", Button).disabled = not next_page

    def start(self, tab, callback, *args):
        if tab in self.pending:
            return
        self.pending.add(tab)
        self.rows[tab] = []
        if tab == "reputation":
            self.query_one("#cards").remove_children()
            self.query_one("#ip-highlights").display = False
            self.query_one("#ip-comparison").display = False
        else:
            self.query_one(f"#table-{tab}", DataTable).clear()
            self.query_one(f"#detail-{tab}", RichLog).clear()
        self.status(tab, "Consultando…")
        self.execute(tab, callback, args)

    @work(thread=True)
    def execute(self, tab, callback, args):
        try:
            data = callback(*args)
        except (InputError, cves.SourceError) as error:
            self.call_from_thread(self.failed, tab, str(error))
        except Exception:
            self.call_from_thread(self.failed, tab, "A consulta retornou uma resposta inesperada.")
        else:
            self.call_from_thread(self.finished, tab, data)

    def failed(self, tab, message):
        self.pending.discard(tab)
        self.status(tab, message)

    def finished(self, tab, data):
        self.pending.discard(tab)
        try:
            rows = data if tab == "sources" else data["results"]
            for item in rows:
                self.cells(tab, item)
        except (TypeError, ValueError, KeyError, AttributeError):
            self.status(tab, "Formato de resposta inesperado.")
            return
        self.rows[tab] = rows
        if tab == "reputation":
            self.show_cards(rows, data.get("value", ""), data.get("type", ""))
        else:
            self.fill_table(tab)
        description = f"{len(rows)} resultados."
        if tab == "reputation":
            failures = sum(not item["ok"] for item in rows)
            description = Text.assemble((str(len(rows)), "bold cyan"), " consultadas    ",
                                        (str(len(rows) - failures), "bold green"), " com resposta    ",
                                        (str(failures), "bold yellow" if failures else "dim"), " com falha")
        if tab == "cves":
            if "index" in data:
                index = data["index"]
                offset = index["offset"]
                filtered = data["filtered_total"]
                description = f"Índice {index['status']} · {filtered} após filtros · posição {offset}"
                self.paging(offset > 0, offset + len(rows) < filtered)
            elif "candidates_evaluated" in data:
                description += f" {data['candidates_evaluated']} de {data['total']} candidatos avaliados."
        self.status(tab, description)
        if rows and tab != "reputation":
            self.details(tab, rows[0])

    def show_cards(self, rows, indicator, kind):
        grid = self.query_one("#cards", Grid)
        if kind == "ip" and indicator:
            locations, signals, pairs, positive = highlights(rows, indicator)
            summary = Text("Geolocalização estimada", style="bold cyan")
            for provider, value in locations:
                summary.append(f"\n{safe(provider)}  ", style="bold")
                summary.append(safe(value))
            if not locations:
                summary.append("\nSem estimativa nas fontes consultadas.")
            if signals:
                summary.append("\n\nSinais de reputação", style="bold yellow")
                for provider, value in signals:
                    summary.append(f"\n{safe(provider)}  ", style="bold")
                    summary.append(safe(value))
            panel = self.query_one("#ip-highlights", Static)
            panel.update(summary)
            panel.display = True
            comparison = Text("Comparativo entre fontes", style="bold cyan")
            if pairs:
                matches = sum(match for _, _, match in pairs)
                comparison.append(f"\nConcordância de país  {matches / len(pairs):.0%}", style="bold")
                comparison.append(f"  ({matches}/{len(pairs)} pares comparáveis)")
                for left, right, match in pairs:
                    comparison.append(f"\n{left} × {right}  ")
                    comparison.append("Concordam" if match else "Divergem", style="green" if match else "yellow")
            else:
                comparison.append("\nConcordância de país indisponível. Faltam dados comparáveis.")
            if positive:
                comparison.append(f"\nSinais de reputação em {len(positive)} fonte(s)  ", style="bold yellow")
                comparison.append(", ".join(positive))
            comparison.append("\nO índice mede concordância de país. Os sinais de reputação têm critérios próprios.",
                              style="dim")
            panel = self.query_one("#ip-comparison", Static)
            panel.update(comparison)
            panel.display = True
        priority = {"virustotal": 0, "abuseipdb": 1, "mxtoolbox": 2, "ipinfo": 3, "ripestat": 4}
        for item in sorted(rows, key=lambda row: (not row["ok"], priority.get(row.get("source"), 5))):
            report = item.get("report") or {}
            web = item.get("web") or {}
            fields = report.get("fields", {})
            name, origin, label = self.cells("reputation", item)
            lines = [safe(line) for line in web.get("lines", [])]
            source = item.get("source")
            priority = {"virustotal": ("Malicioso", "Suspeito", "Sem veredito", "Última análise"),
                        "abuseipdb": ("Confiança de abuso", "Denúncias em 90 dias", "Última denúncia", "Tipo de uso", "Provedor")}
            metrics = [(key, fields[key]) for key in priority.get(source, tuple(fields)[:3]) if key in fields]
            preview = Text()
            for key, value in metrics:
                preview.append(safe(value), style="bold cyan")
                preview.append(f"  {safe(key)}\n")
            color = {"red": "red", "orange": "yellow", "green": "green"}.get(
                report.get("alert", {}).get("tone"), "cyan" if item["ok"] else "yellow")
            preview.append(safe(label), style=f"bold {color}")
            if not fields:
                labels = {
                    "ipinfo": ("Country", "City", "ASN", "Company", "Range", "AS Type"),
                    "ripestat": ("Prefix is part of", "announced by:", "Abuse Contact"),
                    "rdap": ("Network Name:", "Network Type:", "Address Range:", "CIDR Prefix(es):"),
                    "shodan": ("Country", "Organization", "ISP", "ASN"),
                }.get(item.get("source"), ())
                values = [f"{key.rstrip(':')}  {lines[lines.index(key) + 1]}" for key in labels
                          if key in lines[:-1]]
                for value in values or lines[:6]:
                    preview.append("\n" + value)
            details = Text()
            def section(title, values):
                content = [safe(value) for value in values if value is not None and value != ""]
                if content:
                    if details.plain:
                        details.append("\n\n")
                    details.append(title + "\n", style="bold cyan")
                    details.append("\n".join(content))

            section("Avaliação", [report.get("summary"), report.get("alert", {}).get("task")])
            section("Dados da API", [f"{key}  {value}" for key, value in fields.items()])
            section("Disponibilidade da API", [item.get("apiError")])
            section("Coleta web", [web.get("observedAt"), web.get("message"),
                                   "Captura limitada." if web.get("truncated") else None])
            section("Evidências da página", lines)
            children = [Static(preview)]
            if details.plain:
                children.append(Collapsible(Static(details), title="Detalhes"))
            if source in SOURCES:
                template = SOURCES[source].url
                url = (template.format(ip=quote(indicator, safe=":")) if kind == "ip" and indicator
                       else f"https://{urlsplit(template).hostname}/")
            else:
                url = {"otx": "https://otx.alienvault.com/", "urlhaus": "https://urlhaus.abuse.ch/"}.get(source)
            if url:
                children.append(Link("Abrir fonte ↗", url=url, tooltip=url))
            card = Vertical(*children, classes="source-card")
            card.border_title = Text(f"{safe(name)} · {origin}")
            grid.mount(card)

    @staticmethod
    def cells(tab, item):
        if tab == "sources":
            return item["id"], item["name"], "Ativa" if item["configured"] else "Sem chave", ", ".join(item["accepts"])
        if tab == "reputation":
            web = item.get("web")
            if item["ok"]:
                status = ("Web + API" if item["report"]["fields"] else "Web") if web and web["status"] == "captured" else (
                    "API")
                return item["name"], status, item["report"]["alert"]["label"]
            return item["name"], "Falha", item["error"]
        evidence = item.get("enrichment") or {}
        score = (evidence.get("selected_cvss") or {}).get("score")
        probability = (evidence.get("epss") or {}).get("probability")
        kev = evidence.get("kev", {}).get("listed")
        return (item["id"], (item.get("published") or "")[:10], "—" if score is None else str(score),
                "—" if probability is None else f"{probability:.2%}",
                "Sim" if kev is True else "Não listado" if kev is False else "—", item.get("title") or "—")

    def on_data_table_row_highlighted(self, event: DataTable.RowHighlighted):
        tab = event.data_table.id.removeprefix("table-")
        number = int(event.row_key.value)
        if number < len(self.rows[tab]):
            self.details(tab, self.rows[tab][number])

    def details(self, tab, item):
        detail = self.query_one(f"#detail-{tab}", RichLog)
        detail.clear()
        width = max(1, detail.content_region.width - detail.styles.scrollbar_size_vertical)

        def write(value, style=""):
            detail.write(Text(safe(value), style=style), width=width, scroll_end=False)

        if tab == "sources":
            source, name, status, types = self.cells(tab, item)
            write(f"{name} · {source}", "bold")
            write(f"{status} · {types}")
        else:
            write(f"{item['id']} · {item.get('title') or 'Sem título'}", "bold")
            write(item["url"])
            evidence = item.get("enrichment") or {}
            for name, source in evidence.get("sources", {}).items():
                state = source["status"]
                freshness = " · desatualizada" if source.get("stale") else ""
                updated = source.get("updated_at") or "data indisponível"
                write(f"{name}  {state}{freshness} · {updated}")
