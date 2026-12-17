"""Terminal rendering for local and remote lookup results."""

import os
import unicodedata

from rich.console import Console
from rich.panel import Panel
from rich.table import Table
from rich.text import Text

COLORS = {"red": "bright_red", "orange": "yellow", "blue": "cyan",
          "green": "green", "grey": "bright_black"}
BADGES = {"red": "!", "orange": "▲", "blue": "i", "green": "✓", "grey": "?"}


def safe(value):
    return "".join(" " if unicodedata.category(char) in ("Cc", "Cf") else char for char in str(value))


def compact_metric(item):
    if not item["ok"]:
        return item["error"]
    fields = item["report"]["fields"]
    source = item["source"]
    if not fields and "web" in item:
        return item["report"]["alert"]["label"]
    if source == "virustotal":
        return f"{fields['Malicioso']} maliciosos · {fields['Suspeito']} suspeitos"
    labels = {"abuseipdb": "Confiança de abuso", "greynoise": "Classificação",
              "otx": "Pulses relacionados", "threatfox": "Correspondências", "urlhaus": "URLs associadas"}
    label = labels[source]
    return f"{label} {fields[label]}" if source != "greynoise" else fields[label]


def render(data, args):
    console = Console(no_color=args.no_color or "NO_COLOR" in os.environ or os.getenv("TERM") == "dumb",
                      markup=False, highlight=False, width=None)
    console.print(Text(f"ALT / {data['queriedAt'][:16].replace('T', ' ')} UTC", style="bold cyan"))
    console.print(f"{data['type'].upper()}  {safe(data['value'])}")
    if data["demo"]:
        console.print(Text("DEMONSTRAÇÃO · DADOS FICTÍCIOS", style="yellow"))
    for item in data["results"]:
        alert = item["report"]["alert"] if item["ok"] else {"tone": "red"}
        badge = BADGES[alert["tone"]] if item["ok"] else "×"
        console.print(Text(f"{badge} {item['name']}  {safe(compact_metric(item))}", style=COLORS[alert["tone"]]))
    if args.compact:
        return
    for item in data["results"]:
        if not item["ok"]:
            continue
        result = item["report"]
        alert = result["alert"]
        table = Table.grid(padding=(0, 2))
        table.add_column(style="bold")
        table.add_column(overflow="fold")
        table.add_row(Text(f"{BADGES[alert['tone']]} {safe(alert['label'])}", style=COLORS[alert["tone"]]))
        for label, value in result["fields"].items():
            table.add_row(Text(label), Text(safe(value)))
        if args.details:
            table.add_row(Text("Resumo"), Text(safe(result["summary"])))
            if alert.get("task"):
                table.add_row(Text("[ ] Triagem"), Text(safe(alert["task"])))
        console.print(Panel(table, title=Text(item["name"]), title_align="left",
                            border_style=COLORS[alert["tone"]], expand=False))
