"""Linux CLI for reputation lookups, provider discovery and official CVEs."""

import argparse
from importlib.metadata import version
import json
import os
import re
import sys
import unicodedata

from rich.console import Console
from rich.panel import Panel
from rich.table import Table
from rich.text import Text

from . import cves
from .config import enabled, load_config
from .core import InputError, catalog, lookup

COLORS = {"red": "bright_red", "orange": "yellow", "blue": "cyan",
          "green": "green", "grey": "bright_black"}
BADGES = {"red": "!", "orange": "▲", "blue": "i", "green": "✓", "grey": "?"}


class Parser(argparse.ArgumentParser):
    def error(self, message):
        raise InputError(message)


def json_flag(parser):
    parser.add_argument("-j", "--json", action="store_true", help="Emitir JSON.")


def parser():
    root = Parser(prog="alt", description="Reputação de indicadores e CVEs oficiais.", allow_abbrev=False)
    root.add_argument("-V", "--version", action="version", version=f"Alt {version('alt-intelligence')}")
    commands = root.add_subparsers(dest="command")
    sources = commands.add_parser("sources", help="Listar fontes.", allow_abbrev=False)
    json_flag(sources)
    reputation = commands.add_parser("lookup", help="Consultar reputação.", allow_abbrev=False)
    indicator = reputation.add_mutually_exclusive_group(required=True)
    indicator.add_argument("-i", "--ip", metavar="IP")
    indicator.add_argument("-d", "--domain", metavar="DOMÍNIO")
    indicator.add_argument("-H", "--hash", metavar="HASH")
    selection = reputation.add_mutually_exclusive_group()
    selection.add_argument("-s", "--source", metavar="LISTA", help="Fontes separadas por vírgula.")
    selection.add_argument("-a", "--all-sources", action="store_true", help="Todas as fontes compatíveis (padrão).")
    output = reputation.add_mutually_exclusive_group()
    json_flag(output)
    output.add_argument("--compact", action="store_true")
    output.add_argument("--details", action="store_true")
    reputation.add_argument("--no-color", action="store_true")
    reputation.add_argument("--demo", action="store_true", help="Dados fictícios, sem consultas externas.")
    cve = commands.add_parser("cve", help="Consultar registros oficiais de CVE.", allow_abbrev=False)
    cve.add_argument("id", nargs="?", metavar="CVE-ID")
    release = cve.add_mutually_exclusive_group()
    release.add_argument("--latest", action="store_const", const="latest", dest="release")
    release.add_argument("--release", metavar="TAG")
    cve.add_argument("--schema", metavar="VERSÃO")
    cve.add_argument("-s", "--search-by", metavar="TEXTO")
    cve.add_argument("-a", "--assigner", metavar="CNA")
    cve.add_argument("--since", metavar="PERÍODO", help="Janela relativa, como 24h, 2d ou 1w.")
    cve.add_argument("--from", dest="start", metavar="DATA")
    cve.add_argument("--to", dest="end", metavar="DATA")
    cve.add_argument("-n", "--limit", type=int, default=20)
    cve.add_argument("--enrich", action="store_true", help="Incluir evidências e registro original.")
    cve.add_argument("--candidate-limit", type=int, help="Registros recentes elegíveis para enriquecimento (1–20).")
    cve.add_argument("--min-cvss", type=float)
    cve.add_argument("--min-epss", type=float, help="Probabilidade entre 0 e 1.")
    cve.add_argument("--kev", action=argparse.BooleanOptionalAction, default=None)
    cve.add_argument("--severity", choices=("none", "low", "medium", "high", "critical"), type=str.lower)
    cve.add_argument("--sort", choices=("date", "cvss", "epss", "kev", "severity"))
    cve.add_argument("--order", choices=("asc", "desc"))
    json_flag(cve)
    return root


def compatible_args(args):
    if not args:
        return args
    legacy = {"-ip": "--ip", "-domain": "--domain", "-hash": "--hash"}
    if args[0] == "cve":
        result = [args[0]]
        seen = set()
        for token in args[1:]:
            if re.fullmatch(r"--[1-9]\d*[hdw]", token):
                token = "--since=" + token[2:]
            elif re.fullmatch(r"--5\.\d+\.\d+", token):
                token = "--schema=" + token[2:]
            flag = token.split("=", 1)[0]
            if flag in {"--since", "--schema"}:
                if flag in seen:
                    raise InputError(f"Filtro repetido: {flag}.")
                seen.add(flag)
            result.append(token)
        return result
    if "--list-sources" in args:
        return ["sources", *(arg for arg in args if arg != "--list-sources")]
    result = [legacy.get(arg, arg) for arg in args]
    if result[0].startswith("-") and any(arg.split("=", 1)[0] in ("--ip", "--domain", "--hash") for arg in result):
        return ["lookup", *result]
    return result


def cve_query(args, now=None):
    options = vars(args).copy()
    options["from"] = options.pop("start")
    options["to"] = options.pop("end")
    options["search"] = options.pop("search_by")
    return cves.make_query(
        {key: value for key, value in options.items() if value is not None and key not in ("command", "json")},
        now=now,
    )


def safe(value):
    return "".join(" " if unicodedata.category(char) in ("Cc", "Cf") else char for char in str(value))


def compact_metric(item):
    if not item["ok"]:
        return item["error"]
    fields = item["report"]["fields"]
    source = item["source"]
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


def emit(data):
    print(json.dumps(data, ensure_ascii=False))


def main(argv=None):
    raw = sys.argv[1:] if argv is None else argv
    json_mode = "--json" in raw or "-j" in raw
    try:
        load_config()
        command = parser()
        args = command.parse_args(compatible_args(raw))
        if not enabled("CLI"):
            raise InputError("CLI desativada em ALT_CLI_ENABLED.")
        if args.command is None:
            command.print_help()
            return 0
        if args.command == "sources":
            sources = catalog()
            if args.json:
                emit(sources)
            else:
                for item in sources:
                    state = "ativa" if item["configured"] else "sem chave"
                    print(f"{item['id']:15} {state:9} {', '.join(item['accepts'])}")
        elif args.command == "cve":
            data = cves.search(cve_query(args), nvd_key=os.getenv("NVD_API_KEY"))
            if args.json:
                emit(data)
            else:
                print(f"Alt CVE · {data['ref']} · {len(data['results'])} de {data['total']}")
                if "candidates_evaluated" in data:
                    print(f"Candidatos avaliados: {data['candidates_evaluated']} de {data['total']} · "
                          f"Após filtros: {data['filtered_total']}")
                for item in data["results"]:
                    parts = [item["id"], (item["published"] or "")[:10], item["assigner"], item["title"]]
                    print(safe(" · ".join(filter(None, parts))))
                    print(f"  {item['url']}")
                    if "enrichment" in item:
                        evidence = item["enrichment"]
                        selected = evidence["selected_cvss"]
                        epss = (evidence["epss"] or {}).get("probability")
                        kev = evidence["kev"]["listed"]
                        cvss = f"{selected['score']} ({selected['version']}, {selected['source']})" if selected else "indisponível"
                        probability = f"{epss:.2%}" if epss is not None else "indisponível"
                        listed = "listado" if kev is True else "não listado" if kev is False else "indisponível"
                        print(safe(f"  CVSS {cvss} · EPSS {probability} · KEV {listed}"))
                        for key, source in evidence["sources"].items():
                            if source["status"] in {"unavailable", "rate_limited", "invalid"}:
                                print(safe(f"  {key}: {source['status']} ({source['error']})"))
        else:
            kind, value = next((key, getattr(args, key)) for key in ("ip", "domain", "hash")
                               if getattr(args, key) is not None)
            data = lookup({"type": kind, "value": value, "demo": args.demo,
                           "sources": [s.strip() for s in args.source.split(",")] if args.source else "all"})
            if args.json:
                emit(data)
            else:
                render(data, args)
            return int(any(not r["ok"] for r in data["results"]))
        return 0
    except (ValueError, OverflowError, cves.SourceError) as error:
        print(json.dumps({"error": str(error)}, ensure_ascii=False) if json_mode else str(error), file=sys.stderr)
        return 2
    except KeyboardInterrupt:
        return 130


if __name__ == "__main__":
    sys.exit(main())
