"""Linux CLI for reputation lookups, provider discovery and official CVEs."""

import argparse
from importlib.metadata import version
import json
import os
import re
import sys
from ..core import cves, cve_index, wazuh, wazuh_correlation
from ..config import enabled, load_config
from ..core import InputError, catalog, lookup, provider_environment
from .render import render, safe
from .remote import RemoteClient

class Parser(argparse.ArgumentParser):
    def error(self, message):
        raise InputError(message)


def json_flag(parser):
    parser.add_argument("-j", "--json", action="store_true", help="Emitir JSON.")


def transport_options(parser):
    modes = parser.add_mutually_exclusive_group()
    modes.add_argument("--local", dest="mode", action="store_const", const="local",
                       default=argparse.SUPPRESS, help="Consultar diretamente pelo Core.")
    modes.add_argument("--remote", dest="mode", action="store_const", const="remote",
                       default=argparse.SUPPRESS, help="Consultar uma instância do Alt Server.")
    parser.add_argument("--server-url", default=argparse.SUPPRESS, metavar="URL",
                        help="Endereço do Alt Server. Implica modo remoto na ausência de uma seleção explícita.")


def parser():
    root = Parser(prog="alt", description="Reputação de indicadores e CVEs oficiais.", allow_abbrev=False)
    root.add_argument("-V", "--version", action="version", version=f"Alt {version('alt-intelligence')}")
    transport_options(root)
    commands = root.add_subparsers(dest="command")
    sources = commands.add_parser("sources", help="Listar fontes.", allow_abbrev=False)
    transport_options(sources)
    json_flag(sources)
    reputation = commands.add_parser("lookup", help="Consultar reputação.", allow_abbrev=False)
    transport_options(reputation)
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
    transport_options(cve)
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
    cve.add_argument("--offset", type=int, help="Posição inicial em consultas ao índice.")
    cve.add_argument("--live", action="store_true", help="Consultar a fonte oficial diretamente.")
    json_flag(cve)
    sync = commands.add_parser("cve-sync", help="Atualizar o índice CVE local.", allow_abbrev=False)
    transport_options(sync)
    sync.add_argument("--rebuild", action="store_true", help="Reconstruir o catálogo com a versão oficial.")
    sync.add_argument("--enrich-only", action="store_true", help="Atualizar um lote de evidências pendentes.")
    sync.add_argument("--batch-size", type=int, default=5, help="CVEs pendentes por provedor, de 1 a 20.")
    sync.add_argument("--from", dest="start", metavar="DATA")
    sync.add_argument("--to", dest="end", metavar="DATA")
    json_flag(sync)
    wazuh_cmd = commands.add_parser("wazuh", help="Consultar o Wazuh em modo somente leitura.", allow_abbrev=False)
    transport_options(wazuh_cmd)
    actions = wazuh_cmd.add_subparsers(dest="action", required=True)
    agents = actions.add_parser("agents", help="Listar agentes do Manager.", allow_abbrev=False)
    json_flag(agents)
    details_cmd = actions.add_parser("agent", help="Consultar metadados ou inventário.", allow_abbrev=False)
    details_cmd.add_argument("agent")
    details_cmd.add_argument("--inventory", action="store_true")
    json_flag(details_cmd)
    scan = actions.add_parser("scan", help="Correlacionar um agente com o índice CVE.", allow_abbrev=False)
    scan.add_argument("--agent", required=True)
    scan.add_argument("-n", "--limit", type=int, default=100)
    json_flag(scan)
    tui = commands.add_parser("tui", help="Abrir o terminal interativo.", allow_abbrev=False)
    transport_options(tui)
    tui.add_argument("--demo", action="store_true", help="Preparar uma consulta com dados fictícios.")
    return root


def compatible_args(args):
    if not args:
        return args
    legacy = {"-ip": "--ip", "-domain": "--domain", "-hash": "--hash"}
    if "cve" in args:
        position = args.index("cve")
        result = args[:position + 1]
        seen = set()
        for token in args[position + 1:]:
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
    if "lookup" not in result and result[0].startswith("-") and any(arg.split("=", 1)[0] in ("--ip", "--domain", "--hash") for arg in result):
        return ["lookup", *result]
    return result


def cve_options(args):
    options = vars(args).copy()
    options["from"] = options.pop("start")
    options["to"] = options.pop("end")
    options["search"] = options.pop("search_by")
    return {key: value for key, value in options.items()
            if value is not None and key not in ("command", "json", "mode", "server_url")}


def cve_query(args, now=None):
    return cves.make_query(cve_options(args), now=now)


def remote_client(args):
    address = getattr(args, "server_url", None)
    mode = getattr(args, "mode", None) or ("remote" if address else os.getenv("ALT_MODE", "local"))
    if mode == "local":
        return None
    if mode != "remote":
        raise InputError("ALT_MODE deve ser local ou remote.")
    return RemoteClient(address or os.getenv("ALT_SERVER_URL"), os.getenv("ALT_API_KEY"))



def emit(data):
    print(json.dumps(data, ensure_ascii=False))


def main(argv=None):
    raw = sys.argv[1:] if argv is None else argv
    json_mode = "--json" in raw or "-j" in raw
    try:
        load_config("CLI")
        command = parser()
        args = command.parse_args(compatible_args(raw))
        if not enabled("CLI"):
            raise InputError("CLI desativada em ALT_CLI_ENABLED.")
        if args.command is None:
            command.print_help()
            return 0
        index_path = os.getenv("ALT_CVE_INDEX")
        remote = remote_client(args)
        if args.command == "tui":
            if not sys.stdin.isatty() or not sys.stdout.isatty():
                raise InputError("Execute alt tui em um terminal interativo.")
            try:
                from .tui import AltApp, QueryService
            except ModuleNotFoundError as error:
                if error.name != "textual":
                    raise
                raise InputError("Instale o extra tui para executar alt tui.") from None
            AltApp(QueryService(remote), demo=args.demo).run()
        elif args.command == "cve-sync":
            if remote:
                raise InputError("cve-sync opera no host do índice. Use --local.")
            if not index_path:
                raise InputError("Configure ALT_CVE_INDEX com o caminho do arquivo SQLite.")
            if args.enrich_only:
                if args.rebuild:
                    raise InputError("Escolha --rebuild ou --enrich-only.")
                period = cves.make_query({key: value for key, value in
                                         (("from", args.start), ("to", args.end)) if value is not None})
                result = cve_index.refresh(index_path, limit=args.batch_size,
                                           nvd_key=provider_environment().get("NVD_API_KEY"),
                                           start=period.start, end=period.end)
            else:
                if args.start or args.end:
                    raise InputError("Datas se aplicam somente com --enrich-only.")
                result = cve_index.sync(index_path, rebuild=args.rebuild)
            emit(result)
        elif args.command == "wazuh":
            if args.action == "agents":
                data = remote.request("/v1/agents") if remote else wazuh.Manager(os.environ).agents()
            else:
                identifier = wazuh.agent_id(args.agent)
                route = f"/v1/agents/{identifier}"
                if args.action == "scan":
                    data = (remote.request(route + "/scan", {"limit": args.limit}) if remote
                            else wazuh_correlation.scan(identifier, limit=args.limit))
                elif args.inventory:
                    data = remote.request(route + "/inventory") if remote else wazuh.snapshot(identifier)
                else:
                    data = remote.request(route) if remote else wazuh.Manager(os.environ).agents(identifier)
            if args.json or args.action == "agent" and args.inventory:
                emit(data)
            elif args.action == "scan":
                agent = data["agent"]
                print(safe(f"Wazuh · agente {agent['id']} · {data['status']} · {len(data['results'])} de {data['total']}"))
                for finding in data["results"]:
                    software = finding["package"]
                    score = ((finding.get("cve") or {}).get("cvss") or {}).get("score")
                    print(safe(f"{finding['status']:22} {finding['id']}  {software.get('name') or '—'} "
                               f"{software.get('version') or '—'}  CVSS {score if score is not None else '—'}"))
            else:
                for agent in data["agents"]:
                    print(safe(f"{agent.get('id', '—')}  {agent.get('name', '—')}  {agent.get('status', '—')}"))
        elif args.command == "sources":
            sources = remote.sources() if remote else catalog(provider_environment())
            if args.json:
                emit(sources)
            else:
                for item in sources:
                    state = "ativa" if item["configured"] else "sem chave"
                    print(f"{item['id']:15} {state:9} {', '.join(item['accepts'])}")
        elif args.command == "cve":
            data = (remote.cves(cve_options(args)) if remote else
                    cves.search(cve_query(args), nvd_key=provider_environment().get("NVD_API_KEY"),
                                index_path=index_path))
            if args.json:
                emit(data)
            else:
                print(f"Alt CVE · {data['ref']} · {len(data['results'])} de {data['total']}")
                if "index" in data:
                    index = data["index"]
                    print(f"Índice: {index['status']} · Após filtros: {data['filtered_total']} · "
                          f"Posição: {index['offset']}")
                    for source, coverage in index["sources"].items():
                        print(f"  {source}: {coverage['current']} atuais, {coverage['stale']} desatualizados, "
                              f"{coverage['unknown']} desconhecidos")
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
                                print(safe(f"  {key}: {source['status']} ({source.get('error', 'sem evidência')})"))
                            if source.get("stale"):
                                print(safe(f"  {key}: evidência desatualizada"))
        else:
            kind, value = next((key, getattr(args, key)) for key in ("ip", "domain", "hash")
                               if getattr(args, key) is not None)
            query = {"type": kind, "value": value, "demo": args.demo,
                     "sources": [s.strip() for s in args.source.split(",")] if args.source else "all"}
            data = remote.lookup(query) if remote else lookup(query, provider_environment())
            if args.json:
                emit(data)
            else:
                render(data, args)
            return int(any(not r["ok"] for r in data["results"]))
        return 0
    except (ValueError, OverflowError, cves.SourceError, wazuh.WazuhError) as error:
        print(json.dumps({"error": str(error)}, ensure_ascii=False) if json_mode else str(error), file=sys.stderr)
        return 2
    except KeyboardInterrupt:
        return 130


if __name__ == "__main__":
    sys.exit(main())
