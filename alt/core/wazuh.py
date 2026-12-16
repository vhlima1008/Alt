"""Read-only Wazuh inventory and vulnerability correlation."""

import base64
from concurrent.futures import ThreadPoolExecutor
import json
import os
import re
import ssl
from urllib.error import HTTPError, URLError
from urllib.parse import urlencode, urlsplit
from urllib.request import HTTPSHandler, Request, build_opener

from . import InputError, NoRedirect
from .cves import ID

AGENT_ID = re.compile(r"[a-zA-Z0-9_-]{1,64}", re.ASCII)
INVENTORY = {"packages": "wazuh-states-inventory-packages*",
             "system": "wazuh-states-inventory-system*",
             "hotfixes": "wazuh-states-inventory-hotfixes*"}
VULNERABILITIES = "wazuh-states-vulnerabilities*"


class WazuhError(Exception):
    """Wazuh could not provide the requested evidence."""


def agent_id(value):
    if not isinstance(value, str) or not AGENT_ID.fullmatch(value):
        raise InputError("ID de agente Wazuh inválido.")
    return value


def nested(value, path):
    if not isinstance(value, dict):
        return None
    if path in value:
        return value[path]
    head, _, tail = path.partition(".")
    child = value.get(head)
    return nested(child, tail) if tail else child


def pick(value, *paths):
    return next((found for path in paths if (found := nested(value, path)) is not None), None)


def endpoint(env, prefix):
    url = env.get(f"ALT_WAZUH_{prefix}_URL", "")
    username = env.get(f"ALT_WAZUH_{prefix}_USER", "")
    password = env.get(f"ALT_WAZUH_{prefix}_PASSWORD", "")
    try:
        parsed = urlsplit(url)
    except ValueError:
        raise InputError("URL do Wazuh inválida.") from None
    if (parsed.scheme != "https" or not parsed.hostname or parsed.username is not None
            or parsed.password is not None or parsed.query or parsed.fragment
            or re.search(r"[\x00-\x20\x7f]", url) or not username or not password):
        raise InputError(f"Configure URL HTTPS e credenciais do Wazuh {prefix}.")
    ca = env.get(f"ALT_WAZUH_{prefix}_CA") or None
    try:
        context = ssl.create_default_context(cafile=ca)
    except (OSError, ValueError):
        raise InputError(f"Não foi possível carregar a CA do Wazuh {prefix}.") from None
    credential = base64.b64encode(f"{username}:{password}".encode()).decode("ascii")
    return url.rstrip("/"), "Basic " + credential, build_opener(NoRedirect(), HTTPSHandler(context=context))


def request(connection, method, path, payload=None, *, raw=False, auth=None):
    base, credential, opener = connection
    headers = {"Authorization": auth or credential, "Accept": "application/json"}
    body = None
    if payload is not None:
        body = json.dumps(payload).encode()
        headers["Content-Type"] = "application/json"
    try:
        with opener.open(Request(base + path, data=body, headers=headers, method=method), timeout=15) as response:
            data = response.read(12 * 1024 * 1024 + 1)
        if len(data) > 12 * 1024 * 1024:
            raise WazuhError("Resposta Wazuh excedeu o limite.")
        return data.decode().strip() if raw else json.loads(data)
    except HTTPError as error:
        error.close()
        raise WazuhError(f"Wazuh respondeu com HTTP {error.code}.") from None
    except (URLError, OSError, ValueError):
        raise WazuhError("Resposta Wazuh indisponível ou inválida.") from None


class Manager:
    def __init__(self, env):
        self.connection = endpoint(env, "MANAGER")
        self.token = None

    def get(self, path):
        if self.token is None:
            self.token = request(self.connection, "POST", "/security/user/authenticate?raw=true", raw=True)
            if not re.fullmatch(r"[A-Za-z0-9_.-]{8,16384}", self.token):
                raise WazuhError("O Manager retornou uma sessão inválida.")
        return request(self.connection, "GET", path, auth="Bearer " + self.token)

    def version(self):
        response = self.get("/")
        value = pick(response, "data.api_version")
        return value if isinstance(value, str) and re.fullmatch(r"\d+\.\d+\.\d+[a-zA-Z0-9.-]*", value) else None

    def agents(self, identifier=None, limit=100, offset=0):
        if (type(limit) is not int or not 1 <= limit <= 500
                or type(offset) is not int or not 0 <= offset <= 100000):
            raise InputError("Paginação Wazuh inválida.")
        params = {"limit": limit, "offset": offset}
        if identifier is not None:
            params["agents_list"] = agent_id(identifier)
        response = self.get("/agents?" + urlencode(params))
        try:
            if response.get("error"):
                raise WazuhError("O Manager não concluiu a consulta de agentes.")
            data = response["data"]
            rows = [{key: entry[key] for key in ("id", "name", "status", "version", "os", "group", "lastKeepAlive")
                     if key in entry} for entry in data["affected_items"]]
            if identifier is not None:
                rows = [row for row in rows if row.get("id") == identifier]
            return {"agents": rows, "total": data["total_affected_items"], "offset": offset, "limit": limit}
        except (TypeError, KeyError, AttributeError):
            raise WazuhError("Formato de agentes do Manager não reconhecido.") from None


class Indexer:
    def __init__(self, env):
        self.connection = endpoint(env, "INDEXER")
        self.cluster = env.get("ALT_WAZUH_CLUSTER") or None

    def state(self, index, identifier):
        agent_id(identifier)
        if index not in (*INVENTORY.values(), VULNERABILITIES):
            raise InputError("Índice Wazuh fora do escopo permitido.")
        fields = ("wazuh.agent.id", "agent.id")
        filters = [{"bool": {"should": [{"term": {field: identifier}} for field in fields],
                             "minimum_should_match": 1}}]
        if self.cluster:
            filters.append({"term": {"wazuh.cluster.name": self.cluster}})
        rows, total = [], 0
        clusters = set()
        identities = set()
        for offset in range(0, 5000, 500):
            body = {"size": 500, "from": offset, "track_total_hits": True,
                    "query": {"bool": {"filter": filters}}, "sort": [{"_doc": "asc"}],
                    "_source": ["agent.id", "wazuh.agent.id", "wazuh.cluster.name", "package",
                                "host.os", "hotfix", "vulnerability"]}
            response = request(self.connection, "POST", f"/{index}/_search?allow_no_indices=false&ignore_unavailable=false", body)
            try:
                if response.get("timed_out") or response.get("_shards", {}).get("failed"):
                    raise WazuhError("O Indexer retornou uma busca incompleta.")
                hit_data = response["hits"]
                raw_total = hit_data["total"]
                total = raw_total["value"] if isinstance(raw_total, dict) else raw_total
                hits = hit_data["hits"]
                for hit in hits:
                    source = hit["_source"]
                    ids = {pick(source, field) for field in fields} - {None}
                    if ids != {identifier}:
                        raise WazuhError("O Indexer retornou uma evidência fora do agente solicitado.")
                    cluster = pick(source, "wazuh.cluster.name")
                    if self.cluster and cluster != self.cluster:
                        raise WazuhError("O Indexer retornou uma evidência fora do cluster solicitado.")
                    if cluster:
                        clusters.add(cluster)
                    key = (hit.get("_index"), hit.get("_id"))
                    if all(key):
                        if key in identities:
                            continue
                        identities.add(key)
                    rows.append(source)
                if len(hits) < 500 or len(rows) >= total:
                    break
            except (TypeError, KeyError, AttributeError):
                raise WazuhError("Formato de estado do Indexer não reconhecido.") from None
        if len(clusters) > 1:
            raise WazuhError("ID de agente aparece em mais de um cluster. Configure ALT_WAZUH_CLUSTER.")
        return rows, total, clusters


def package(row):
    return {key: pick(row, f"package.{key}") for key in ("name", "version", "vendor", "type", "architecture")}


def snapshot(identifier, env=None, detections=False):
    env = os.environ if env is None else env
    identifier = agent_id(identifier)
    manager = Manager(env)
    result = manager.agents(identifier, limit=1)
    if not result["agents"]:
        raise InputError("Agente Wazuh não encontrado.")
    agent = result["agents"][0]
    try:
        manager_version = manager.version()
    except WazuhError:
        manager_version = None
    indexer = Indexer(env)
    wanted = {**INVENTORY, **({"vulnerabilities": VULNERABILITIES} if detections else {})}
    output = {"agent": agent, "manager_version": manager_version, "sources": {}, "packages": [], "system": [], "hotfixes": [], "vulnerabilities": []}
    all_clusters = set()
    with ThreadPoolExecutor(max_workers=4) as pool:
        jobs = {name: pool.submit(indexer.state, index, identifier) for name, index in wanted.items()}
        for name, job in jobs.items():
            try:
                rows, total, clusters = job.result()
            except WazuhError as error:
                output["sources"][name] = {"status": "unavailable", "error": str(error)}
                continue
            all_clusters.update(clusters)
            output["sources"][name] = {"status": "partial" if len(rows) < total else "available",
                                       "total": total, "returned": len(rows)}
            if name == "packages":
                output[name] = [package(row) for row in rows]
            elif name == "system":
                output[name] = [pick(row, "host.os") or {} for row in rows]
            elif name == "hotfixes":
                output[name] = [pick(row, "hotfix.name", "hotfix.id", "hotfix") for row in rows]
            else:
                for row in rows:
                    identifier_value = pick(row, "vulnerability.id")
                    if isinstance(identifier_value, str) and ID.fullmatch(identifier_value):
                        output[name].append({"id": identifier_value, "package": package(row),
                                             "severity": pick(row, "vulnerability.severity")})
                    else:
                        output["sources"][name]["status"] = "partial"
    if len(all_clusters) > 1:
        raise WazuhError("A coleta cruza clusters. Configure ALT_WAZUH_CLUSTER.")
    output["status"] = "complete" if all(source["status"] == "available" for source in output["sources"].values()) else "partial"
    return output
