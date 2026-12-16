"""Client for the authenticated Alt HTTP contract."""

import json
import re
from urllib.error import HTTPError, URLError
from urllib.parse import urlsplit, urlunsplit
from urllib.request import HTTPRedirectHandler, ProxyHandler, Request, build_opener

from ..core import InputError


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *_args, **_kwargs):
        # Redirects must never forward the API key to a second origin.
        return None


class RemoteClient:
    def __init__(self, address, token, timeout=180):
        try:
            url = urlsplit(address or "")
            _ = url.port
        except ValueError:
            raise InputError("URL do servidor Alt inválida.") from None
        loopback = url.hostname in {"localhost", "127.0.0.1", "::1"}
        if (not url.hostname or url.username is not None or url.password is not None
                or url.query or url.fragment or re.search(r"[\x00-\x20\x7f]", address or "")
                or url.scheme not in {"http", "https"}):
            raise InputError("URL do servidor Alt inválida.")
        if url.scheme == "http" and not loopback:
            raise InputError("Use HTTPS para servidores Alt fora do loopback.")
        if not token or not re.fullmatch(r"[!-~]{32,}", token):
            raise InputError("Configure ALT_API_KEY para acessar o servidor Alt.")
        self.base = urlunsplit((url.scheme, url.netloc, url.path.rstrip("/"), "", ""))
        self.headers = {"Authorization": f"Bearer {token}", "Accept": "application/json",
                        "Content-Type": "application/json"}
        self.timeout = timeout
        handlers = [NoRedirect()]
        if loopback:
            handlers.append(ProxyHandler({}))
        self.opener = build_opener(*handlers)

    def request(self, path, payload=None, *, partial_failure=False):
        body = json.dumps(payload).encode() if payload is not None else None
        request = Request(self.base + path, headers=self.headers, data=body)
        try:
            with self.opener.open(request, timeout=self.timeout) as response:
                return json.load(response)
        except HTTPError as error:
            with error:
                if partial_failure and error.code == 502:
                    try:
                        result = json.load(error)
                        if isinstance(result, dict) and isinstance(result.get("results"), list):
                            return result
                    except (ValueError, OSError):
                        pass
                if error.code == 401:
                    raise InputError("O servidor Alt recusou a chave de API.") from None
                if error.code == 400:
                    raise InputError("O servidor Alt rejeitou os parâmetros da consulta.") from None
                raise InputError(f"O servidor Alt respondeu com HTTP {error.code}.") from None
        except (URLError, OSError, ValueError, UnicodeError):
            raise InputError("Não foi possível obter uma resposta válida do servidor Alt.") from None

    def sources(self):
        return self.request("/v1/sources")

    def lookup(self, query):
        return self.request("/v1/lookup", query, partial_failure=True)

    def cves(self, options):
        return self.request("/v1/cves/search", options)
