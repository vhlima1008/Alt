"""Resolve configuração sem procurar credenciais no diretório de execução."""

import os
from pathlib import Path

from dotenv import load_dotenv


def load_config():
    explicit = os.getenv("ALT_ENV_FILE")
    root = Path(__file__).resolve().parent.parent
    local = root / ".env"
    config_home = Path(os.getenv("XDG_CONFIG_HOME") or Path.home() / ".config")
    if explicit:
        path = Path(explicit)
        if not path.is_file():
            raise ValueError("ALT_ENV_FILE não encontrado.")
    elif (root / "pyproject.toml").is_file() and local.is_file():
        path = local
    else:
        path = config_home / "alt" / ".env"
    load_dotenv(path, override=False, interpolate=False)


def enabled(mode):
    value = os.getenv(f"ALT_{mode}_ENABLED", "true" if mode == "CLI" else "false")
    if value not in ("true", "false"):
        raise ValueError(f"Configuração inválida para {mode}.")
    return value == "true"
