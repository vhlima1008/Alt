"""Resolve configuração sem procurar credenciais no diretório de execução."""

import os
from pathlib import Path

from dotenv import load_dotenv


def load_config(component=None):
    profile = os.getenv(f"ALT_{component}_ENV_FILE") if component else None
    explicit = profile or os.getenv("ALT_ENV_FILE")
    root = Path(__file__).resolve().parent.parent
    local = root / ".env"
    config_home = Path(os.getenv("XDG_CONFIG_HOME") or Path.home() / ".config")
    if explicit:
        path = Path(explicit)
        if not path.is_file():
            raise ValueError("Arquivo de configuração indicado não encontrado.")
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
