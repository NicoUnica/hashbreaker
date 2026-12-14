from __future__ import annotations

import os
from dataclasses import asdict, dataclass
from pathlib import Path

from ..i18n import DEFAULT_LANGUAGE, tr
from .local_storage import exclusive_access, read_small_json, write_json


def data_directory() -> Path:
    override = os.environ.get("HASHBREAKER_HOME")
    if override:
        return Path(override).expanduser()
    local_app_data = os.environ.get("LOCALAPPDATA")
    if local_app_data:
        return Path(local_app_data) / "HashBreaker"
    return Path.home() / ".hashbreaker"


@dataclass
class Settings:
    minimum_length: int = 15
    show_system_metrics: bool = True
    language: str = DEFAULT_LANGUAGE


def load_settings() -> Settings:
    path = data_directory() / "settings.json"
    try:
        values = read_small_json(path, 4096)
    except FileNotFoundError:
        return Settings()
    if not isinstance(values, dict) or values.keys() - Settings.__dataclass_fields__.keys():
        raise ValueError(tr("Configuración no válida."))
    settings = Settings(**values)
    if type(settings.minimum_length) is not int or not 8 <= settings.minimum_length <= 128:
        raise ValueError(tr("Longitud mínima no válida."))
    if type(settings.show_system_metrics) is not bool:
        raise ValueError(tr("Preferencia de métricas no válida."))
    if settings.language not in ("es", "en"):
        raise ValueError(tr("Idioma no válido."))
    return settings


def save_language(language: str) -> None:
    if language not in ("es", "en"):
        raise ValueError(tr("Idioma no válido."))
    path = data_directory() / "settings.json"
    with exclusive_access(path):
        settings = load_settings()
        settings.language = language
        write_json(path, asdict(settings))


def save_metrics(enabled: bool) -> None:
    if type(enabled) is not bool:
        raise ValueError(tr("Preferencia de métricas no válida."))
    path = data_directory() / "settings.json"
    with exclusive_access(path):
        settings = load_settings()
        settings.show_system_metrics = enabled
        write_json(path, asdict(settings))
