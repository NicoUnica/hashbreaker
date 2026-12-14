from __future__ import annotations

from datetime import datetime
from pathlib import Path
from typing import Any

from ..i18n import tr
from .audit import MAX_ANALYZED_LENGTH, rating_for_score
from .config import data_directory
from .local_storage import exclusive_access, read_small_json, write_json


def history_path() -> Path:
    return data_directory() / "strength-history.json"


_LIMIT = 100
_FIELDS = {"model", "score", "rating", "length", "created_at"}


def _validate_record(row: object) -> None:
    if not isinstance(row, dict) or row.keys() != _FIELDS:
        raise ValueError(tr("Campos de historial no válidos."))
    length, score, stamp = row["length"], row["score"], row["created_at"]
    if type(length) is not int or not 1 <= length <= 2**63 - 1:
        raise ValueError(tr("Longitud no válida."))
    if length <= MAX_ANALYZED_LENGTH:
        if type(score) is not int or not 0 <= score <= 4 or row["model"] != "zxcvbn-0-4":
            raise ValueError(tr("Puntuación o modelo no válido."))
    elif score is not None or row["model"] is not None:
        raise ValueError(tr("La longitud excede el límite del modelo."))
    if row["rating"] != rating_for_score(score):
        raise ValueError(tr("Valoración incoherente."))
    if not isinstance(stamp, str) or not stamp.endswith("+00:00") or (
        datetime.fromisoformat(stamp).isoformat(timespec="seconds") != stamp
    ):
        raise ValueError(tr("Fecha del historial no válida."))


def _read_history(path: Path) -> list[dict[str, Any]]:
    try:
        payload = read_small_json(path, 64 * 1024)
    except FileNotFoundError:
        return []
    if not isinstance(payload, list) or len(payload) > _LIMIT:
        raise ValueError(tr("El historial no tiene el formato esperado."))
    for row in payload:
        _validate_record(row)
    return payload


def append_history(record: dict[str, Any]) -> None:
    _validate_record(record)
    path = history_path()
    with exclusive_access(path):
        rows = _read_history(path)
        rows.append(record)
        write_json(path, rows[-_LIMIT:])


def clear_history() -> None:
    path = history_path()
    with exclusive_access(path):
        path.unlink(missing_ok=True)
