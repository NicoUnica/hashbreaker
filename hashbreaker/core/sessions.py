from __future__ import annotations

import base64
import hashlib
import json
import os
import re
import uuid
from collections.abc import Callable
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from ..i18n import choose, tr
from .checksums import file_stamp
from .config import data_directory
from .hashing import MODES, parse_target, target_label
from .local_storage import exclusive_access, parse_json, protect_for_user, write_json


_SESSION_ID = re.compile(r"[a-f0-9]{12}")
_SESSION_VERSION = 4
_STATES = {"new", "running", "complete", "exhausted", "paused", "error"}
_INPUTS = {
    "wordlist": ("wordlist", "rules"),
    "mask": (),
    "combinator": ("left", "right"),
    "hybrid-prefix": ("wordlist",),
    "hybrid-suffix": ("wordlist",),
}


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _protect_json(value: Any) -> str:
    plaintext = json.dumps(value, ensure_ascii=False).encode("utf-8")
    return base64.b64encode(protect_for_user(plaintext)).decode("ascii")


def _unprotect_json(value: str) -> Any:
    return parse_json(protect_for_user(base64.b64decode(value, validate=True), decrypt=True))


def _record_digest(record: dict[str, Any]) -> str:
    fields = {key: value for key, value in record.items() if key != "protected_digest"}
    try:
        raw = json.dumps(fields, sort_keys=True, separators=(",", ":"), allow_nan=False)
    except RecursionError as error:
        raise ValueError(tr("Estructura de sesión no válida")) from error
    return hashlib.sha256(raw.encode("ascii")).hexdigest()


def _protect_record(record: dict[str, Any]) -> None:
    options = record.pop("attack_options")
    record["protected_options"] = _protect_json({
        "session_id": record["session_id"], "options": options, "version": _SESSION_VERSION,
    })
    results = record.pop("cracked", None)
    if results:
        record["protected_results"] = _protect_json(results)
    record["version"] = _SESSION_VERSION
    # Verify integrity without decrypting private fields.
    record["protected_digest"] = _protect_json(_record_digest(record))


def session_directory() -> Path:
    return data_directory() / "sessions"


def session_path(session_id: str) -> Path:
    if not _SESSION_ID.fullmatch(session_id):
        raise ValueError(tr("El ID de sesión no tiene un formato válido"))
    return session_directory() / f"{session_id}.json"


@dataclass(frozen=True)
class SourceFingerprint:
    sha256: str
    size: int


def _fingerprint(
    path: Path, cancel_requested: Callable[[], bool] | None = None,
) -> tuple[SourceFingerprint, tuple[int, int, int, int]]:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        before = file_stamp(os.fstat(stream.fileno()))
        while chunk := stream.read(1024 * 1024):
            digest.update(chunk)
            if cancel_requested is not None and cancel_requested():
                raise KeyboardInterrupt
        if before != file_stamp(os.fstat(stream.fileno())) or before != file_stamp(path.stat()):
            raise ValueError(tr("El archivo cambió mientras HashBreaker lo verificaba: {path}").format(path=path))
    return SourceFingerprint(digest.hexdigest(), before[2]), before


@dataclass
class SessionState:
    mode_name: str
    attack_name: str
    attack_options: dict[str, Any]
    target_lines: list[str]
    backend: str = "auto"
    session_id: str = field(default_factory=lambda: uuid.uuid4().hex[:12])
    next_index: int = 0
    cracked: dict[str, str] = field(default_factory=dict)
    state: str = "new"
    created_at: str = field(default_factory=_now)
    updated_at: str = field(default_factory=_now)
    source_fingerprints: dict[str, SourceFingerprint] | None = None

    @property
    def path(self) -> Path:
        return session_path(self.session_id)

    def verify_inputs(self, *, cancel_requested: Callable[[], bool] | None = None) -> dict[Path, tuple[int, int, int, int]]:
        sources = {key: value for key in _INPUTS[self.attack_name] if (value := self.attack_options.get(key))}
        old = self.source_fingerprints
        if sources and old is None and self.next_index:
            raise ValueError(tr("Esta sesión antigua no tiene huellas de entrada. Crea un trabajo nuevo con los archivos actuales."))
        if old is not None and set(old) != set(sources):
            raise ValueError(tr("Los archivos guardados no coinciden con las huellas de la sesión."))
        fingerprints: dict[str, SourceFingerprint] = {}
        stamps = {}
        for key, name in sources.items():
            path = Path(name).expanduser().resolve(strict=True)
            fingerprint, stamp = _fingerprint(path, cancel_requested)
            if old is not None and old[key] != fingerprint:
                raise ValueError(tr("El archivo cambió desde que se guardó la sesión: {path}").format(path=path))
            self.attack_options[key] = str(path)
            fingerprints[key] = fingerprint
            stamps[path] = stamp
        self.source_fingerprints = fingerprints
        return stamps

    def save(self) -> None:
        self.updated_at = _now()
        record = vars(self).copy()
        sources = self.source_fingerprints
        record["source_fingerprints"] = {key: asdict(value) for key, value in sources.items()} if sources is not None else None
        _protect_record(record)
        write_json(self.path, record)


def verify_input_stamps(stamps: dict[Path, tuple[int, int, int, int]]) -> None:
    for path, expected in stamps.items():
        if file_stamp(path.stat()) != expected:
            raise ValueError(tr("El archivo cambió durante el trabajo: {path}").format(path=path))


def _validate_options(options: object, attack_name: str, sources: dict[str, Any] | None) -> None:
    if not isinstance(options, dict):
        raise ValueError(tr("Las opciones del trabajo no son válidas"))
    required = set(_INPUTS[attack_name]) - {"rules"}
    if attack_name in {"mask", "hybrid-prefix", "hybrid-suffix"}:
        required.add("mask")
    if any(not isinstance(options.get(key), str) for key in required):
        raise ValueError(tr("Falta una opción necesaria"))
    if options.get("rules") is not None and not isinstance(options["rules"], str):
        raise ValueError(tr("La ruta de reglas no es válida"))
    if type(options.get("reverse", False)) is not bool:
        raise ValueError(tr("El orden de las listas no es válido"))
    custom = options.get("custom", {})
    if not isinstance(custom, dict) or any(
        key not in {"1", "2", "3", "4"} or not isinstance(value, str) or not value
        for key, value in custom.items()
    ):
        raise ValueError(tr("El conjunto de caracteres guardado no es válido"))

    if sources is not None and any(not Path(options.get(key, "") or "").is_absolute() for key in sources):
        raise ValueError(tr("Una ruta con huella guardada debe ser absoluta"))


def _read_record(path: Path) -> dict[str, Any]:
    if path.is_symlink():
        raise ValueError(tr("No se admiten enlaces de sesión"))
    data = parse_json(path.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise ValueError(tr("La sesión guardada no es válida"))
    version = data.get("version", 1)
    if type(version) is not int or version not in (1, 2, 3, _SESSION_VERSION):
        raise ValueError(tr("Versión de sesión no reconocida"))
    allowed = set(SessionState.__dataclass_fields__) | {"version", "protected_options", "protected_results"}
    if version == _SESSION_VERSION:
        allowed.add("protected_digest")
        seal = data.get("protected_digest")
        if not isinstance(seal, str) or not seal or _unprotect_json(seal) != _record_digest(data):
            raise ValueError(tr("Los datos protegidos no corresponden a esta sesión"))
    if data.keys() - allowed:
        raise ValueError(tr("Campos de sesión no reconocidos"))
    if not _SESSION_ID.fullmatch(path.stem) or data.get("session_id") != path.stem:
        raise ValueError(tr("El identificador no coincide con el archivo de sesión"))
    for key in ("mode_name", "attack_name", "backend", "created_at", "updated_at", "state"):
        if not isinstance(data.get(key), str):
            raise ValueError(choose(f"Campo de sesión inválido: {key}", f"Invalid session field: {key}"))
    for key in ("created_at", "updated_at"):
        if datetime.fromisoformat(data[key]).tzinfo is None:
            raise ValueError(choose(f"Falta la zona horaria en {key}", f"Missing time zone in {key}"))
    if data["mode_name"] not in MODES or data["attack_name"] not in _INPUTS:
        raise ValueError(tr("El formato o el tipo de trabajo guardado no es válido"))
    if data["backend"] not in {"auto", "gpu", "cpu"} or data["state"] not in _STATES:
        raise ValueError(tr("El dispositivo o el estado guardado no es válido"))
    if type(data.get("next_index")) is not int or not 0 <= data["next_index"] < 2**64:
        raise ValueError(tr("El progreso guardado está fuera de rango"))

    targets = data.get("target_lines")
    if not isinstance(targets, list) or not targets or not all(isinstance(line, str) for line in targets):
        raise ValueError(tr("La lista de hashes de la sesión no es válida"))
    if any(target_label(parse_target(line, data["mode_name"])) != line for line in targets):
        raise ValueError(tr("La sesión contiene un hash guardado sin formato canónico"))

    paths = _INPUTS[data["attack_name"]]
    sources = data.get("source_fingerprints")
    if sources is not None:
        if not isinstance(sources, dict) or any(
            key not in paths or not isinstance(value, dict)
            or not isinstance(value.get("sha256"), str) or not re.fullmatch(r"[a-f0-9]{64}", value["sha256"])
            or type(value.get("size")) is not int or value["size"] < 0
            for key, value in sources.items()
        ):
            raise ValueError(tr("Las huellas de entrada guardadas no son válidas"))
    if sources is not None and any(set(value) != {"sha256", "size"} for value in sources.values()):
        raise ValueError(tr("Campos de huella no reconocidos"))
    if version >= 3:
        protected_options = data.get("protected_options")
        if not isinstance(protected_options, str) or not protected_options or "attack_options" in data:
            raise ValueError(tr("Las opciones protegidas del trabajo no son válidas"))
    else:
        if "protected_options" in data:
            raise ValueError(tr("La versión no coincide con las opciones protegidas"))
        _validate_options(data.get("attack_options"), data["attack_name"], sources)

    if "protected_results" in data and (
        version == 1 or not isinstance(data["protected_results"], str) or not data["protected_results"]
    ):
        raise ValueError(tr("Los resultados protegidos no son válidos"))
    if version >= 2 and "cracked" in data:
        raise ValueError(tr("La sesión contiene resultados sin protección"))
    return data


def _read_results(record: dict[str, Any]) -> dict[str, str]:
    encrypted = record.get("protected_results")
    results = record.get("cracked", {}) if encrypted is None else _unprotect_json(encrypted)
    targets = set(record["target_lines"])
    if not isinstance(results, dict) or any(
        key not in targets or not isinstance(value, str) for key, value in results.items()
    ):
        raise ValueError(tr("Los resultados guardados no corresponden a esta sesión"))
    return results


def migrate_saved_sessions() -> tuple[int, int]:
    """Protect legacy plaintext now. Upgrade encrypted v3 files on save."""
    updated = pending = 0
    for path in session_directory().glob("*.json"):
        if not _SESSION_ID.fullmatch(path.stem):
            continue
        try:
            if path.is_symlink():
                continue
            snapshot = parse_json(path.read_text(encoding="utf-8"))
            if isinstance(snapshot, dict) and snapshot.get("version") in (3, _SESSION_VERSION):
                continue
            with exclusive_access(path):
                record = _read_record(path)
                if record.get("version") in (3, _SESSION_VERSION):
                    continue
                _read_results(record)
                _protect_record(record)
                write_json(path, record)
            updated += 1
        except (OSError, ValueError, TypeError):
            pending += 1
    return updated, pending


@dataclass(frozen=True)
class SessionSummary:
    session_id: str
    mode_name: str
    attack_name: str
    state: str
    next_index: int
    updated_at: str


def list_sessions(*, check_cancelled: Callable[[], None] | None = None) -> tuple[list[SessionSummary], list[str]]:
    rows = []
    damaged = []
    for path in session_directory().glob("*.json"):
        if check_cancelled is not None:
            check_cancelled()
        try:
            data = _read_record(path)
            rows.append(SessionSummary(*(data[key] for key in SessionSummary.__dataclass_fields__)))
        except (OSError, ValueError, TypeError):
            damaged.append(path.name)
    return sorted(rows, key=lambda row: datetime.fromisoformat(row.updated_at), reverse=True), sorted(damaged)


def load_session(session_id: str) -> SessionState:
    record = _read_record(session_path(session_id))
    version = record.pop("version", 1)
    fingerprints = record.get("source_fingerprints")
    if version >= 3:
        protected = _unprotect_json(record.pop("protected_options"))
        if not isinstance(protected, dict) or protected.get("session_id") != session_id:
            raise ValueError(tr("Las opciones protegidas no corresponden a esta sesión"))
        expected = {"session_id", "options"}
        if version == _SESSION_VERSION:
            expected.add("version")
            if protected.get("version") != version:
                raise ValueError(tr("Versión protegida no válida"))
        if protected.keys() != expected:
            raise ValueError(tr("Campos protegidos no válidos"))
        options = protected.get("options")
        _validate_options(options, record["attack_name"], fingerprints)
        record["attack_options"] = options
    if fingerprints is not None:
        record["source_fingerprints"] = {
            key: SourceFingerprint(value["sha256"], value["size"]) for key, value in fingerprints.items()
        }
    record["cracked"] = _read_results(record)
    return SessionState(**{key: value for key, value in record.items() if key in SessionState.__dataclass_fields__})
