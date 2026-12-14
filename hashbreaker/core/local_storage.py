from __future__ import annotations

import ctypes
import json
import math
import msvcrt
import os
from contextlib import contextmanager
from ctypes import wintypes
from pathlib import Path
from tempfile import NamedTemporaryFile
from typing import Iterator

from ..i18n import tr


def _unique_fields(pairs: list[tuple[str, object]]) -> dict[str, object]:
    fields = dict(pairs)
    if len(fields) != len(pairs):
        raise ValueError(tr("El archivo contiene campos duplicados."))
    return fields


def _finite_number(token: str) -> float:
    number = float(token)
    if math.isfinite(number):
        return number
    raise ValueError(tr("Número JSON no válido."))


def parse_json(raw: str | bytes) -> object:
    try:
        return json.loads(raw, object_pairs_hook=_unique_fields, parse_constant=_finite_number, parse_float=_finite_number)
    except RecursionError as error:
        raise ValueError(tr("Demasiados niveles en el archivo JSON.")) from error


def read_small_json(path: Path, limit: int) -> object:
    with path.open("rb") as stream:
        raw = stream.read(limit + 1)
    if len(raw) > limit:
        raise ValueError(tr("El archivo supera el tamaño permitido."))
    return parse_json(raw.decode("utf-8"))


@contextmanager
def exclusive_access(path: Path) -> Iterator[None]:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.with_suffix(path.suffix + ".lock").open("a+b") as lock:
        lock.seek(0)
        try:
            msvcrt.locking(lock.fileno(), msvcrt.LK_NBLCK, 1)
        except OSError as error:
            raise OSError(tr("Otra instancia de HashBreaker está usando este archivo.")) from error
        try:
            yield
        finally:
            lock.seek(0)
            msvcrt.locking(lock.fileno(), msvcrt.LK_UNLCK, 1)


def write_json(path: Path, value: object) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = None
    try:
        with NamedTemporaryFile(
            mode="w", encoding="utf-8", dir=path.parent, prefix=path.stem + "-", suffix=".tmp", delete=False,
        ) as stream:
            temporary = Path(stream.name)
            json.dump(value, stream, ensure_ascii=False, allow_nan=False, indent=2)
            stream.flush()
            os.fsync(stream.fileno())
        temporary.replace(path)
    finally:
        if temporary is not None:
            temporary.unlink(missing_ok=True)


class _Blob(ctypes.Structure):
    _fields_ = [("size", wintypes.DWORD), ("data", ctypes.c_void_p)]


def protect_for_user(data: bytes, *, decrypt: bool = False) -> bytes:
    """Use Windows DPAPI for the current user without prompting."""
    search_system32 = 0x00000800
    crypt32 = ctypes.WinDLL("crypt32.dll", winmode=search_system32, use_last_error=True)
    kernel32 = ctypes.WinDLL("kernel32.dll", winmode=search_system32)
    transform = crypt32.CryptUnprotectData if decrypt else crypt32.CryptProtectData
    transform.argtypes = [
        ctypes.POINTER(_Blob), ctypes.c_void_p if decrypt else wintypes.LPCWSTR,
        ctypes.POINTER(_Blob), ctypes.c_void_p, ctypes.c_void_p,
        wintypes.DWORD, ctypes.POINTER(_Blob),
    ]
    transform.restype = wintypes.BOOL
    kernel32.LocalFree.argtypes = [ctypes.c_void_p]
    kernel32.LocalFree.restype = ctypes.c_void_p

    buffer = ctypes.create_string_buffer(data)
    source = _Blob(len(data), ctypes.addressof(buffer))
    result = _Blob()
    try:
        if not transform(ctypes.byref(source), None, None, None, None, 1, ctypes.byref(result)):
            raise ctypes.WinError(ctypes.get_last_error())
        return ctypes.string_at(result.data, result.size)
    finally:
        ctypes.memset(ctypes.addressof(buffer), 0, ctypes.sizeof(buffer))
        if result.data:
            if decrypt:
                ctypes.memset(result.data, 0, result.size)
            kernel32.LocalFree(result.data)
