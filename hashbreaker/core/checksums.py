from __future__ import annotations

import hashlib
import os
import re
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path

from ..i18n import choose, tr


class FileChangedError(ValueError):
    """The file changed during verification."""


@dataclass(frozen=True)
class ChecksumAlgorithm:
    name: str
    label: str
    bits: int


_BY_LENGTH = {
    64: ChecksumAlgorithm("sha256", "SHA-256", 256),
    96: ChecksumAlgorithm("sha384", "SHA-384", 384),
    128: ChecksumAlgorithm("sha512", "SHA-512", 512),
}
_BY_LABEL = {
    f"{prefix}{algorithm.bits}": algorithm
    for algorithm in _BY_LENGTH.values()
    for prefix in ("sha", "sha-", "sha_", "sha2", "sha2-", "sha2_", "sha-2-", "sha_2_")
}

_TAGGED = re.compile(r"(?P<label>[A-Za-z0-9_-]+)[ \t]*:[ \t]*(?P<digest>[0-9a-fA-F]+)")
_BSD = re.compile(r"(?P<label>[A-Za-z0-9_-]+)[ \t]*\([^\r\n]*\)[ \t]*=[ \t]*(?P<digest>[0-9a-fA-F]+)")
_UNTAGGED = re.compile(r"(?P<digest>[0-9a-fA-F]+)(?:(?P<gap>[ \t]+)(?P<filename>[^\r\n]+))?")


def parse_checksum(value: str) -> tuple[str, ChecksumAlgorithm]:
    """Parse a SHA-2 checksum and optional label."""
    value = value.strip()
    tagged = _TAGGED.fullmatch(value) or _BSD.fullmatch(value)
    if tagged:
        key = tagged["label"].casefold()
        algorithm = _BY_LABEL.get(key)
        if algorithm is None:
            raise ValueError(choose(f"El algoritmo «{tagged['label']}» no está disponible en este verificador.", f"This verifier does not support {tagged['label']}."))
        digest = tagged["digest"].lower()
        if len(digest) != algorithm.bits // 4:
            raise ValueError(choose(f"La longitud del hash no coincide con «{tagged['label']}».", f"The checksum length does not match {tagged['label']}."))
        return digest, algorithm

    bare = _UNTAGGED.fullmatch(value)
    if bare is None:
        raise ValueError(tr("Pega un hash hexadecimal SHA-256, SHA-384 o SHA-512."))
    # Two spaces mark a GNU filename, even if it looks like a hash.
    name = bare["filename"] or ""
    if bare["gap"] != "  " and len(name) in _BY_LENGTH and re.fullmatch(r"[a-fA-F0-9]+", name):
        raise ValueError(tr("Se han detectado dos posibles hashes. Pega solo el que corresponde al archivo."))
    digest = bare["digest"].lower()
    algorithm = _BY_LENGTH.get(len(digest))
    if algorithm is None:
        raise ValueError(tr("El hash debe tener 64, 96 o 128 caracteres hexadecimales."))
    return digest, algorithm


def file_stamp(stat: os.stat_result) -> tuple[int, int, int, int]:
    return stat.st_dev, stat.st_ino, stat.st_size, stat.st_mtime_ns


def hash_file(path: Path, algorithm: ChecksumAlgorithm, *, check_cancelled: Callable[[], None] | None = None) -> str:
    digest = hashlib.new(algorithm.name)
    with path.open("rb") as source:
        before = file_stamp(os.fstat(source.fileno()))
        while block := source.read(1024 * 1024):
            digest.update(block)
            if check_cancelled is not None:
                check_cancelled()
        if before != file_stamp(os.fstat(source.fileno())) or before != file_stamp(path.stat()):
            raise FileChangedError(tr("El archivo cambió durante la lectura. Vuelve a verificarlo."))
    return digest.hexdigest()
