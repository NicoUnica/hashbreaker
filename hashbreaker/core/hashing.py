from __future__ import annotations

import re
from dataclasses import dataclass

from ..i18n import tr


@dataclass(frozen=True)
class HashMode:
    name: str
    label: str
    description: str
    digest_size: int
    salted: bool = False
    iterations: bool = False


MODES: dict[str, HashMode] = {
    "md5": HashMode("md5", "MD5", "MD5 del texto UTF-8", 16),
    "sha1": HashMode("sha1", "SHA-1", "SHA-1 del texto UTF-8", 20),
    "sha256": HashMode("sha256", "SHA-256", "SHA-256 del texto UTF-8", 32),
    "sha384": HashMode("sha384", "SHA-384", "SHA-384 del texto UTF-8", 48),
    "sha512": HashMode("sha512", "SHA-512", "SHA-512 del texto UTF-8", 64),
    "ntlm": HashMode("ntlm", "NTLM", "MD4 del texto UTF-16LE", 16),
    "sha256-prefix": HashMode("sha256-prefix", "SHA-256 con sal inicial", "SHA-256(sal + texto)", 32, salted=True),
    "sha256-suffix": HashMode("sha256-suffix", "SHA-256 con sal final", "SHA-256(texto + sal)", 32, salted=True),
    "pbkdf2-sha256": HashMode("pbkdf2-sha256", "PBKDF2-HMAC-SHA-256", "PBKDF2-HMAC-SHA-256 con iteraciones", 32, salted=True, iterations=True),
}


@dataclass(frozen=True)
class HashTarget:
    digest: str
    salt: bytes = b""
    rounds: int = 0
    salted: bool = False


def parse_target(line: str, mode_name: str) -> HashTarget:
    mode = MODES[mode_name]
    value = line.strip()
    if mode.iterations:
        try:
            salt_hex, rounds_text, digest = value.split("$", 2)
            if not re.fullmatch(r"[0-9]+", rounds_text):
                raise ValueError(tr("Las iteraciones deben ser un número entero"))
            rounds = int(rounds_text)
            salt = bytes.fromhex(salt_hex)
        except (ValueError, TypeError) as error:
            raise ValueError(tr("PBKDF2 usa el formato sal_hex$iteraciones$digest_hex")) from error
        if rounds < 1 or rounds > 10_000_000:
            raise ValueError(tr("Las iteraciones PBKDF2 deben estar entre 1 y 10.000.000"))
    elif mode.salted:
        try:
            digest, salt_hex = value.split(":", 1)
            salt = bytes.fromhex(salt_hex)
        except ValueError as error:
            raise ValueError(tr("El modo con sal usa el formato digest_hex:salt_hex")) from error
        rounds = 0
    else:
        digest, salt, rounds = value, b"", 0
    if len(digest) != mode.digest_size * 2:
        raise ValueError(tr("{mode} requiere un digest de {length} caracteres hexadecimales").format(mode=tr(mode.label), length=mode.digest_size * 2))
    if not re.fullmatch(r"[0-9a-fA-F]+", digest):
        raise ValueError(tr("El digest debe contener solo caracteres hexadecimales"))
    return HashTarget(digest.lower(), salt, rounds, salted=mode.salted)


def target_label(target: HashTarget) -> str:
    if target.rounds:
        return f"{target.salt.hex()}${target.rounds}${target.digest}"
    if target.salted or target.salt:
        return f"{target.digest}:{target.salt.hex()}"
    return target.digest
