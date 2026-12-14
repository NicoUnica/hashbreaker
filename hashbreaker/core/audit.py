from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any
from unicodedata import category, normalize

from ..i18n import tr

MIN_LENGTH_SINGLE_FACTOR = 15
MIN_LENGTH_WITH_MFA = 8
MAX_ANALYZED_LENGTH = 72

_RATINGS = ("Muy baja", "Baja", "Media", "Alta", "Muy alta")
_COMMON_SPANISH_TERMS = (
    "contraseña", "contrasena", "bienvenido", "bienvenida", "administrador",
    "usuario", "invitado", "secreto", "acceso", "inicio", "españa", "madrid",
    "barcelona", "equipo", "verano", "invierno", "primavera", "diciembre",
)


@dataclass(frozen=True)
class Finding:
    label: str
    advice: str


_FINDINGS = {
    "common": Finding("Término frecuente", "Sustituye términos comunes y evita adornarlos con números o símbolos."),
    "dictionary": Finding("Palabra o nombre reconocible", "Si usas una frase, combina varias palabras elegidas al azar y sin relación."),
    "substitution": Finding("Sustituciones previsibles", "Cambiar letras por números o símbolos aporta poca resistencia cuando la base es conocida."),
    "spatial": Finding("Recorrido de teclado", "Evita recorridos de teclas vecinas y filas del teclado."),
    "repeat": Finding("Bloque repetido", "Añade contenido independiente en lugar de repetir caracteres o palabras."),
    "sequence": Finding("Secuencia ordenada", "Evita series ascendentes o descendentes de letras y números."),
    "date": Finding("Fecha o año", "Evita años, cumpleaños y otras fechas reconocibles."),
    "whitespace": Finding("Espacio en un extremo", "Comprueba que el servicio conserva los espacios iniciales y finales."),
    "control": Finding("Carácter invisible o de formato", "Comprueba que el servicio y el gestor interpretan igual los caracteres invisibles."),
    "normalization": Finding(
        "Unicode con representaciones equivalentes",
        "Comprueba que el servicio y el gestor conservan o normalizan el texto de la misma forma.",
    ),
}


def rating_for_score(score: int | None) -> str:
    return "Sin estimación" if score is None else _RATINGS[score]


@dataclass(frozen=True)
class AuditResult:
    score: int | None
    length: int
    character_groups: tuple[str, ...]
    findings: tuple[Finding, ...]
    pattern_characters: int | None
    estimated_seconds: float | None = field(default=None, repr=False)
    online_seconds: float | None = field(default=None, repr=False)

    @property
    def needs_change(self) -> bool:
        if self.score is None:
            return _FINDINGS["repeat"] in self.findings
        return self.score < 3

    @property
    def rating(self) -> str:
        return rating_for_score(self.score)

    def safe_record(self) -> dict[str, object]:
        return {
            "model": "zxcvbn-0-4" if self.score is not None else None,
            "score": self.score,
            "rating": self.rating,
            "length": self.length,
            "created_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        }


def format_estimated_time(seconds: float | None) -> str:
    if seconds is None:
        return tr("Sin estimación")
    if seconds < 1:
        return tr("Menos de 1 segundo")

    seconds_in_year = 365.25 * 24 * 3600
    if seconds >= 1_000_000 * seconds_in_year:
        return tr("1 millón de años o más")

    units = (
        (seconds_in_year, tr("año"), tr("años")),
        (86_400, tr("día"), tr("días")),
        (3600, tr("hora"), tr("horas")),
        (60, tr("minuto"), tr("minutos")),
        (1, tr("segundo"), tr("segundos")),
    )
    for scale, singular, plural in units:
        if seconds >= scale:
            amount = round(seconds / scale)
            unit = singular if amount == 1 else plural
            number = f"{amount:,}".replace(",", " ")
            return f"≈ {number} {unit}"
    return tr("Sin estimación")


def _pattern_ids(sequence: list[dict[str, Any]]) -> set[str]:
    detected: set[str] = set()
    for match in sequence:
        pattern = match.get("pattern")
        if pattern == "dictionary":
            dictionary = match.get("dictionary_name")
            detected.add("common" if dictionary in {"passwords", "user_inputs"} else "dictionary")
            if match.get("l33t"):
                detected.add("substitution")
        elif pattern == "date" or (pattern == "regex" and match.get("regex_name") == "recent_year"):
            detected.add("date")
        elif pattern in {"spatial", "repeat", "sequence"}:
            detected.add(pattern)
    return detected


def inspect_password(secret: str) -> AuditResult:
    """Exclude the input and matched text from the result."""
    detected: set[str] = set()
    score = None
    pattern_characters = None
    estimated_seconds = None
    online_seconds = None
    if 0 < len(secret) <= MAX_ANALYZED_LENGTH:
        from zxcvbn import zxcvbn

        estimate = zxcvbn(secret, user_inputs=_COMMON_SPANISH_TERMS)
        score = int(estimate["score"])
        times = estimate["crack_times_seconds"]
        estimated_seconds = float(times["offline_slow_hashing_1e4_per_second"])
        online_seconds = float(times["online_throttling_100_per_hour"])
        sequence = estimate["sequence"]
        detected = _pattern_ids(sequence)
        pattern_characters = sum(
            match["j"] - match["i"] + 1
            for match in sequence if match["pattern"] != "bruteforce"
        )

    if secret != secret.strip():
        detected.add("whitespace")
    if any(category(char) in {"Cc", "Cf"} for char in secret):
        detected.add("control")
    if normalize("NFC", secret) != secret:
        detected.add("normalization")
    if len(secret) >= 6:
        period = (secret + secret).find(secret, 1, 2 * len(secret) - 1)
        if 0 < period <= len(secret) // 3:
            detected.add("repeat")

    groups = tuple(label for present, label in (
        (any(char.islower() for char in secret), "minúsculas"),
        (any(char.isupper() for char in secret), "mayúsculas"),
        (any(char.isdecimal() for char in secret), "dígitos"),
        (any(category(char)[0] in "PS" for char in secret), "símbolos"),
        (any(char.isspace() for char in secret), "espacios"),
        (any(not char.isascii() for char in secret), "Unicode"),
    ) if present)

    return AuditResult(
        score=score,
        length=len(secret),
        character_groups=groups,
        findings=tuple(finding for key, finding in _FINDINGS.items() if key in detected),
        pattern_characters=pattern_characters,
        estimated_seconds=estimated_seconds,
        online_seconds=online_seconds,
    )
