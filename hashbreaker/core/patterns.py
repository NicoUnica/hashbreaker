from ..i18n import tr

MAX_PATTERN_POSITIONS = 256
_MAX_COMBINATIONS = (1 << 64) - 1

PATTERN_CLASSES = {
    "-": ("-", 95, "cualquier carácter ASCII"),
    "+": ("+", 26, "letra mayúscula"),
    "_": ("_", 26, "letra minúscula"),
    "#": ("#", 10, "dígito"),
    "*": ("*", 33, "símbolo o espacio"),
    "~": ("~", 16, "carácter español (á é í ó ú ü ñ ç y sus mayúsculas)"),
}


def compile_pattern(pattern: str, length: int) -> str:
    if not 1 <= length <= MAX_PATTERN_POSITIONS:
        raise ValueError(tr("Indica una longitud entre 1 y {maximum}.").format(maximum=MAX_PATTERN_POSITIONS))

    tokens = []
    engine_positions = 0
    combinations = 1
    escaped = False
    for char in pattern or "-" * length:
        if char == "\\" and not escaped:
            escaped = True
            continue
        if not char.isprintable():
            raise ValueError(tr("El patrón admite caracteres imprimibles."))

        if not escaped and char in PATTERN_CLASSES:
            code, count, _ = PATTERN_CLASSES[char]
            tokens.append(f"?{code}")
            engine_positions += 1
            combinations *= count
        else:
            tokens.append("\\" + char if char in "?\\" else char)
            engine_positions += len(char.encode("utf-8"))
        escaped = False

    if escaped:
        raise ValueError(tr("Pon un carácter después de la barra inversa."))
    if len(tokens) != length:
        raise ValueError(tr("El patrón tiene {actual} posiciones y has indicado {expected}.").format(actual=len(tokens), expected=length))
    if engine_positions > MAX_PATTERN_POSITIONS:
        raise ValueError(tr("La representación UTF-8 supera las {maximum} posiciones del motor.").format(maximum=MAX_PATTERN_POSITIONS))
    if combinations > _MAX_COMBINATIONS:
        raise ValueError(tr("El patrón supera el límite de combinaciones del motor. Concreta alguna posición."))
    return "".join(tokens)
